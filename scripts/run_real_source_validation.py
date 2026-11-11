"""Materialize pinned real-source inputs and replay their durable validation.

Preparation reads Git objects as data; only the explicit execute subcommand
may run target code, and only through the existing Linux Docker adapter.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if "--installed" not in sys.argv:
    sys.path.insert(0, str(ROOT))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def snapshot_destination(snapshot: Path, relative: str) -> Path:
    """Refuse links before materialization can write through an existing directory."""
    path = PurePosixPath(relative)
    if (path.is_absolute() or not path.parts or ".." in path.parts
            or "\\" in relative or ":" in relative or path.as_posix() != relative):
        raise ValueError("unsafe manifest path")
    destination = snapshot.joinpath(*path.parts)
    for component in (destination, *destination.parents):
        if component.is_symlink() or getattr(component, "is_junction", lambda: False)():
            raise ValueError("snapshot paths cannot contain links")
    return destination


def contract():
    directory = ROOT / "benchmark_real_execution/mistune_include"
    manifest = json.loads((directory / "sources.json").read_bytes())
    driver = (directory / "driver.py").read_bytes()
    oracle_bytes = (directory / "oracle.json").read_bytes()
    if digest(driver) != manifest["driver_sha256"]:
        raise ValueError("driver hash changed")
    if digest(oracle_bytes) != manifest["oracle_file_sha256"]:
        raise ValueError("oracle hash changed")
    return directory, manifest, driver, json.loads(oracle_bytes)


def prepare(args) -> dict:
    from belief.validation.docker_sandbox import source_tree_digest

    directory, manifest, driver, _ = contract()
    command = [sys.executable, "-I", "-S", "-B", str(directory / "verify_sources.py"),
               "--repository", str(args.repository)]
    result = subprocess.run(command, capture_output=True, timeout=60, check=False)
    report = {"verification_command": command, "exit_code": result.returncode,
              "stdout": result.stdout.decode(), "stderr": result.stderr.decode(), "variants": {}}
    if result.returncode:
        write_json(args.output / "prepare-failure.json", report)
        raise RuntimeError("source verification failed")
    for name, variant in manifest["variants"].items():
        snapshot = args.output / "snapshots" / name
        files = [(item["path"], item) for item in variant["files"]]
        for relative, item in files:
            destination = snapshot_destination(snapshot, relative)
            command = ["git", "-C", str(args.repository), "cat-file", "blob",
                       variant["revision"] + ":" + relative]
            result = subprocess.run(command, capture_output=True, timeout=30, check=False)
            if result.returncode or digest(result.stdout) != item["sha256"]:
                raise ValueError("source read failed or hash mismatch: " + relative)
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                if destination.is_symlink() or destination.read_bytes() != result.stdout:
                    raise ValueError("refusing to overwrite a differing snapshot")
            else:
                destination.write_bytes(result.stdout)
        driver_path = snapshot_destination(snapshot, "driver.py")
        if driver_path.exists() and driver_path.read_bytes() != driver:
            raise ValueError("refusing to overwrite a differing driver")
        if not driver_path.exists():
            driver_path.write_bytes(driver)
        observed = source_tree_digest(snapshot)
        if observed != variant["target_sha256"]:
            raise ValueError("materialized source tree hash mismatch")
        report["variants"][name] = {"revision": variant["revision"], "source_sha256": observed,
                                     "file_count": len(files) + 1, "target_executed": False}
    write_json(args.output / "prepare.json", report)
    return report["variants"]


def scan(args) -> dict:
    from belief.static_analysis_pipeline import StaticAnalysisOptions, analyze_static_target
    from belief.validation.docker_sandbox import source_tree_digest

    _, manifest, _, _ = contract()
    summary = {}
    for name, variant in manifest["variants"].items():
        snapshot = args.output / "snapshots" / name
        if source_tree_digest(snapshot) != variant["target_sha256"]:
            raise ValueError("snapshot hash mismatch before scan")
        analysis = analyze_static_target(snapshot / manifest["focus_path"], StaticAnalysisOptions(
            selected_categories=frozenset({"security"}), include_audit_cases=True, audit_mode=True,
        ))
        cases = [case.to_dict() for case in analysis.audit_cases]
        write_json(args.output / (name + "-audit-cases.json"), cases)
        summary[name] = [{k: case.get(k) for k in ("case_id", "case_type", "file", "line", "source", "sink")}
                         for case in cases]
    return summary


def execute(args) -> dict:
    """Run the fixed reviewed pilot; arbitrary commands and targets are not accepted."""
    if os.name != "posix":
        raise RuntimeError("execute requires Linux or WSL; use the same existing snapshots")

    from belief.audit_case import AuditCase
    from belief.validation.audit_case_executor import (
        AuditCaseProofGrant, AuditCaseProofPolicy, run_audit_case_validation_with_ledger,
    )
    from belief.validation.docker_executor import DockerAuditExecutor, ExactOutputOracle
    from belief.validation.docker_sandbox import DockerSandboxPolicy
    from belief.validation.ledger import ValidationProofLedger
    from belief.validation.plans import build_validation_plan
    from belief.validation.proof import ProofAuthorityContext, proof_subject_digest

    _, manifest, _, spec = contract()
    # A retry must not append to, overwrite, or silently replace a prior proof run.
    if (args.output / "authority-pins.json").exists() or (args.output / "ledger").exists():
        raise ValueError("execution already exists; replay it instead of replacing evidence")
    oracle = ExactOutputOracle(
        baseline_argv=tuple(spec["baseline_argv"]), security_argv=tuple(spec["security_argv"]),
        baseline_stdout=spec["baseline_stdout"].encode("utf-8"),
        bypass_stdout=spec["bypass_stdout"].encode("utf-8"),
        enforced_stdout=spec["enforced_stdout"].encode("utf-8"),
    )
    sandbox_policy = DockerSandboxPolicy(image=spec["runtime_image"], **spec["sandbox_policy"])
    scan(args)  # Bind grants to actual fresh scanner cases, never to invented findings.
    prepared = {}
    for name, variant in manifest["variants"].items():
        cases = [AuditCase.from_dict(raw) for raw in json.loads(
            (args.output / (name + "-audit-cases.json")).read_bytes(),
        )]
        candidates = [case for case in cases if case.case_type == "path_traversal_possible"]
        if len(candidates) != 1:
            raise ValueError("pilot requires exactly one real path-boundary audit case per variant")
        case = candidates[0]
        plan = build_validation_plan(case)
        adapter = DockerAuditExecutor(
            source=(args.output / "snapshots" / name).resolve(strict=True),
            target_revision=variant["revision"], target_sha256=variant["target_sha256"],
            subject_sha256=proof_subject_digest(case), policy=sandbox_policy, oracle=oracle,
        )
        executor = adapter.as_bounded_executor()
        policy = AuditCaseProofPolicy(
            authority_id="reviewed-mistune-include-pilot", authority_version="1",
            engagement_id="mistune-include-development", target_id="mistune-include:" + name,
            target_revision=adapter.target_revision, target_sha256=adapter.target_sha256,
            executor_id=executor.executor_id, executor_version=executor.executor_version,
            executor_sha256=executor.executor_sha256, oracle_id=executor.oracle_id,
            oracle_version=executor.oracle_version, oracle_sha256=executor.oracle_sha256,
            grants=(AuditCaseProofGrant.for_case(case, plan),),
            allowed_outcomes=(spec["expected_outcome_by_variant"][name],),
        )
        prepared[name] = (case, plan, executor, policy)
    pins = {}
    for name, (case, plan, executor, policy) in prepared.items():
        write_json(args.output / (name + "-policy.json"), policy.to_dict())
        write_json(args.output / (name + "-plan.json"), plan.to_dict())
        ledger = ValidationProofLedger(args.output / "ledger" / name)
        context = ProofAuthorityContext(policy.engagement_id, policy.target_id)
        ledger.register_scope(context, authority_sha256=policy.policy_sha256)
        result = run_audit_case_validation_with_ledger(
            ledger, context, case, plan, policy=policy,
            expected_authority_sha256=policy.policy_sha256, executor=executor,
        )
        snapshot = ledger.load_scope(context, expected_authority_sha256=policy.policy_sha256)
        pins[name] = {
            "engagement_id": policy.engagement_id, "target_id": policy.target_id,
            "authority_sha256": policy.policy_sha256,
            "expected_outcome": policy.allowed_outcomes[0],
            "ledger_snapshot_id": snapshot.ledger_snapshot_id, "result_id": result.result_id,
            "case_file_sha256": digest((args.output / (name + "-audit-cases.json")).read_bytes()),
            "policy_file_sha256": digest((args.output / (name + "-policy.json")).read_bytes()),
            "plan_file_sha256": digest((args.output / (name + "-plan.json")).read_bytes()),
        }
    write_json(args.output / "authority-pins.json", pins)
    return {
        "classification": "known_source_development_integration",
        "authority_pins_sha256": digest((args.output / "authority-pins.json").read_bytes()),
        "outcomes": {name: pin["expected_outcome"] for name, pin in pins.items()},
        "next_action": "Replay in a fresh process using --expected-pins-sha256 with this digest.",
    }


def replay(args) -> dict:
    from belief.audit_case import AuditCase
    from belief.exporters.in_toto import PolicyReference, build_validation_svr_statement
    from belief.reportability.scoring import assess_audit_case_reportability
    from belief.validation.audit_case_executor import AuditCaseProofGrant, AuditCaseProofPolicy
    from belief.validation.ledger import ValidationProofLedger, ValidationProofLedgerError
    from belief.validation.plan_models import ValidationPlan
    from belief.validation.proof import ProofAuthorityContext, ValidationProof

    raw_pins = (args.output / "authority-pins.json").read_bytes()
    if digest(raw_pins) != getattr(args, "expected_pins_sha256", None):
        raise ValueError("authority pins do not match the externally supplied digest")
    pins = json.loads(raw_pins)
    if set(pins) != {"fixed", "vulnerable"}:
        raise ValueError("expected exactly the two pinned pilot variants")
    result = {}
    for name, pin in pins.items():
        artifacts = {}
        for label, suffix in (("case", "audit-cases"), ("policy", "policy"), ("plan", "plan")):
            raw = (args.output / (name + "-" + suffix + ".json")).read_bytes()
            if digest(raw) != pin[label + "_file_sha256"]:
                raise ValueError("pinned " + label + " artifact changed")
            artifacts[label] = json.loads(raw)
        policy = AuditCaseProofPolicy.from_dict(artifacts["policy"])
        plan = ValidationPlan.from_dict(artifacts["plan"])
        cases = [AuditCase.from_dict(raw) for raw in artifacts["case"]]
        matching = [case for case in cases if case.case_id == plan.subject_id]
        if len(matching) != 1:
            raise ValueError("replayed audit-case subject is ambiguous")
        case = matching[0]
        if (policy.policy_sha256 != pin["authority_sha256"]
                or AuditCaseProofGrant.for_case(case, plan) not in policy.grants):
            raise ValueError("replayed case/plan is not granted by the pinned authority")
        context = ProofAuthorityContext(pin["engagement_id"], pin["target_id"])
        try:
            snapshot = ValidationProofLedger(
                args.output / "ledger" / name, read_only=getattr(args, "read_only", False),
            ).load_scope(
                context, expected_authority_sha256=pin["authority_sha256"],
                expected_ledger_snapshot_id=pin["ledger_snapshot_id"],
            )
        except ValidationProofLedgerError as exc:
            raise ValidationProofLedgerError("replayed result does not match the pinned contract: " + str(exc)) from exc
        if snapshot.unterminated_attempt_ids or len(snapshot.sealed_results) != 1:
            raise ValueError("expected one complete sealed result per variant")
        sealed = snapshot.sealed_results[0]
        if (sealed.outcome != pin["expected_outcome"] or sealed.result_id != pin["result_id"]
                or snapshot.ledger_snapshot_id != pin["ledger_snapshot_id"]):
            raise ValueError("replayed result does not match the pinned contract")
        enriched = replace(case, metadata={**case.metadata, "validation_results": [sealed.to_dict()]})
        untrusted = assess_audit_case_reportability(enriched)
        assessment = assess_audit_case_reportability(enriched, proof_snapshot=snapshot)
        if untrusted.proof_state != "unresolved" or assessment.proof_state != "verified":
            raise ValueError("replayed result failed the ledger-origin proof authority gate")
        result[name] = {"outcome": sealed.outcome, "result_id": sealed.result_id,
                       "unterminated_attempts": 0, "replay_verified": True,
                       "untrusted_verdict": untrusted.verdict, "reportability": assessment.to_dict()}
        proof = ValidationProof.from_dict(sealed.metadata["validation_proof"])
        statement = build_validation_svr_statement(
            sealed, proof=proof, proof_state=assessment.proof_state,
            subject_name="mistune-include-" + name, subject_sha256=policy.target_sha256,
            verifier_id="urn:belief:mistune-include-verifier", tool_id="urn:belief:local-validation",
            policies=(PolicyReference("urn:belief:mistune-include-policy", policy.policy_sha256),),
            time_created=datetime.now(timezone.utc),
        )
        if not getattr(args, "read_only", False):
            write_json(args.output / (name + "-statement.unsigned.json"), statement)
    if not getattr(args, "read_only", False):
        write_json(args.output / "replay.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("prepare", "scan", "execute", "replay"))
    parser.add_argument("--repository", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-pins-sha256", help="Out-of-band digest printed by execute.")
    parser.add_argument("--read-only", action="store_true", help="Replay without replacing stored outputs.")
    parser.add_argument("--installed", action="store_true", help="Use the installed BELIEF package instead of the checkout.")
    args = parser.parse_args()
    if args.action == "prepare" and args.repository is None:
        parser.error("prepare requires --repository")
    if args.action == "replay" and not args.expected_pins_sha256:
        parser.error("replay requires --expected-pins-sha256 from the trusted execution host")
    if (args.read_only or args.installed) and args.action != "replay":
        parser.error("--read-only and --installed are only supported for replay")
    result = {"prepare": prepare, "scan": scan, "execute": execute, "replay": replay}[args.action](args)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
