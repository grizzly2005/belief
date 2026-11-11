"""Pilot workflow regressions using first-party inputs and simulated Docker observations."""

import base64
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from belief.validation.audit_case_executor import AuditCaseProofError
from belief.validation.docker_sandbox import DockerSandbox, SandboxObservation, source_tree_digest
from belief.validation.ledger import ValidationProofLedgerError
from scripts import run_real_source_validation as pilot


@pytest.fixture
def workflow(tmp_path, monkeypatch):
    # No Mistune import, third-party execution, daemon, or network in these unit tests.
    variants = {}
    for name, revision in (("fixed", "1" * 40), ("vulnerable", "2" * 40)):
        source = tmp_path / "snapshots" / name
        source.mkdir(parents=True)
        (source / "app.py").write_text(
            "import os\n\ndef download(root, name):\n"
            "    return open(os.path.join(root, name)).read()\n# " + name + "\n",
            encoding="utf-8",
        )
        variants[name] = {"revision": revision, "target_sha256": source_tree_digest(source)}
    spec = {
        "baseline_argv": ["/python", "baseline"], "security_argv": ["/python", "security"],
        "baseline_stdout": "public", "bypass_stdout": "outside", "enforced_stdout": "denied",
        "runtime_image": "python@sha256:" + "a" * 64, "sandbox_policy": {},
        "expected_outcome_by_variant": {"fixed": "enforced", "vulnerable": "bypassed"},
    }
    manifest = {"focus_path": "app.py", "variants": variants}
    monkeypatch.setattr(pilot, "contract", lambda: (tmp_path, manifest, b"", spec))
    monkeypatch.setattr(pilot, "os", SimpleNamespace(name="posix"))
    calls = []

    def run(sandbox, source, argv, *, expected_source_sha256, cancel):
        calls.append((source.name, argv[-1]))
        assert source_tree_digest(source) == expected_source_sha256
        stdout = b"public" if argv[-1] == "baseline" else (
            b"denied" if source.name == "fixed" else b"outside"
        )
        return SandboxObservation(
            sandbox.policy.sha256, expected_source_sha256, "sha256:" + "a" * 64,
            "exited", 0, False, stdout, b"", False, 0.01,
        )

    monkeypatch.setattr(DockerSandbox, "run", run)
    return SimpleNamespace(output=tmp_path), calls


def run_and_pin(args):
    summary = pilot.execute(args)
    args.expected_pins_sha256 = summary["authority_pins_sha256"]
    return summary


def test_scanner_to_executor_to_replayed_ledger_and_unsigned_export(workflow):
    args, calls = workflow
    summary = run_and_pin(args)
    assert summary["classification"] == "known_source_development_integration"
    assert summary["outcomes"] == {"fixed": "enforced", "vulnerable": "bypassed"}
    assert calls == [("fixed", "baseline"), ("fixed", "security"),
                     ("vulnerable", "baseline"), ("vulnerable", "security")]
    replay = pilot.replay(args)
    assert replay["vulnerable"]["reportability"]["proof_state"] == "verified"
    assert replay["vulnerable"]["untrusted_verdict"] != "reportable_candidate"
    assert replay["fixed"]["reportability"]["verdict"] != "reportable_candidate"
    assert all(item["replay_verified"] for item in replay.values())
    for name in ("fixed", "vulnerable"):
        statement = json.loads((args.output / (name + "-statement.unsigned.json")).read_bytes())
        assert "BELIEF_PROOF_STATE_VERIFIED" in statement["predicate"]["properties"]
        assert "signatures" not in statement
    # Replay uses durable observations and must not invoke the sandbox again.
    assert len(calls) == 4


def test_reexecution_preserves_prior_authority_and_observations(workflow):
    args, calls = workflow
    run_and_pin(args)
    pins = (args.output / "authority-pins.json").read_bytes()
    with pytest.raises(ValueError, match="replay it"):
        pilot.execute(args)
    assert (args.output / "authority-pins.json").read_bytes() == pins
    assert len(calls) == 4


def test_read_only_replay_preserves_every_stored_artifact(workflow):
    args, calls = workflow
    run_and_pin(args)
    args.read_only = True
    (args.output / "ledger" / "fixed" / ".planted.tmp-1").write_bytes(b"must remain untouched")
    before = {path.relative_to(args.output).as_posix(): path.read_bytes()
              for path in args.output.rglob("*") if path.is_file()}
    result = pilot.replay(args)
    after = {path.relative_to(args.output).as_posix(): path.read_bytes()
             for path in args.output.rglob("*") if path.is_file()}
    assert all(value["replay_verified"] for value in result.values())
    assert before == after
    assert len(calls) == 4


def test_read_only_replay_rejects_pending_transactions_without_cleanup(workflow):
    args, _calls = workflow
    run_and_pin(args)
    args.read_only = True
    scope = next((args.output / "ledger" / "fixed" / "scopes" / "sha256").glob("*/*"))
    pending = scope / "pending" / "attempts" / "planted.json"
    pending.parent.mkdir(parents=True, exist_ok=True)
    pending.write_text("{}", encoding="utf-8")
    before = {path.relative_to(args.output).as_posix(): path.read_bytes()
              for path in args.output.rglob("*") if path.is_file()}
    with pytest.raises(ValueError, match="pending ledger transaction"):
        pilot.replay(args)
    after = {path.relative_to(args.output).as_posix(): path.read_bytes()
             for path in args.output.rglob("*") if path.is_file()}
    assert before == after


def test_read_only_ledger_does_not_create_missing_storage_and_rejects_writes(tmp_path):
    from belief.validation.ledger import ValidationProofLedger
    from belief.validation.proof import ProofAuthorityContext

    missing = tmp_path / "absent"
    with pytest.raises(ValueError, match="already exist"):
        ValidationProofLedger(missing, read_only=True)
    assert not missing.exists()
    writable = ValidationProofLedger(tmp_path / "existing")
    reader = ValidationProofLedger(writable.root, read_only=True)
    context = ProofAuthorityContext("test-engagement", "test-target")
    with pytest.raises(ValueError, match="read-only"):
        reader.register_scope(context, authority_sha256="a" * 64)


def test_durable_replay_runs_in_a_fresh_python_process(workflow):
    args, calls = workflow
    run_and_pin(args)
    completed = subprocess.run(
        [sys.executable, "-B", str(pilot.__file__), "replay", "--output", str(args.output),
         "--expected-pins-sha256", args.expected_pins_sha256],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["vulnerable"]["outcome"] == "bypassed"
    assert result["fixed"]["outcome"] == "enforced"
    assert all(item["replay_verified"] for item in result.values())
    assert len(calls) == 4


@pytest.mark.parametrize("supplied", [None, "f" * 64])
def test_replay_requires_external_authority_digest(workflow, supplied):
    args, _ = workflow
    run_and_pin(args)
    args.expected_pins_sha256 = supplied
    with pytest.raises(ValueError, match="externally supplied digest"):
        pilot.replay(args)


@pytest.mark.parametrize("label", ["policy", "plan", "audit-cases"])
def test_replay_rejects_replaced_subject_plan_or_policy(workflow, label):
    args, _ = workflow
    run_and_pin(args)
    (args.output / ("fixed-" + label + ".json")).write_bytes(b"{}")
    with pytest.raises(ValueError, match="artifact changed"):
        pilot.replay(args)


def test_replay_rejects_tampered_durable_observation(workflow):
    args, _ = workflow
    run_and_pin(args)
    for path in (args.output / "ledger" / "vulnerable" / "cas").rglob("*"):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if b'"stdout_base64"' in raw and base64.b64encode(b"outside") in raw:
            path.write_bytes(raw + b"tampered")
            break
    else:
        pytest.fail("expected a durable raw security observation")
    with pytest.raises(ValidationProofLedgerError, match="digest"):
        pilot.replay(args)


def test_replay_pins_exact_snapshot_generation(workflow):
    args, _ = workflow
    run_and_pin(args)
    path = args.output / "authority-pins.json"
    pins = json.loads(path.read_bytes())
    pins["fixed"]["ledger_snapshot_id"] = "lgs_" + "0" * 64
    pilot.write_json(path, pins)
    args.expected_pins_sha256 = pilot.digest(path.read_bytes())
    with pytest.raises(ValueError, match="pinned contract"):
        pilot.replay(args)


def test_failed_baseline_is_not_a_fixed_control_or_proof(workflow, monkeypatch):
    args, _ = workflow
    original = DockerSandbox.run

    def broken(sandbox, *values, **kwargs):
        from dataclasses import replace
        return replace(original(sandbox, *values, **kwargs), stdout=b"broken baseline")

    monkeypatch.setattr(DockerSandbox, "run", broken)
    with pytest.raises(AuditCaseProofError, match="baseline"):
        pilot.execute(args)
    assert not (args.output / "authority-pins.json").exists()
    terminal = next((args.output / "ledger").rglob("terminals/*.json"))
    assert json.loads(terminal.read_bytes())["terminal_status"] == "crashed"


def test_inverted_fixed_control_cannot_be_published_as_a_success(workflow, monkeypatch):
    args, _ = workflow
    original = DockerSandbox.run

    def bypass(sandbox, source, argv, **kwargs):
        from dataclasses import replace
        observation = original(sandbox, source, argv, **kwargs)
        return replace(observation, stdout=b"outside") if argv[-1] == "security" else observation

    monkeypatch.setattr(DockerSandbox, "run", bypass)
    with pytest.raises(AuditCaseProofError, match="not authorized"):
        pilot.execute(args)
    assert not (args.output / "authority-pins.json").exists()
    terminal = next((args.output / "ledger").rglob("terminals/*.json"))
    assert json.loads(terminal.read_bytes())["terminal_status"] == "failed"


def test_changed_snapshot_stops_before_execution_or_authority(workflow):
    args, calls = workflow
    (args.output / "snapshots" / "fixed" / "app.py").write_bytes(b"print('changed')\n")
    with pytest.raises(ValueError, match="snapshot hash mismatch"):
        pilot.execute(args)
    assert calls == []
    assert not (args.output / "ledger").exists()


def test_scanner_miss_cannot_be_replaced_by_an_invented_case(workflow):
    args, calls = workflow
    manifest = pilot.contract()[1]
    for name, variant in manifest["variants"].items():
        source = args.output / "snapshots" / name
        (source / "app.py").write_text("value = 1\n", encoding="utf-8")
        variant["target_sha256"] = source_tree_digest(source)
    with pytest.raises(ValueError, match="exactly one real"):
        pilot.execute(args)
    assert calls == []
    assert not (args.output / "ledger").exists()


@pytest.mark.parametrize("relative", ["../escape.py", "/escape.py", "a/../escape.py",
                                      "a\\escape.py", "C:escape.py", "a//escape.py", "."])
def test_materialization_refuses_noncanonical_paths(tmp_path, relative):
    with pytest.raises(ValueError, match="unsafe manifest path"):
        pilot.snapshot_destination(tmp_path, relative)


@pytest.mark.parametrize("directory", [False, True])
def test_materialization_cannot_write_through_a_preexisting_link(tmp_path, directory):
    outside = tmp_path / "outside"
    outside.mkdir()
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    link = snapshot / "src" if directory else snapshot / "driver.py"
    try:
        link.symlink_to(outside if directory else outside / "untouched.py",
                        target_is_directory=directory)
    except OSError:
        pytest.skip("symlink creation is unavailable")
    with pytest.raises(ValueError, match="cannot contain links"):
        pilot.snapshot_destination(snapshot, "src/app.py" if directory else "driver.py")
    assert not (outside / "untouched.py").exists()


def test_windows_execution_refuses_before_changing_any_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(pilot, "os", SimpleNamespace(name="nt"))
    with pytest.raises(RuntimeError, match="Linux or WSL"):
        pilot.execute(SimpleNamespace(output=tmp_path))
    assert list(tmp_path.iterdir()) == []
