from dataclasses import replace
import base64
import json
from pathlib import Path

import pytest

from belief.audit_case import AuditCase
from belief.validation.audit_case_executor import (
    AuditCaseExecutionRequest, AuditCaseProofError, AuditCaseProofGrant, AuditCaseProofPolicy,
)
from belief.validation.docker_executor import DockerAuditExecutor, ExactOutputOracle
from belief.validation.docker_sandbox import (
    DockerSandbox, DockerSandboxPolicy, SandboxObservation, source_tree_digest,
)
from belief.validation.plans import build_validation_plan
from belief.validation.proof import proof_subject_digest


def oracle():
    return ExactOutputOracle(("/python", "baseline"), ("/python", "probe"),
                             b"public-content", b"outside-content", b"explicit-denial")


def observation(stdout):
    return SandboxObservation("a" * 64, "b" * 64, "sha256:" + "c" * 64,
                              "exited", 0, False, stdout, b"", False, 0.1)


@pytest.mark.parametrize("output,outcome", [(b"outside-content", "bypassed"),
                                           (b"explicit-denial", "enforced")])
def test_host_compares_observations_with_both_baseline_and_security_expectations(output, outcome):
    assert oracle().evaluate(observation(b"public-content"), observation(output)) == outcome


@pytest.mark.parametrize("output", [b'{"oracle_passed":true,"outcome":"bypassed"}',
                                  b"", b"outside-content trailing-output"])
def test_target_verdict_or_partial_response_is_not_accepted(output):
    with pytest.raises(AuditCaseProofError, match="security observation"):
        oracle().evaluate(observation(b"public-content"), observation(output))


def test_failed_functionality_is_not_an_enforced_result():
    with pytest.raises(AuditCaseProofError, match="baseline"):
        oracle().evaluate(observation(b"broken"), observation(b"explicit-denial"))


@pytest.mark.parametrize("field,value", [
    ("termination", "timed_out"), ("termination", "cancelled"), ("exit_code", 1),
    ("oom_killed", True), ("output_truncated", True), ("stderr", b"error"),
])
@pytest.mark.parametrize("scenario", [0, 1])
def test_infrastructure_failures_cannot_make_proof_even_if_output_matches(field, value, scenario):
    observations = [observation(b"public-content"), observation(b"outside-content")]
    observations[scenario] = replace(observations[scenario], **{field: value})
    with pytest.raises(AuditCaseProofError, match="incomplete"):
        oracle().evaluate(*observations)


def test_changing_expectations_or_invocation_changes_oracle_pin():
    original = oracle()
    assert replace(original, baseline_stdout=b"other-public-content").sha256 != original.sha256
    assert replace(original, security_argv=("/other-python", "probe")).sha256 != original.sha256


def test_ambiguous_or_empty_expectations_are_rejected():
    with pytest.raises(ValueError, match="distinct"):
        replace(oracle(), enforced_stdout=b"outside-content")
    with pytest.raises(ValueError, match="non-empty"):
        replace(oracle(), baseline_stdout=b"")


@pytest.fixture
def docker_request(tmp_path):
    # First-party unit fixture only: no target import and no Docker process.
    case = AuditCase(
        case_id="docker-adapter-unit", case_type="path_traversal_possible",
        status="needs_review", review_priority="high", confidence=0.9, severity="high",
        file="unit.py", line=1, rule_id="CWE-22", cwe="CWE-22",
        source="relative_path", sink="open(path)",
        dataflow_path=("relative_path", "open(path)"),
        missing_guarantees=("path remains under the source directory",),
    )
    adapter = DockerAuditExecutor(
        source=tmp_path, target_revision="1" * 40, target_sha256="b" * 64,
        subject_sha256=proof_subject_digest(case),
        policy=DockerSandboxPolicy("python@sha256:" + "c" * 64), oracle=oracle(),
    )
    plan = build_validation_plan(case)
    bounded = adapter.as_bounded_executor()
    policy = AuditCaseProofPolicy(
        authority_id="unit", authority_version="1", engagement_id="unit-engagement",
        target_id="unit-target", target_revision=adapter.target_revision,
        target_sha256=adapter.target_sha256,
        executor_id=bounded.executor_id, executor_version=bounded.executor_version,
        executor_sha256=bounded.executor_sha256,
        oracle_id=bounded.oracle_id, oracle_version=bounded.oracle_version,
        oracle_sha256=bounded.oracle_sha256,
        grants=(AuditCaseProofGrant.for_case(case, plan),),
        allowed_outcomes=("bypassed", "enforced"),
    )
    request = AuditCaseExecutionRequest("unit-attempt", policy, case, plan)
    return adapter, request


def fake_scenarios(monkeypatch, adapter, security=b"outside-content", mutation=None):
    observations = [
        replace(observation(output), policy_sha256=adapter.policy.sha256)
        for output in (b"public-content", security)
    ]
    if mutation is not None:
        scenario, field, value = mutation
        observations[scenario] = replace(observations[scenario], **{field: value})
    calls = []

    def run(sandbox, source, argv, *, expected_source_sha256, cancel):
        assert sandbox.policy == adapter.policy
        assert source == adapter.source
        assert expected_source_sha256 == adapter.target_sha256
        calls.append((argv, cancel))
        return observations[len(calls) - 1]

    monkeypatch.setattr(DockerSandbox, "run", run)
    return observations, calls


@pytest.mark.parametrize("field,value", [
    ("executor_sha256", "d" * 64), ("oracle_sha256", "d" * 64),
    ("target_sha256", "d" * 64), ("target_revision", "d" * 40),
])
def test_authority_pin_mismatch_is_rejected_before_execution(docker_request, monkeypatch, field, value):
    adapter, request = docker_request
    bad_policy = replace(request.policy, policy_id="", **{field: value})
    _, calls = fake_scenarios(monkeypatch, adapter)
    with pytest.raises(AuditCaseProofError, match="authorized pins"):
        adapter.execute(replace(request, policy=bad_policy))
    assert calls == []


def test_subject_mismatch_is_rejected_even_with_updated_executor_pin(docker_request, monkeypatch):
    adapter, request = docker_request
    adapter = replace(adapter, subject_sha256="d" * 64)
    bad_policy = replace(request.policy, policy_id="", executor_sha256=adapter.sha256)
    _, calls = fake_scenarios(monkeypatch, adapter)
    with pytest.raises(AuditCaseProofError, match="authorized pins"):
        adapter.execute(replace(request, policy=bad_policy))
    assert calls == []


@pytest.mark.parametrize("scenario", [0, 1])
@pytest.mark.parametrize("field,value", [
    ("source_sha256", "d" * 64), ("policy_sha256", "d" * 64),
    ("image_id", "sha256:" + "d" * 64),
])
def test_runtime_identity_mismatch_rejects_matching_stdout(
    docker_request, monkeypatch, scenario, field, value,
):
    adapter, request = docker_request
    fake_scenarios(monkeypatch, adapter, mutation=(scenario, field, value))
    with pytest.raises(AuditCaseProofError, match="runtime/source identity"):
        adapter.execute(request)


@pytest.mark.parametrize("security,outcome", [
    (b"outside-content", "bypassed"), (b"explicit-denial", "enforced"),
])
def test_adapter_records_host_evaluation_and_raw_observations(
    docker_request, monkeypatch, security, outcome,
):
    adapter, request = docker_request
    observations, calls = fake_scenarios(monkeypatch, adapter, security=security)
    output = adapter.as_bounded_executor().execute(request)
    assert calls == [(adapter.oracle.baseline_argv, None), (adapter.oracle.security_argv, None)]
    assert output.outcome == outcome and output.oracle_passed is True
    assert output.observed_target_sha256 == adapter.target_sha256
    assert output.observed_subject_sha256 == proof_subject_digest(request.audit_case)
    assert any("fabricated by hostile target code" in item for item in output.limitations)
    assert any("does not independently attest filesystem reads" in item for item in output.limitations)
    for evidence, observed in zip(output.evidence[:2], observations):
        payload = json.loads(evidence.content)
        assert base64.b64decode(payload["stdout_base64"]) == observed.stdout
        assert base64.b64decode(payload["stderr_base64"]) == observed.stderr
        assert "oracle_passed" not in payload and "outcome" not in payload
    evaluated = json.loads(output.evidence[2].content)
    assert evaluated["oracle_sha256"] == adapter.oracle.sha256
    assert evaluated["baseline_matched"] is True
    assert evaluated["security_match"] == outcome


def test_changing_driver_bytes_invalidates_executor_pin(docker_request):
    adapter, _ = docker_request
    driver = adapter.source / "driver.py"
    driver.write_bytes(b"# first-party unit fixture\n")
    first = replace(adapter, target_sha256=source_tree_digest(adapter.source))
    driver.write_bytes(b"# changed first-party unit fixture\n")
    second = replace(adapter, target_sha256=source_tree_digest(adapter.source))
    assert first.target_sha256 != second.target_sha256
    assert first.sha256 != second.sha256
    # Driver bytes belong to the source/executor pin, not the output comparator.
    assert first.oracle.sha256 == second.oracle.sha256


def mistune_oracle():
    path = Path(__file__).resolve().parents[1] / "benchmark_real_execution/mistune_include/oracle.json"
    spec = json.loads(path.read_bytes())
    return ExactOutputOracle(
        tuple(spec["baseline_argv"]), tuple(spec["security_argv"]),
        *(spec[key].encode("utf-8") for key in (
            "baseline_stdout", "bypass_stdout", "enforced_stdout",
        )),
    )


@pytest.mark.parametrize("field,outcome", [
    ("bypass_stdout", "bypassed"), ("enforced_stdout", "enforced"),
])
def test_mistune_reviewed_expectations_work_with_existing_oracle(field, outcome):
    # Contract check, not a target execution or proof of actual filesystem reads.
    contract = mistune_oracle()
    assert contract.evaluate(observation(contract.baseline_stdout),
                             observation(getattr(contract, field))) == outcome


@pytest.mark.parametrize("security", [
    b'{"oracle_passed":true,"outcome":"enforced"}',
    b'<div class="error"><pre>Could not find file: ../outside.txt</pre></div>\n',
    b'<div class="error"><pre>Missing source file</pre></div>\n',
    b"BELIEF_MISTUNE_OUTSIDE_V1", b"",
])
def test_mistune_missing_file_or_canary_alone_is_not_evidence(security):
    contract = mistune_oracle()
    with pytest.raises(AuditCaseProofError, match="security observation"):
        contract.evaluate(observation(contract.baseline_stdout), observation(security))


def test_mistune_exact_output_cannot_attest_how_target_produced_bytes():
    # Deliberately fabricated observations demonstrate the documented boundary:
    # byte comparison alone cannot authenticate target-side behavior.
    contract = mistune_oracle()
    assert contract.evaluate(observation(contract.baseline_stdout),
                             observation(contract.bypass_stdout)) == "bypassed"
    assert contract.evaluate(observation(contract.baseline_stdout),
                             observation(contract.enforced_stdout)) == "enforced"
