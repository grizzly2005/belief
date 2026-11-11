"""Host-owned exact-output oracle binding Docker observations to AuditCase.

The operator reviews and pins the driver and expected *behavioral observations*.
The target is never allowed to supply a verdict or select its own oracle. This
adapter is suitable for a bounded, deterministic scenario, not arbitrary scans.
Exact bytes do not authenticate target-side behavior: this contract assumes a
reviewed, pinned target and driver, not code trying to fabricate observations.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import threading

from . import docker_sandbox
from .audit_case_executor import (
    AuditCaseEvidence,
    AuditCaseExecutionRequest,
    AuditCaseExecutorOutput,
    AuditCaseProofError,
    BoundedAuditCaseExecutor,
)
from .docker_sandbox import DockerSandbox, DockerSandboxPolicy, SandboxObservation
from .proof import proof_subject_digest


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class ExactOutputOracle:
    """Reviewed scenario contract. All three observations must be distinct."""

    baseline_argv: tuple[str, ...]
    security_argv: tuple[str, ...]
    baseline_stdout: bytes
    bypass_stdout: bytes
    enforced_stdout: bytes

    def __post_init__(self) -> None:
        for argv in (self.baseline_argv, self.security_argv):
            if type(argv) is not tuple or not argv or any(type(arg) is not str for arg in argv):
                raise ValueError("scenario invocations must be immutable string tuples")
        outputs = (self.baseline_stdout, self.bypass_stdout, self.enforced_stdout)
        if any(type(value) is not bytes or not 0 < len(value) <= 64 * 1024 for value in outputs):
            raise ValueError("oracle requires bounded non-empty byte observations")
        if len(set(outputs)) != 3:
            raise ValueError("baseline and security observations must be distinct")

    @property
    def sha256(self) -> str:
        # Bind both oracle implementation and reviewed scenario expectations.
        payload = {
            "schema": "belief.exact_output_oracle.v1",
            "implementation_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "baseline_argv": self.baseline_argv,
            "security_argv": self.security_argv,
            "outputs": [base64.b64encode(b).decode("ascii") for b in (
                self.baseline_stdout, self.bypass_stdout, self.enforced_stdout,
            )],
        }
        return hashlib.sha256(_canonical(payload)).hexdigest()

    def evaluate(self, baseline: SandboxObservation, security: SandboxObservation) -> str:
        for observation in (baseline, security):
            if (observation.termination != "exited" or observation.exit_code != 0
                    or observation.oom_killed or observation.output_truncated or observation.stderr):
                raise AuditCaseProofError("incomplete sandbox observation is not oracle evidence")
        if baseline.stdout != self.baseline_stdout:
            raise AuditCaseProofError("functional baseline did not match the pinned oracle")
        if security.stdout == self.bypass_stdout:
            return "bypassed"
        if security.stdout == self.enforced_stdout:
            return "enforced"
        raise AuditCaseProofError("security observation did not match the pinned oracle")


@dataclass(frozen=True)
class DockerAuditExecutor:
    """Pinned host configuration; none of these fields come from target output."""

    source: Path
    target_revision: str
    target_sha256: str
    subject_sha256: str
    policy: DockerSandboxPolicy
    oracle: ExactOutputOracle

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", self.target_revision):
            raise ValueError("target revision must be a full immutable revision")
        if any(not re.fullmatch(r"[0-9a-f]{64}", value)
               for value in (self.target_sha256, self.subject_sha256)):
            raise ValueError("target and subject require SHA-256 pins")

    @property
    def sha256(self) -> str:
        payload = {
            "schema": "belief.docker_audit_executor.v1",
            "sandbox_sha256": hashlib.sha256(Path(docker_sandbox.__file__).read_bytes()).hexdigest(),
            "adapter_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "sandbox_policy": self.policy.sha256,
            "oracle": self.oracle.sha256,
            "target_revision": self.target_revision,
            "target_sha256": self.target_sha256,
            "subject_sha256": self.subject_sha256,
        }
        return hashlib.sha256(_canonical(payload)).hexdigest()

    def as_bounded_executor(self, *, cancel: threading.Event | None = None) -> BoundedAuditCaseExecutor:
        return BoundedAuditCaseExecutor(
            executor_id="docker-exact-output", executor_version="1",
            executor_sha256=self.sha256,
            oracle_id="host-exact-output", oracle_version="1",
            oracle_sha256=self.oracle.sha256,
            callback=lambda request: self.execute(request, cancel=cancel),
        )

    def execute(self, request: AuditCaseExecutionRequest, *, cancel=None) -> AuditCaseExecutorOutput:
        p = request.policy
        if (p.executor_sha256 != self.sha256 or p.oracle_sha256 != self.oracle.sha256
                or p.target_revision != self.target_revision or p.target_sha256 != self.target_sha256
                or proof_subject_digest(request.audit_case) != self.subject_sha256):
            raise AuditCaseProofError("Docker executor does not match the authorized pins")
        sandbox = DockerSandbox(self.policy)
        observations = tuple(sandbox.run(
            self.source, argv, expected_source_sha256=self.target_sha256, cancel=cancel,
        ) for argv in (self.oracle.baseline_argv, self.oracle.security_argv))
        if any(o.source_sha256 != self.target_sha256 or o.policy_sha256 != self.policy.sha256
               for o in observations) or observations[0].image_id != observations[1].image_id:
            raise AuditCaseProofError("observed runtime/source identity changed between scenarios")
        outcome = self.oracle.evaluate(*observations)
        evidence = []
        for name, observation in zip(("baseline", "security"), observations):
            payload = asdict(observation)
            for field in ("stdout", "stderr"):
                payload[field + "_base64"] = base64.b64encode(payload.pop(field)).decode("ascii")
            evidence.append(AuditCaseEvidence(
                "docker-" + name, "observation", _canonical(payload), "application/json",
            ))
        evidence.append(AuditCaseEvidence(
            "host-oracle", "oracle", _canonical({
                "schema": "belief.exact_output_evaluation.v1",
                "oracle_sha256": self.oracle.sha256, "baseline_matched": True,
                "security_match": outcome, "sandbox_policy_sha256": self.policy.sha256,
            }), "application/json",
        ))
        return AuditCaseExecutorOutput(
            outcome=outcome, oracle_passed=True,
            observed_target_revision=self.target_revision,
            observed_target_sha256=observations[0].source_sha256,
            observed_subject_sha256=self.subject_sha256,
            method="docker/host-exact-output",
            reason="Functional baseline and security response matched the host-pinned scenario.",
            evidence=tuple(evidence), limitations=(
                "Only the pinned scenario and configuration are evaluated.",
                "Expected bytes can be fabricated by hostile target code; source and driver require review.",
                "Output equality does not independently attest filesystem reads or absence of reads.",
                "The operator controls the oracle, host and Docker daemon.",
                "This result is not a detector generalization score.",
            ),
        )
