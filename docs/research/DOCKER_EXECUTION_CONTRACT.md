# Docker execution boundary

This module is an explicit Linux execution backend. Its observations are evaluated
by a separate host-owned oracle. The reviewed Mistune development pilot now
connects it to AuditCase proof publication and the explicit `execute`/`replay`
script actions. The package CLI and MCP keep their existing fixture restrictions.

## Trust contract

The operator controls the daemon, immutable image digest, executable/arguments,
source tree and expected source hash. The source must not be modified by another
host process during execution. Content is hashed before and after; this detects
persistent changes but does not prevent a hostile host changing and restoring
bytes. A compromised host, daemon or kernel is outside this container boundary.
Output is untrusted observation: no `oracle_passed` or vulnerability verdict can
be provided by the target. `DockerAuditExecutor` evaluates the two observations
against exact host-pinned expectations and binds its identity, source revision,
image/policy and subject into the ledger.

The invocation requires a locally present Linux image by repository digest and
never pulls it. Implicit image volumes are rejected. The container runs with no
network, uid/gid 65534, read-only root and source, no capabilities, no privilege
escalation, bounded memory/swap/CPU/PIDs/tmpfs and combined stdout/stderr capture.
The default daemon seccomp profile must remain enabled by the operator; the
preflight used Docker 29.4.3 with the builtin profile. This is not a VM boundary.

The execution deadline includes image inspection and container creation after
source hashing. Stop/inspection/cleanup use separate bounded control operations
(10 seconds each); this is not an end-to-end wall deadline including cleanup.
Cleanup only removes the invocation's uniquely named, labelled container and
checks that it disappeared. A daemon failure raises an infrastructure error.
Pre-cancellation prevents start. Cancellation after start stops the container.
OOM/timeout/cancellation/truncated output cannot independently constitute proof.

## Verified on 2026-09-26

* Windows unit suite: 18 passed, 1 skipped (symlink creation unavailable).
* Ruff for module and tests: all checks passed.
* Controlled live WSL/Docker test with immutable image
  `python@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f`:
  read source succeeded; source/root writes blocked; uid 65534;
  NoNewPrivs=1; connection to documentation-only address 192.0.2.1 blocked;
  sleeping process timed out with exit 137; oversized stdout limited to 1024 bytes.
* An initial live test found a stop/exit race. A kill failure is now tolerated only
  when a fresh daemon inspection confirms the container is stopped. Regression
  tests cover both stopped and still-running states.
* Post-run query found no container bearing the `belief.sandbox` label.

These checks do not establish hostile-kernel isolation, successful OOM/PID-limit
enforcement, real-target validation, durable replay or independent detector recall.
Those gates remain open in `FUNCTIONAL_READINESS.md`.

## Verified on 2026-11-08

The existing image digest and both existing Mistune snapshots were reused, with
Docker 29.8.2 inside WSL. The four real invocations produced the expected public
baseline on each revision, `bypassed` on the vulnerable revision and `enforced`
on the corrected control. A fresh Linux process and then a Windows process
reconstructed the exact ledger generation and verified both authority bindings.
No container with the `belief.sandbox` label remained after execution.

The pilot does not add a hostile-output authentication boundary, a signature,
an independent detector evaluation, or an arbitrary-target execution interface.
The [real-source workflow](REAL_SOURCE_VALIDATION.md) gives the commands and pins.
