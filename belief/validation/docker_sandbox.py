"""Bounded Linux Docker execution; observations are never proof verdicts.

The operator chooses an immutable runtime and a trusted invocation. Targets
cannot provide Docker options, mounts or oracle results through this interface.
This is an OS-container boundary, not protection against a compromised kernel
or Docker daemon. Run on Linux (including a Linux daemon managed from WSL).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass


class SandboxError(RuntimeError):
    """The sandbox could not establish or maintain the required boundary."""


@dataclass(frozen=True)
class DockerSandboxPolicy:
    image: str
    timeout_seconds: int = 15
    memory_bytes: int = 256 * 1024 * 1024
    tmpfs_bytes: int = 32 * 1024 * 1024
    pids: int = 32
    nano_cpus: int = 1_000_000_000
    max_output_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[0-9a-f]{64}", self.image):
            raise ValueError("image must use an immutable repository digest")
        bounds = {
            "timeout_seconds": (1, 300),
            "memory_bytes": (32 * 1024 * 1024, 2 * 1024**3),
            "tmpfs_bytes": (1024 * 1024, 256 * 1024 * 1024),
            "pids": (1, 128),
            "nano_cpus": (100_000_000, 2_000_000_000),
            "max_output_bytes": (1, 1024 * 1024),
        }
        for name, (minimum, maximum) in bounds.items():
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"invalid bounded policy field: {name}")

    @property
    def sha256(self) -> str:
        payload = {"schema": "belief.docker_sandbox_policy.v1", **asdict(self)}
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class SandboxObservation:
    """Host-measured execution facts. No oracle_passed or vulnerability field."""

    policy_sha256: str
    source_sha256: str
    image_id: str
    termination: str
    exit_code: int
    oom_killed: bool
    stdout: bytes
    stderr: bytes
    output_truncated: bool
    elapsed_seconds: float


def source_tree_digest(root: Path) -> str:
    """Hash a bounded immutable source tree; reject links and special files."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise SandboxError("source must be a real directory")
    entries = []
    total = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            if Path(current, name).is_symlink():
                raise SandboxError("source directory links are not allowed")
        for name in sorted(files):
            path = Path(current, name)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise SandboxError("source links and special files are not allowed")
            total += info.st_size
            if total > 64 * 1024 * 1024 or len(entries) >= 4096:
                raise SandboxError("source exceeds snapshot limits")
            # Linux O_NOFOLLOW closes the final-component symlink race.
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as stream:
                content = stream.read(64 * 1024 * 1024 + 1)
            if len(content) != info.st_size:
                raise SandboxError("source changed during capture")
            entries.append((path.relative_to(root).as_posix(), hashlib.sha256(content).hexdigest()))
    return hashlib.sha256(json.dumps(sorted(entries), separators=(",", ":")).encode()).hexdigest()


class DockerSandbox:
    def __init__(self, policy: DockerSandboxPolicy, *, docker: str = "docker") -> None:
        self.policy = policy
        self.docker = docker

    def _control(self, *args: str, timeout: float = 10) -> str:
        try:
            result = subprocess.run(
                [self.docker, *args], capture_output=True, timeout=max(0.01, timeout),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxError("Docker control operation failed") from exc
        if result.returncode:
            raise SandboxError(f"Docker {args[0]} failed (exit {result.returncode})")
        return result.stdout.decode("utf-8", errors="strict").strip()

    def _create_args(self, name: str, source: Path, argv: tuple[str, ...]) -> list[str]:
        p = self.policy
        if not argv or not isinstance(argv[0], str) or not argv[0].startswith("/") or len(argv) > 64:
            raise SandboxError("an explicit absolute executable is required")
        if any(not isinstance(arg, str) or "\0" in arg or len(arg) > 65536 for arg in argv):
            raise SandboxError("invalid invocation argument")
        if "," in str(source) or "\n" in str(source):
            raise SandboxError("source path cannot be encoded as a Docker mount")
        return [
            "create", "--name", name, "--pull=never",
            "--label", "belief.sandbox=" + name,
            "--network=none", "--read-only", "--user=65534:65534",
            "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--memory", str(p.memory_bytes), "--memory-swap", str(p.memory_bytes),
            "--pids-limit", str(p.pids), "--cpus", str(p.nano_cpus / 1_000_000_000),
            "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={p.tmpfs_bytes},mode=1777",
            "--mount", f"type=bind,src={source},dst=/target,readonly",
            "--workdir=/target", "--env=PYTHONDONTWRITEBYTECODE=1",
            "--env=PYTHONNOUSERSITE=1", "--log-driver=none",
            "--entrypoint", argv[0], p.image, *argv[1:],
        ]

    def _verify(self, info: dict, name: str, source: Path, image_id: str) -> None:
        host, config = info["HostConfig"], info["Config"]
        p = self.policy
        mounts = info.get("Mounts", [])
        if not (
            info["Image"] == image_id
            and config["Labels"].get("belief.sandbox") == name
            and config["User"] == "65534:65534"
            and host["NetworkMode"] == "none" and host["ReadonlyRootfs"] is True
            and host["Privileged"] is False and host.get("CapAdd") in (None, [])
            and "ALL" in [item.upper() for item in host["CapDrop"]]
            and "no-new-privileges:true" in host["SecurityOpt"]
            and not any("unconfined" in item for item in host["SecurityOpt"])
            and host["Memory"] == p.memory_bytes and host["MemorySwap"] == p.memory_bytes
            and host["PidsLimit"] == p.pids and host["NanoCpus"] == p.nano_cpus
            and host.get("LogConfig", {}).get("Type") == "none"
            and host.get("Tmpfs") == {
                "/tmp": f"rw,noexec,nosuid,nodev,size={p.tmpfs_bytes},mode=1777"
            }
            and host.get("PidMode", "") == "" and host.get("IpcMode") == "private"
            and not host.get("Devices") and not host.get("DeviceRequests")
            and len(mounts) == 1 and mounts[0]["Type"] == "bind"
            and mounts[0]["Source"] == str(source) and mounts[0]["Destination"] == "/target"
            and mounts[0]["RW"] is False
        ):
            raise SandboxError("created container does not match isolation policy")

    def run(
        self, source: Path, argv: tuple[str, ...], *, expected_source_sha256: str,
        cancel: threading.Event | None = None,
    ) -> SandboxObservation:
        if os.name != "posix":
            raise SandboxError("run the Docker sandbox on Linux or inside WSL")
        if cancel is not None and cancel.is_set():
            raise SandboxError("execution cancelled before creation")
        if Path(source).is_symlink():
            raise SandboxError("source root cannot be a link")
        source = Path(source).resolve(strict=True)
        before = source_tree_digest(source)
        if before != expected_source_sha256:
            raise SandboxError("source digest mismatch")
        started = time.monotonic()
        deadline = started + self.policy.timeout_seconds
        name = "belief-sandbox-" + uuid.uuid4().hex
        args = self._create_args(name, source, argv)
        image = json.loads(self._control(
            "image", "inspect", self.policy.image, timeout=self._remaining(deadline)
        ))[0]
        if image.get("Os") != "linux" or image.get("Config", {}).get("Volumes"):
            raise SandboxError("Linux image without implicit volumes is required")
        image_id = image["Id"]
        create_attempted = False
        try:
            create_attempted = True
            self._control(*args, timeout=self._remaining(deadline))
            info = json.loads(self._control("inspect", name, timeout=self._remaining(deadline)))[0]
            self._verify(info, name, source, image_id)
            self._remaining(deadline)
            if cancel is not None and cancel.is_set():
                raise SandboxError("execution cancelled before start")
            stdout, stderr, termination, truncated = self._attach(name, deadline, cancel)
            state = json.loads(self._control("inspect", name))[0]["State"]
            if state["Running"] or state["StartedAt"].startswith("0001-"):
                raise SandboxError("container did not finish an observed execution")
            if source_tree_digest(source) != before:
                raise SandboxError("source changed during execution")
            return SandboxObservation(
                self.policy.sha256, before, image_id, termination, state["ExitCode"],
                state["OOMKilled"], stdout, stderr, truncated, time.monotonic() - started,
            )
        finally:
            if create_attempted:
                self._cleanup(name)

    @staticmethod
    def _remaining(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SandboxError("execution deadline expired during setup")
        return remaining

    def _cleanup(self, name: str) -> None:
        # A create timeout may still have created a daemon-side container.
        container = self._control("container", "ls", "-aq", "--filter", f"name=^/{name}$")
        if not container:
            return
        info = json.loads(self._control("inspect", container))[0]
        if info.get("Config", {}).get("Labels", {}).get("belief.sandbox") != name:
            raise SandboxError("refusing cleanup of a container not owned by this invocation")
        self._control("rm", "--force", container)
        if self._control("container", "ls", "-aq", "--filter", f"name=^/{name}$"):
            raise SandboxError("container cleanup could not be confirmed")

    def _stop(self, name: str) -> None:
        try:
            self._control("kill", name)
        except SandboxError:
            # Natural exit may race the host limit. Accept only an observed stop.
            state = json.loads(self._control("inspect", name))[0]["State"]
            if state["Running"]:
                raise SandboxError("container stop could not be confirmed")

    def _attach(self, name: str, deadline: float, cancel: threading.Event | None):
        process = subprocess.Popen(
            [self.docker, "start", "--attach", name], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        )
        buffers = [bytearray(), bytearray()]
        lock = threading.Lock()
        exceeded = threading.Event()

        def read(pipe, index):
            while chunk := pipe.read(4096):
                with lock:
                    available = self.policy.max_output_bytes - sum(map(len, buffers))
                    buffers[index].extend(chunk[:available])
                    if len(chunk) > available:
                        exceeded.set()
            pipe.close()

        readers = [threading.Thread(target=read, args=(pipe, i), daemon=True)
                   for i, pipe in enumerate((process.stdout, process.stderr))]
        for reader in readers:
            reader.start()
        termination = "exited"
        try:
            while process.poll() is None:
                if exceeded.is_set():
                    termination = "output_limit"
                elif cancel is not None and cancel.is_set():
                    termination = "cancelled"
                elif time.monotonic() >= deadline:
                    termination = "timed_out"
                if termination != "exited":
                    self._stop(name)
                    break
                time.sleep(0.01)
            process.wait(timeout=10)
            for reader in readers:
                reader.join(timeout=2)
            if any(reader.is_alive() for reader in readers):
                raise SandboxError("output reader did not terminate")
            if exceeded.is_set() and termination == "exited":
                termination = "output_limit"
            return bytes(buffers[0]), bytes(buffers[1]), termination, exceeded.is_set()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
