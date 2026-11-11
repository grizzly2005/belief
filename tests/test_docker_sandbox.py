"""Policy/unit checks; live Docker acceptance is a separate explicit gate."""

from pathlib import Path
import json
import threading

import pytest

from belief.validation.docker_sandbox import (
    DockerSandbox, DockerSandboxPolicy, SandboxError, SandboxObservation,
    source_tree_digest,
)


IMAGE = "python@sha256:" + "a" * 64


@pytest.mark.parametrize("image", ["python:latest", "python:3.12", "sha256:" + "a" * 64])
def test_mutable_or_unqualified_image_is_rejected(image):
    with pytest.raises(ValueError):
        DockerSandboxPolicy(image)


@pytest.mark.parametrize("field,value", [
    ("timeout_seconds", 0), ("timeout_seconds", True), ("timeout_seconds", 301),
    ("memory_bytes", -1), ("max_output_bytes", 2**30), ("pids", 0),
])
def test_unbounded_or_ambiguous_resource_values_are_rejected(field, value):
    with pytest.raises(ValueError):
        DockerSandboxPolicy(IMAGE, **{field: value})


def test_policy_digest_binds_image_and_limits():
    policy = DockerSandboxPolicy(IMAGE)
    assert policy.sha256 == DockerSandboxPolicy(IMAGE).sha256
    assert policy.sha256 != DockerSandboxPolicy(IMAGE, timeout_seconds=16).sha256
    assert policy.sha256 != DockerSandboxPolicy("python@sha256:" + "b" * 64).sha256


def test_source_digest_changes_with_bytes_or_relative_name(tmp_path):
    a = tmp_path / "file.py"
    a.write_bytes(b"pass\n")
    first = source_tree_digest(tmp_path)
    a.write_bytes(b"print('changed')\n")
    assert source_tree_digest(tmp_path) != first
    a.write_bytes(b"pass\n")
    a.rename(tmp_path / "other.py")
    assert source_tree_digest(tmp_path) != first


def test_symlink_is_not_included_as_source(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("pass")
    try:
        (tmp_path / "alias.py").symlink_to(target)
    except OSError:
        pytest.skip("symlink creation unavailable")
    with pytest.raises(SandboxError, match="links"):
        source_tree_digest(tmp_path)


def test_command_keeps_target_arguments_separate_from_docker_options():
    sandbox = DockerSandbox(DockerSandboxPolicy(IMAGE))
    args = sandbox._create_args("owned", Path("/local/source"), ("/usr/local/bin/python", "--privileged"))
    assert args.index(IMAGE) < args.index("--privileged")
    for expected in ["--network=none", "--read-only", "--cap-drop=ALL", "--pull=never"]:
        assert expected in args
    assert f"type=bind,src={Path('/local/source')},dst=/target,readonly" in args
    assert "--log-driver=none" in args


def test_observation_has_no_self_asserted_oracle_verdict():
    assert "oracle_passed" not in SandboxObservation.__dataclass_fields__
    assert "outcome" not in SandboxObservation.__dataclass_fields__


def test_bad_command_or_mount_does_not_reach_docker():
    sandbox = DockerSandbox(DockerSandboxPolicy(IMAGE))
    with pytest.raises(SandboxError):
        sandbox._create_args("owned", Path("/x,y"), ("/usr/bin/python",))
    with pytest.raises(SandboxError):
        sandbox._create_args("owned", Path("/source"), ("python",))


@pytest.mark.parametrize("running", [True, False])
def test_stop_race_requires_observed_stopped_container(monkeypatch, running):
    sandbox = DockerSandbox(DockerSandboxPolicy(IMAGE))
    calls = []

    def control(*args):
        calls.append(args)
        if args[0] == "kill":
            raise SandboxError("already exited or failed")
        return json.dumps([{"State": {"Running": running}}])

    monkeypatch.setattr(sandbox, "_control", control)
    if running:
        with pytest.raises(SandboxError, match="stop could not be confirmed"):
            sandbox._stop("owned")
    else:
        sandbox._stop("owned")
    assert calls == [("kill", "owned"), ("inspect", "owned")]


def test_cleanup_never_removes_container_with_foreign_label(monkeypatch):
    sandbox = DockerSandbox(DockerSandboxPolicy(IMAGE))
    calls = []

    def control(*args):
        calls.append(args)
        if args[0] == "container":
            return "foreign-id"
        return json.dumps([{"Config": {"Labels": {"belief.sandbox": "foreign"}}}])

    monkeypatch.setattr(sandbox, "_control", control)
    with pytest.raises(SandboxError, match="not owned"):
        sandbox._cleanup("owned")
    assert all(args[0] != "rm" for args in calls)


def test_precancel_never_reaches_docker(monkeypatch, tmp_path):
    sandbox = DockerSandbox(DockerSandboxPolicy(IMAGE))
    cancelled = threading.Event()
    cancelled.set()
    monkeypatch.setattr("belief.validation.docker_sandbox.os.name", "posix")
    monkeypatch.setattr(sandbox, "_control", lambda *a, **kw: pytest.fail("Docker called"))
    with pytest.raises(SandboxError, match="cancelled before creation"):
        sandbox.run(tmp_path, ("/bin/true",), expected_source_sha256="0" * 64, cancel=cancelled)
