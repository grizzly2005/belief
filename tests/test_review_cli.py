"""Public CLI boundaries, including tamper rejection and missing-source counts."""

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from belief.validation.localization_v2 import LocalizationAnnotation, SourceSnapshot


ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.run([sys.executable, "-B", "-m", "belief", *map(str, args)], cwd=ROOT,
                          capture_output=True, text=True, timeout=30)


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_localize_cli_preserves_failed_sources_and_rejects_output_replacement(tmp_path):
    code = b"def handle(path):\n    open(path)\n"
    source = tmp_path / "app.py"
    source.write_bytes(code)
    snapshot = SourceSnapshot("app.py", code)
    annotation = LocalizationAnnotation("app.py", snapshot.sha256, "handle", 2, 4,
                                         "builtins.open", "path", "read", 1, 11, "path", "function_parameter")
    oracle = write(tmp_path / "oracle.json", {"schema_version": "belief.localization_oracle.v2",
                                              "annotations": [annotation.to_dict()]})
    audit = write(tmp_path / "audit.json", {"audit_cases": [case.to_dict() for case in snapshot.analyze()]})
    output = tmp_path / "localization.json"
    arguments = ("localize", "--oracle", oracle, "--audit", audit, "--source-root", tmp_path, "--output", output)
    result = run(*arguments)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["localized_count"] == 1
    first = output.read_bytes()
    assert json.loads(first)["audit_sha256"] == hashlib.sha256(audit.read_bytes()).hexdigest()
    assert run(*arguments).returncode == 0
    assert output.read_bytes() == first
    source.unlink()
    assert run(*arguments).returncode == 2
    assert output.read_bytes() == first
    missing = tmp_path / "missing.json"
    result = run(*arguments[:-1], missing)
    assert result.returncode == 0, result.stderr
    payload = json.loads(missing.read_bytes())
    assert payload["annotation_count"] == 1 and payload["localized_count"] == 0
    assert payload["results"][0]["state"] == "not_comparable"


def test_localize_cli_rejects_case_mismatch_on_every_platform(tmp_path):
    source_dir = tmp_path / "app"
    source_dir.mkdir()
    code = b"def handle(path):\n    open(path)\n"
    (source_dir / "view.py").write_bytes(code)
    snapshot = SourceSnapshot("App/view.py", code)
    annotation = LocalizationAnnotation(snapshot.path, snapshot.sha256, "handle", 2, 4,
                                         "builtins.open", "path", "read", 1, 11, "path", "function_parameter")
    oracle = write(tmp_path / "oracle.json", {"schema_version": "belief.localization_oracle.v2",
                                              "annotations": [annotation.to_dict()]})
    output = tmp_path / "result.json"
    result = run("localize", "--oracle", oracle, "--source-root", tmp_path, "--output", output)
    assert result.returncode == 0, result.stderr
    payload = json.loads(output.read_bytes())
    assert payload["localized_count"] == 0 and payload["annotation_count"] == 1


def test_attest_cli_signs_and_requires_independent_pins(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from belief.exporters.in_toto import serialize_in_toto_statement
    from belief.validation.attestation import StatementExpectation

    key = Ed25519PrivateKey.generate()
    private = tmp_path / "private.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public = tmp_path / "public.pem"
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [
        {"name": "fixture", "digest": {"sha256": "a" * 64}}],
        "predicateType": "https://in-toto.io/attestation/svr/v0.2", "predicate": {
            "verifier": {"id": "urn:test:verifier", "policies": [
                {"uri": "urn:test:policy", "digest": {"sha256": "b" * 64}}]}}}
    source = write(tmp_path / "statement.json", statement)
    expectation = StatementExpectation(hashlib.sha256(serialize_in_toto_statement(statement)).hexdigest(),
                                        "fixture", "a" * 64, "urn:test:verifier", (("urn:test:policy", "b" * 64),))
    pins = asdict(expectation)
    pins["schema_version"] = "belief.statement_expectation.v1"
    pins["policies"] = [{"uri": uri, "sha256": digest} for uri, digest in expectation.policies]
    trust = write(tmp_path / "trusted-pins.json", pins)
    envelope = tmp_path / "envelope.json"
    signed = run("attest", "sign", "--statement", source, "--private-key", private, "--output", envelope)
    assert signed.returncode == 0, signed.stderr
    assert "PRIVATE KEY" not in signed.stdout + signed.stderr
    args = ("attest", "verify", "--envelope", envelope, "--trusted-key", public, "--expectations", trust)
    verified = run(*args)
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["proof_authority_granted"] is False
    pins["subject_name"] = "different"
    write(trust, pins)
    refused = run(*args)
    assert refused.returncode == 2
    assert "subject pin mismatch" in refused.stderr
