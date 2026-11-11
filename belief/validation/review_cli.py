"""File interfaces for exact attribution and explicitly trusted signatures."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from belief.audit_case import AuditCase
from belief.json_contracts import load_json_file, strict_json_dumps, strict_json_loads
from belief.validation.attestation import (
    MAX_ENVELOPE_BYTES, AttestationError, StatementExpectation, _crypto,
    sign_statement, verify_statement_envelope,
)
from belief.validation.localization_v2 import (
    LOCALIZATION_ORACLE_SCHEMA_VERSION, LOCALIZATION_SCHEMA_VERSION,
    MAX_SOURCE_BYTES, LocalizationAnnotation, LocalizationError, SourceSnapshot, localize_cases,
)


def _bytes(path: str | Path, limit: int) -> bytes:
    source = Path(path)
    if source.stat().st_size > limit:
        raise ValueError("input exceeds size limit")
    with source.open("rb") as handle:
        value = handle.read(limit + 1)
    if len(value) > limit:
        raise ValueError("input exceeds size limit")
    return value


def _write(path: str | Path, payload: dict) -> None:
    encoded = (strict_json_dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if destination.read_bytes() == encoded:
            return
        raise ValueError("refusing to replace a different output")
    with destination.open("xb") as handle:
        handle.write(encoded)


def attest_files(args) -> dict[str, Any]:
    if args.attest_command == "sign":
        statement = load_json_file(args.statement, max_bytes=MAX_ENVELOPE_BYTES // 2)
        envelope = sign_statement(statement, _bytes(args.private_key, 65536))
        _write(args.output, envelope)
        return {"output": str(Path(args.output).resolve()), "signed": True,
                "proof_authority_granted": False}
    if args.attest_command != "verify":
        raise AttestationError("choose attest sign or attest verify")
    trust = load_json_file(args.expectations, max_bytes=65536)
    fields = {"schema_version", "statement_sha256", "subject_name", "subject_sha256", "verifier_id", "policies"}
    if (not isinstance(trust, dict) or set(trust) != fields
            or trust["schema_version"] != "belief.statement_expectation.v1"
            or not isinstance(trust["policies"], list)):
        raise AttestationError("invalid independent expectation file")
    policies = []
    for item in trust["policies"]:
        if not isinstance(item, dict) or set(item) != {"uri", "sha256"}:
            raise AttestationError("invalid policy pin")
        policies.append((item["uri"], item["sha256"]))
    expected = StatementExpectation(trust["statement_sha256"], trust["subject_name"],
                                    trust["subject_sha256"], trust["verifier_id"], tuple(policies))
    _, serialization, _, public_type = _crypto()
    public_keys = []
    for path in args.trusted_key:
        try:
            key = serialization.load_pem_public_key(_bytes(path, 65536))
        except (ValueError, TypeError) as exc:
            raise AttestationError("invalid independently trusted public PEM key") from exc
        if not isinstance(key, public_type):
            raise AttestationError("only Ed25519 public keys are supported")
        public_keys.append(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    result = verify_statement_envelope(_bytes(args.envelope, MAX_ENVELOPE_BYTES), public_keys, expected=expected)
    return result.to_dict()


def localize_files(args) -> dict[str, Any]:
    oracle_bytes = _bytes(args.oracle, 4 * 1024 * 1024)
    oracle = strict_json_loads(oracle_bytes)
    if (not isinstance(oracle, dict) or set(oracle) != {"schema_version", "annotations"}
            or oracle["schema_version"] != LOCALIZATION_ORACLE_SCHEMA_VERSION
            or not isinstance(oracle["annotations"], list)
            or not 1 <= len(oracle["annotations"]) <= 1024):
        raise LocalizationError("invalid separately frozen localization v2 oracle")
    annotations = [LocalizationAnnotation.from_dict(value) for value in oracle["annotations"]]
    identities = [strict_json_dumps(value.to_dict(), sort_keys=True) for value in annotations]
    if len(set(identities)) != len(identities):
        raise LocalizationError("duplicate annotations would inflate the denominator")
    audit_bytes = _bytes(args.audit, 64 * 1024 * 1024) if args.audit else None
    cases = None
    if audit_bytes is not None:
        audit = strict_json_loads(audit_bytes)
        if not isinstance(audit, dict) or not isinstance(audit.get("audit_cases"), list) or len(audit["audit_cases"]) > 4096:
            raise LocalizationError("audit input must retain full audit_cases")
        cases = [AuditCase.from_dict(value) for value in audit["audit_cases"]]
    root = Path(args.source_root).resolve(strict=True)
    if not root.is_dir():
        raise LocalizationError("source root must be a directory")
    results = []
    for annotation in annotations:
        source = root.joinpath(*annotation.path.split("/"))
        # Preserve failures in the denominator; do not search by basename or
        # follow a source link into a different checkout.
        try:
            for component in (source, *source.parents):
                if component == root:
                    break
                if component.is_symlink() or getattr(component, "is_junction", lambda: False)():
                    raise LocalizationError("source paths cannot contain links")
                if component.name not in {entry.name for entry in component.parent.iterdir()}:
                    raise LocalizationError("source path case differs from pinned path")
            if not source.resolve(strict=True).is_relative_to(root):
                raise LocalizationError("source is outside pinned root")
            snapshot = SourceSnapshot(annotation.path, _bytes(source, MAX_SOURCE_BYTES))
            result = localize_cases(annotation, snapshot, cases)
        except (OSError, ValueError) as exc:
            result = {"schema_version": LOCALIZATION_SCHEMA_VERSION, "annotation": annotation.to_dict(),
                      "state": "not_comparable", "reason": type(exc).__name__,
                      "annotation_count": 1, "localized_count": 0, "exploitability_assessed": False}
        results.append(result)
    bundle = {"schema_version": LOCALIZATION_SCHEMA_VERSION,
              "oracle_sha256": hashlib.sha256(oracle_bytes).hexdigest(),
              "audit_sha256": hashlib.sha256(audit_bytes).hexdigest() if audit_bytes is not None else None,
              "annotation_count": len(annotations),
              "localized_count": sum(item["localized_count"] for item in results),
              "results": results, "exploitability_assessed": False}
    bundle["deterministic_digest"] = hashlib.sha256(
        strict_json_dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    _write(args.output, bundle)
    return {key: value for key, value in bundle.items() if key != "results"}


def configure_review_commands(sub, parser_class) -> None:
    attest = sub.add_parser("attest", help="Sign or verify explicitly trusted in-toto statements")
    commands = attest.add_subparsers(dest="attest_command", parser_class=parser_class, required=True)
    sign = commands.add_parser("sign", help="Sign with an operator-supplied Ed25519 PEM key")
    sign.add_argument("--statement", required=True)
    sign.add_argument("--private-key", required=True)
    sign.add_argument("--output", required=True)
    verify = commands.add_parser("verify", help="Verify against independently pinned content and public keys")
    verify.add_argument("--envelope", required=True)
    verify.add_argument("--trusted-key", action="append", required=True)
    verify.add_argument("--expectations", required=True)
    localize = sub.add_parser("localize", help="Measure exact static attribution with a separate v2 oracle")
    localize.add_argument("--oracle", required=True)
    localize.add_argument("--audit", help="Optional imported audit; exact paths are independently reanalyzed")
    localize.add_argument("--source-root", required=True)
    localize.add_argument("--output", required=True)
