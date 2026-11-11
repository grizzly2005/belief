"""Optional DSSE/Ed25519 authentication boundary; never a proof authority.

Keys and exact expected statement digests are supplied out of band. The
envelope cannot nominate a trusted key, policy or rollback generation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from belief.exporters.in_toto import (
    DSSE_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    SIMPLE_VERIFICATION_RESULT_TYPE,
    serialize_in_toto_statement,
)
from belief.json_contracts import StrictJSONError, strict_json_clone, strict_json_loads

MAX_ENVELOPE_BYTES = 4 * 1024 * 1024
MAX_SIGNATURES = 16
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class AttestationError(ValueError):
    """An authentication or explicit consumer-policy check failed."""


def _digest(value: str, name: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise AttestationError(f"{name} must be lowercase SHA-256")
    return value


@dataclass(frozen=True)
class StatementExpectation:
    """Trusted pins, obtained independently of the received envelope."""

    statement_sha256: str
    subject_name: str
    subject_sha256: str
    verifier_id: str
    policies: tuple[tuple[str, str], ...]

    def __post_init__(self):
        _digest(self.statement_sha256, "statement_sha256")
        _digest(self.subject_sha256, "subject_sha256")
        for name in ("subject_name", "verifier_id"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise AttestationError(f"{name} must be nonempty")
        if not isinstance(self.policies, tuple) or not self.policies:
            raise AttestationError("at least one independently pinned policy is required")
        uris = []
        for item in self.policies:
            if (not isinstance(item, tuple) or len(item) != 2
                    or not isinstance(item[0], str) or not item[0]):
                raise AttestationError("invalid policy pin")
            uris.append(item[0])
            _digest(item[1], "policy digest")
        if len(uris) != len(set(uris)):
            raise AttestationError("duplicate policy pins")


@dataclass(frozen=True)
class AuthenticatedStatement:
    """Exact authenticated bytes; the claimed proof state is not re-assessed."""

    payload: bytes
    accepted_key_ids: tuple[str, ...]

    @property
    def statement(self) -> dict[str, Any]:
        return strict_json_loads(self.payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "belief.authenticated_statement.v1",
            "authenticated": True,
            "statement_sha256": hashlib.sha256(self.payload).hexdigest(),
            "accepted_key_ids": list(self.accepted_key_ids),
            "proof_authority_granted": False,
        }


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding, using byte lengths."""
    if not isinstance(payload_type, str) or not isinstance(payload, bytes):
        raise AttestationError("PAE requires a string type and byte payload")
    encoded_type = payload_type.encode("utf-8")
    return (b"DSSEv1 " + str(len(encoded_type)).encode("ascii") + b" "
            + encoded_type + b" " + str(len(payload)).encode("ascii") + b" " + payload)


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey,
        )
    except ImportError as exc:
        raise AttestationError("install belief-sec[attestation] for Ed25519 support") from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def sign_statement(statement: Mapping[str, Any], private_key_pem: bytes) -> dict[str, Any]:
    """Sign exact serialized bytes with an operator-supplied PKCS8 PEM key."""
    _, serialization, private_type, _ = _crypto()
    try:
        key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise AttestationError("invalid unencrypted Ed25519 private PEM key") from exc
    if not isinstance(key, private_type):
        raise AttestationError("only Ed25519 private keys are supported")
    payload = serialize_in_toto_statement(statement)
    if len(payload) > MAX_ENVELOPE_BYTES // 2:
        raise AttestationError("statement exceeds payload limit")
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    signature = key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload))
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": hashlib.sha256(public).hexdigest(),
                        "sig": base64.b64encode(signature).decode("ascii")}],
    }


def _base64(value: Any, field: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) > MAX_ENVELOPE_BYTES:
        raise AttestationError(f"invalid {field}")
    try:
        return base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise AttestationError(f"invalid base64 {field}") from exc


def verify_statement_envelope(
    envelope: bytes | Mapping[str, Any],
    trusted_public_keys: Sequence[bytes],
    *,
    expected: StatementExpectation,
) -> AuthenticatedStatement:
    """Authenticate then apply pins; no envelope-provided key is trusted.

    Trusted keys are raw Ed25519 public bytes. The unauthenticated keyid is
    ignored: only successful cryptographic verification selects an authority.
    """
    invalid_signature, _, _, public_type = _crypto()
    if not isinstance(expected, StatementExpectation):
        raise AttestationError("an explicit StatementExpectation is required")
    if isinstance(envelope, bytes):
        if len(envelope) > MAX_ENVELOPE_BYTES:
            raise AttestationError("envelope exceeds size limit")
        try:
            document = strict_json_loads(envelope)
        except StrictJSONError as exc:
            raise AttestationError("invalid envelope JSON") from exc
    elif isinstance(envelope, Mapping):
        try:
            document = strict_json_clone(dict(envelope))
        except (StrictJSONError, RecursionError) as exc:
            raise AttestationError("invalid envelope JSON") from exc
    else:
        raise AttestationError("envelope must be bytes or a JSON object")
    if not isinstance(document, dict) or set(document) != {"payloadType", "payload", "signatures"}:
        raise AttestationError("unexpected envelope fields")
    if document["payloadType"] != DSSE_PAYLOAD_TYPE:
        raise AttestationError("unsupported payload type")
    payload = _base64(document["payload"], "payload")
    if len(payload) > MAX_ENVELOPE_BYTES // 2:
        raise AttestationError("statement exceeds payload limit")
    signatures = document["signatures"]
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= MAX_SIGNATURES:
        raise AttestationError("invalid signature count")
    decoded = []
    for signature in signatures:
        if (not isinstance(signature, dict) or set(signature) - {"keyid", "sig"}
                or "sig" not in signature
                or ("keyid" in signature and not isinstance(signature["keyid"], str))):
            raise AttestationError("invalid signature entry")
        raw = _base64(signature["sig"], "signature")
        if len(raw) != 64:
            raise AttestationError("invalid Ed25519 signature length")
        decoded.append(raw)
    if (isinstance(trusted_public_keys, (str, bytes))
            or not isinstance(trusted_public_keys, Sequence)
            or not 1 <= len(trusted_public_keys) <= MAX_SIGNATURES):
        raise AttestationError("one to sixteen independently trusted keys are required")
    accepted = set()
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload)
    for raw_key in trusted_public_keys:
        if not isinstance(raw_key, bytes) or len(raw_key) != 32:
            raise AttestationError("invalid trusted Ed25519 public key")
        key = public_type.from_public_bytes(raw_key)
        for signature in decoded:
            try:
                key.verify(signature, pae)
            except invalid_signature:
                continue
            accepted.add(hashlib.sha256(raw_key).hexdigest())
    if not accepted:
        raise AttestationError("no signature verifies with an independently trusted key")
    if hashlib.sha256(payload).hexdigest() != expected.statement_sha256:
        raise AttestationError("statement pin mismatch (including stale or replayed statements)")
    try:
        statement = strict_json_loads(payload)
    except StrictJSONError as exc:
        raise AttestationError("authenticated payload is not strict JSON") from exc
    _check_expectation(statement, expected)
    return AuthenticatedStatement(payload=payload, accepted_key_ids=tuple(sorted(accepted)))


def _check_expectation(statement: Any, expected: StatementExpectation) -> None:
    if (not isinstance(statement, dict) or statement.get("_type") != IN_TOTO_STATEMENT_TYPE
            or statement.get("predicateType") != SIMPLE_VERIFICATION_RESULT_TYPE):
        raise AttestationError("unsupported statement or predicate type")
    subjects = statement.get("subject")
    if subjects != [{"name": expected.subject_name, "digest": {"sha256": expected.subject_sha256}}]:
        raise AttestationError("subject pin mismatch")
    predicate = statement.get("predicate")
    verifier = predicate.get("verifier") if isinstance(predicate, dict) else None
    if not isinstance(verifier, dict) or verifier.get("id") != expected.verifier_id:
        raise AttestationError("verifier pin mismatch")
    policies = verifier.get("policies")
    if not isinstance(policies, list):
        raise AttestationError("missing verifier policies")
    actual = []
    for policy in policies:
        if (not isinstance(policy, dict) or set(policy) - {"uri", "digest", "name"}
                or not isinstance(policy.get("uri"), str)
                or not isinstance(policy.get("digest"), dict)
                or set(policy["digest"]) != {"sha256"}):
            raise AttestationError("invalid verifier policy")
        actual.append((policy["uri"], _digest(policy["digest"]["sha256"], "policy digest")))
    if sorted(actual) != sorted(expected.policies):
        raise AttestationError("policy pin mismatch")


__all__ = ["AttestationError", "StatementExpectation", "AuthenticatedStatement",
           "dsse_pae", "sign_statement", "verify_statement_envelope"]
