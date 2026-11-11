"""Authentication tests with independently selected pins and attacker inputs."""

import base64
from copy import deepcopy
from dataclasses import replace
import hashlib
import json

import pytest

pytest.importorskip("cryptography", reason="optional attestation extra")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from belief.exporters.in_toto import DSSE_PAYLOAD_TYPE, serialize_in_toto_statement
from belief.validation.attestation import (
    AttestationError, StatementExpectation, dsse_pae, sign_statement, verify_statement_envelope,
)


def setup():
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "subject": [{"name": "example", "digest": {"sha256": "a" * 64}}],
                 "predicateType": "https://in-toto.io/attestation/svr/v0.2",
                 "predicate": {"verifier": {"id": "urn:example:verifier", "policies": [
                     {"uri": "urn:example:policy", "digest": {"sha256": "b" * 64}}]},
                     "beliefValidation": {"proof": {"state": "signal_only"}}}}
    expected = StatementExpectation(hashlib.sha256(serialize_in_toto_statement(statement)).hexdigest(),
                                    "example", "a" * 64, "urn:example:verifier",
                                    (("urn:example:policy", "b" * 64),))
    return private, public, statement, expected


def test_dsse_primary_source_vector_and_unicode_byte_lengths():
    assert dsse_pae("http://example.com/HelloWorld", b"hello world") == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    assert dsse_pae("é", b"abc") == b"DSSEv1 2 \xc3\xa9 3 abc"


def test_authentication_returns_exact_bytes_without_proof_promotion():
    private, public, statement, expected = setup()
    envelope = sign_statement(statement, private)
    result = verify_statement_envelope(envelope, [public], expected=expected)
    assert result.payload == serialize_in_toto_statement(statement)
    assert result.statement == statement
    assert result.to_dict()["authenticated"] is True
    assert result.to_dict()["proof_authority_granted"] is False
    assert result.statement["predicate"]["beliefValidation"]["proof"]["state"] == "signal_only"
    mutable = result.statement
    mutable["predicate"]["beliefValidation"]["proof"]["state"] = "verified"
    assert result.statement == statement


def test_signature_is_verifiable_without_belief_signer():
    private, public, statement, expected = setup()
    envelope = sign_statement(statement, private)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    payload = base64.b64decode(envelope["payload"])
    kind = envelope["payloadType"].encode()
    # Independent construction, no call to BELIEF's PAE implementation.
    message = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)
    Ed25519PublicKey.from_public_bytes(public).verify(base64.b64decode(envelope["signatures"][0]["sig"]), message)


@pytest.mark.parametrize("mutation", ["payload", "type", "signature", "included_key", "empty_signatures", "bad_base64"])
def test_tampering_is_rejected(mutation):
    private, public, statement, expected = setup()
    envelope = sign_statement(statement, private)
    if mutation == "payload":
        envelope["payload"] = base64.b64encode(b"{}").decode()
    elif mutation == "type":
        envelope["payloadType"] = "application/json"
    elif mutation == "signature":
        envelope["signatures"][0]["sig"] = base64.b64encode(b"x" * 64).decode()
    elif mutation == "included_key":
        envelope["publicKey"] = base64.b64encode(public).decode()
    elif mutation == "empty_signatures":
        envelope["signatures"] = []
    else:
        envelope["payload"] += "\n"
    with pytest.raises(AttestationError):
        verify_statement_envelope(envelope, [public], expected=expected)


def test_keyid_is_only_an_untrusted_hint_and_cannot_introduce_a_key():
    private, public, statement, expected = setup()
    envelope = sign_statement(statement, private)
    envelope["signatures"][0]["keyid"] = "attacker-controlled-hint"
    assert verify_statement_envelope(envelope, [public], expected=expected)
    other = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with pytest.raises(AttestationError, match="trusted key"):
        verify_statement_envelope(envelope, [other], expected=expected)


@pytest.mark.parametrize("change", ["subject_name", "subject_sha256", "verifier_id", "policies", "statement_sha256"])
def test_independent_consumer_pins_reject_substitution_and_rollback(change):
    private, public, statement, expected = setup()
    value = (("urn:example:other-policy", "c" * 64),) if change == "policies" else (
        "c" * 64 if change.endswith("sha256") else "urn:example:other")
    with pytest.raises(AttestationError):
        verify_statement_envelope(sign_statement(statement, private), [public], expected=replace(expected, **{change: value}))


def test_valid_signature_does_not_bypass_json_or_predicate_validation():
    private, public, statement, expected = setup()
    key = serialization.load_pem_private_key(private, None)
    for payload in (b'{"subject":[],"subject":[]}', b'{"value":NaN}'):
        envelope = {"payloadType": DSSE_PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
                    "signatures": [{"sig": base64.b64encode(key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload))).decode()}]}
        with pytest.raises(AttestationError, match="strict JSON"):
            verify_statement_envelope(envelope, [public], expected=replace(expected, statement_sha256=hashlib.sha256(payload).hexdigest()))


def test_duplicate_envelope_keys_and_nonfinite_values_are_rejected():
    _, public, _, expected = setup()
    for payload in (b'{"payload":"a","payload":"b"}', b'{"payload":NaN}'):
        with pytest.raises(AttestationError):
            verify_statement_envelope(payload, [public], expected=expected)


def test_standard_and_urlsafe_base64_are_both_accepted():
    private, public, statement, expected = setup()
    envelope = sign_statement(statement, private)
    for field in (envelope, envelope["signatures"][0]):
        key = "payload" if "payload" in field else "sig"
        field[key] = base64.urlsafe_b64encode(base64.b64decode(field[key])).decode()
    assert verify_statement_envelope(json.dumps(envelope).encode(), [public], expected=expected)


def test_signed_false_claim_stays_a_claim_and_multiple_subjects_are_rejected():
    private, public, statement, expected = setup()
    statement["predicate"]["beliefValidation"]["proof"]["state"] = "verified"
    expected = replace(expected, statement_sha256=hashlib.sha256(serialize_in_toto_statement(statement)).hexdigest())
    result = verify_statement_envelope(sign_statement(statement, private), [public], expected=expected)
    assert result.to_dict()["proof_authority_granted"] is False
    statement["subject"].append(deepcopy(statement["subject"][0]))
    expected = replace(expected, statement_sha256=hashlib.sha256(serialize_in_toto_statement(statement)).hexdigest())
    with pytest.raises(AttestationError, match="subject"):
        verify_statement_envelope(sign_statement(statement, private), [public], expected=expected)
