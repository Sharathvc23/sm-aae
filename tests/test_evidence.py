# SPDX-License-Identifier: MIT
"""Evidence references (``SPEC.md`` §8).

An envelope commits to the document behind its outcome by carrying, in the
reserved member ``stellarminds.ai.evidence``, the document's digest and the
audience and nonce of the request it answers.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * the relying party knows the audience it is and the nonce it sent, and
    passes them in; it does not read them from the envelope;
  * the evidence document travels beside the envelope, not inside it;
  * ``params`` may come, in part, from the party that asked for the action.

GAPS it must not have
  * a requester placing its own reference in ``params`` and having it signed;
  * a reference that is not exactly four well-formed strings accepted;
  * a document that is not JSON (NaN, non-string keys) hashed anyway;
  * ``verify_evidence`` passing on an envelope whose signature fails;
  * any check raising instead of reporting on hostile input.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. a different document accepted       -> ``test_another_document_is_refused``
  2. an envelope replayed to another party or request
                       -> ``test_another_audience_*`` / ``test_another_nonce_*``
  3. a tampered reference accepted because only the digest was compared
                                    -> ``test_a_tampered_reference_fails_*``
  4. key order or spacing changing the digest, so honest parties disagree
                                    -> ``test_the_digest_ignores_key_order``
  5. a requester's reference signed as the issuer's
                           -> ``test_issue_refuses_the_member_in_params``

Order: boundaries and refusals first, the happy path last.
"""

from __future__ import annotations

import copy
import hashlib
from typing import Any

import pytest
from pq_support import (
    TS,
    issue,
    new_key,
    pq_signer,
    require_pq,
    resign,
    resolver_for,
)

from sm_aae import (
    EVIDENCE_PARAMS_KEY,
    PQ_PARAMS_KEY,
    EvidenceRef,
    canonical_document,
    evidence_digest,
    evidence_problem,
    evidence_ref,
    issue_envelope,
    strip_reserved,
    verify_envelope,
    verify_evidence,
)

DOC: dict[str, Any] = {"kind": "example", "outcome": "COMPLIANT", "inputs": {"b": 2, "a": 1}}
AUD = "relying-party.example"
NONCE = "n-0123456789abcdef"


@pytest.fixture
def sk() -> str:
    return new_key()


def _ref(**kw: str) -> EvidenceRef:
    fields = {"type": "example/1", "audience": AUD, "nonce": NONCE}
    fields.update(kw)
    return EvidenceRef.for_document(DOC, **fields)


def _with_member(sk: str, member: Any) -> dict[str, Any]:
    """An envelope signed by ``sk`` whose params carry ``member`` as the
    evidence reference, built the way a holder of the key could."""
    env = issue(sk)
    env["action"]["params"][EVIDENCE_PARAMS_KEY] = member
    return resign(env, sk)


# --- the reference itself -----------------------------------------------------

GOOD = {"type": "example/1", "digest": "sha256:" + "a" * 64, "audience": AUD, "nonce": NONCE}


@pytest.mark.parametrize(
    "change",
    [
        {"type": ""},
        {"type": "/starts-with-slash"},
        {"type": "x" * 65},
        {"type": "has space"},
        {"type": 1},
        {"digest": "sha256:" + "A" * 64},
        {"digest": "sha256:" + "a" * 63},
        {"digest": "sha512:" + "a" * 64},
        {"digest": None},
        {"audience": ""},
        {"audience": "x" * 257},
        {"audience": "tab\there"},
        {"audience": ["a"]},
        {"nonce": "short"},
        {"nonce": "x" * 257},
        {"nonce": "line\nbreak-0123456789"},
        {"nonce": 12345678901234567},
    ],
)
def test_a_bad_field_is_refused(change: dict[str, Any]) -> None:
    member = {**GOOD, **change}
    with pytest.raises(ValueError):
        EvidenceRef(**member)
    assert evidence_problem({"action": {"params": {EVIDENCE_PARAMS_KEY: member}}}) is not None


@pytest.mark.parametrize(
    "member",
    [None, "x", [], {}, {k: v for k, v in GOOD.items() if k != "nonce"}, {**GOOD, "extra": "x"}],
)
def test_a_member_of_the_wrong_shape_is_reported(member: Any) -> None:
    env = {"action": {"params": {EVIDENCE_PARAMS_KEY: member}}}
    assert evidence_problem(env) is not None
    assert evidence_ref(env) is None


@pytest.mark.parametrize(
    "envelope", [None, "x", [], {}, {"action": None}, {"action": {"params": "x"}}]
)
def test_no_reference_is_reported_without_raising(envelope: Any) -> None:
    assert evidence_problem(envelope) is not None
    assert evidence_ref(envelope) is None


def test_the_limits_are_inclusive() -> None:
    EvidenceRef(**{**GOOD, "type": "x" * 64, "audience": "a" * 256, "nonce": "n" * 16})
    EvidenceRef(**{**GOOD, "audience": "a", "nonce": "n" * 256})


# --- the digest ---------------------------------------------------------------


def test_the_digest_ignores_key_order() -> None:
    reordered = {"inputs": {"a": 1, "b": 2}, "outcome": "COMPLIANT", "kind": "example"}
    assert evidence_digest(DOC) == evidence_digest(reordered)
    expected = hashlib.sha256(canonical_document(DOC)).hexdigest()
    assert evidence_digest(DOC) == "sha256:" + expected
    assert canonical_document(DOC) == (
        b'{"inputs":{"a":1,"b":2},"kind":"example","outcome":"COMPLIANT"}'
    )


def test_the_digest_is_ascii_escaped() -> None:
    assert canonical_document({"k": "é"}) == b'{"k":"\\u00e9"}'


@pytest.mark.parametrize("bad", [{"x": float("nan")}, {"x": float("inf")}])
def test_a_value_json_cannot_hold_is_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        evidence_digest(bad)


@pytest.mark.parametrize("bad", [{1: "x"}, {"x": [{2: "y"}]}, {"x": {"y": {(1,): 0}}}])
def test_a_non_string_key_is_refused_at_any_depth(bad: dict[Any, Any]) -> None:
    # json.dumps would quietly turn 1 into "1", so two documents would share a digest.
    with pytest.raises(TypeError):
        evidence_digest(bad)


# --- issuing ------------------------------------------------------------------


def test_issue_refuses_the_member_in_params(sk: str) -> None:
    params = {"amount": 1, EVIDENCE_PARAMS_KEY: GOOD}
    before = copy.deepcopy(params)
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, params=params)
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, params=params, evidence=_ref())
    assert params == before


def test_issue_refuses_evidence_that_is_not_a_reference(sk: str) -> None:
    with pytest.raises(TypeError):
        issue(sk, evidence=GOOD)


def test_issue_refuses_evidence_without_object_params(sk: str) -> None:
    with pytest.raises(ValueError, match="object"):
        issue(sk, params=["a"], evidence=_ref())


def test_issue_does_not_change_the_callers_params(sk: str) -> None:
    params = {"amount": 1}
    env = issue(sk, params=params, evidence=_ref())
    assert params == {"amount": 1}
    assert env["action"]["params"][EVIDENCE_PARAMS_KEY] == _ref().to_dict()


def test_strip_reserved_removes_the_reference() -> None:
    params = {"amount": 1, EVIDENCE_PARAMS_KEY: GOOD, PQ_PARAMS_KEY: {}}
    assert strip_reserved(params) == ({"amount": 1}, True)


def test_without_evidence_the_envelope_is_unchanged(sk: str) -> None:
    assert issue(sk) == issue(sk, evidence=None)


# --- verifying ----------------------------------------------------------------


def test_another_document_is_refused(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    other = {**DOC, "outcome": "NON_COMPLIANT"}
    check = verify_evidence(env, other, audience=AUD, nonce=NONCE)
    assert not check.ok
    assert any("digest" in r for r in check.reasons)


def test_another_audience_is_refused(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    check = verify_evidence(env, DOC, audience="someone-else", nonce=NONCE)
    assert not check.ok
    assert check.reasons == ("the envelope was issued for another audience",)


def test_another_nonce_is_refused(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    check = verify_evidence(env, DOC, audience=AUD, nonce="n-fedcba9876543210")
    assert not check.ok
    assert check.reasons == ("the envelope answers another nonce",)


def test_the_expected_type_is_checked(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    assert verify_evidence(env, DOC, audience=AUD, nonce=NONCE, type="example/1").ok
    check = verify_evidence(env, DOC, audience=AUD, nonce=NONCE, type="other/1")
    assert not check.ok


def test_a_tampered_reference_fails_the_signature(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    env["action"]["params"][EVIDENCE_PARAMS_KEY]["audience"] = "someone-else"
    check = verify_evidence(env, DOC, audience="someone-else", nonce=NONCE)
    assert not check.ok
    assert any("does not verify" in r for r in check.reasons)


def test_an_envelope_without_a_reference_is_refused(sk: str) -> None:
    check = verify_evidence(issue(sk), DOC, audience=AUD, nonce=NONCE)
    assert not check.ok
    assert check.ref is None
    assert check.reasons == ("the envelope carries no evidence reference",)


def test_a_malformed_reference_signed_by_the_key_is_refused(sk: str) -> None:
    env = _with_member(sk, {**GOOD, "digest": "md5:x"})
    assert verify_envelope(env)  # the signature is fine
    check = verify_evidence(env, DOC, audience=AUD, nonce=NONCE)
    assert not check.ok


@pytest.mark.parametrize("document", [None, "x", ["a"], {"x": float("nan")}, {1: "x"}])
def test_a_document_that_is_not_a_json_object_is_reported(sk: str, document: Any) -> None:
    env = issue(sk, evidence=_ref())
    check = verify_evidence(env, document, audience=AUD, nonce=NONCE)
    assert not check.ok


@pytest.mark.parametrize("value", [None, 1, b"relying-party.example"])
def test_expected_values_that_are_not_strings_never_match(sk: str, value: Any) -> None:
    env = issue(sk, evidence=_ref())
    assert not verify_evidence(env, DOC, audience=value, nonce=NONCE).ok
    assert not verify_evidence(env, DOC, audience=AUD, nonce=value).ok


@pytest.mark.parametrize("envelope", [None, "x", {}, {"action": {}}])
def test_hostile_envelopes_are_reported_not_raised(envelope: Any) -> None:
    check = verify_evidence(envelope, DOC, audience=AUD, nonce=NONCE)
    assert not check.ok
    assert len(check.reasons) >= 2


def test_every_failure_is_reported_together(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    check = verify_evidence(env, {}, audience="x", nonce="y" * 16, type="other/1")
    assert len(check.reasons) == 4


def test_a_0_2_verifier_still_accepts_the_envelope(sk: str) -> None:
    # The member is ordinary params to a verifier that does not know it.
    env = issue(sk, evidence=_ref())
    assert set(env) == {
        "agent_id", "action", "policy_id", "outcome", "prev_hash", "issued_at", "sig", "pubkey",
    }  # fmt: skip
    assert verify_envelope(env)


def test_the_reference_is_covered_by_the_pq_signature() -> None:
    require_pq()
    sk, signer = new_key(), pq_signer()
    env = issue(sk, pq=signer, evidence=_ref())
    kwargs = {
        "pq_policy": "pq-required",
        "pq_key_resolver": resolver_for(signer, signed_by=sk),
    }
    assert verify_evidence(env, DOC, audience=AUD, nonce=NONCE, **kwargs).ok
    forged = copy.deepcopy(env)
    forged["action"]["params"][EVIDENCE_PARAMS_KEY]["nonce"] = "n-fedcba9876543210"
    forged = resign(forged, sk)  # Ed25519 re-signed; the PQ signature is now stale
    check = verify_evidence(forged, DOC, audience=AUD, nonce="n-fedcba9876543210", **kwargs)
    assert not check.ok


def test_the_happy_path(sk: str) -> None:
    env = issue_envelope(
        sk,
        agent_id="agent-1",
        verb="deploy",
        resource="service-a",
        params={"version": "1.2.0"},
        policy_id="rule:release",
        outcome="authorized",
        prev_hash=None,
        issued_at=TS,
        evidence=_ref(),
    )
    check = verify_evidence(env, DOC, audience=AUD, nonce=NONCE, type="example/1")
    assert check.ok
    assert check.reasons == ()
    assert check.ref == _ref()
    assert evidence_ref(env) == _ref()
    assert evidence_problem(env) is None
