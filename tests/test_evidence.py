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
    EvidenceCheck,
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


def test_the_digest_covers_rfc_8785_bytes() -> None:
    # Since 0.4.0: UTF-8, ECMAScript numbers (SPEC §8.2).
    assert (
        canonical_document({"k": "\u00e9", "n": [1.0, 1e21]})
        == '{"k":"\u00e9","n":[1,1e+21]}'.encode()
    )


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


# --- hostile input found in review ----------------------------------------------


def test_a_lone_surrogate_is_refused_and_never_raises(sk: str) -> None:
    with pytest.raises(ValueError, match="surrogate"):
        _ref(audience="\ud800x")
    # signed by an attacker's own key, after a JSON round trip
    env = _with_member(sk, {**GOOD, "audience": "\ud800x"})
    check = verify_evidence(env, DOC, audience=AUD, nonce=NONCE)
    assert not check.ok
    good = issue(sk, evidence=_ref())
    assert not verify_evidence(good, DOC, audience="\udc00", nonce=NONCE).ok
    assert not verify_evidence(good, DOC, audience=AUD, nonce=NONCE, type="\udc00").ok
    with pytest.raises(ValueError, match="surrogate"):
        evidence_digest({"k": "\ud800"})
    with pytest.raises(ValueError, match="surrogate"):
        evidence_digest({"\ud800": 1})


def test_a_cyclic_document_is_refused(sk: str) -> None:
    looped: dict[str, Any] = {}
    looped["a"] = looped
    listed: list[Any] = []
    listed.append(listed)
    for document in (looped, {"x": listed}):
        with pytest.raises(ValueError, match=r"cycle|nested deeper"):
            evidence_digest(document)
        assert not verify_evidence(
            issue(sk, evidence=_ref()), document, audience=AUD, nonce=NONCE
        ).ok


def test_a_shared_but_acyclic_value_is_fine() -> None:
    shared = {"v": 1}
    assert evidence_digest({"a": shared, "b": shared}) == evidence_digest(
        {"a": {"v": 1}, "b": {"v": 1}}
    )


def test_a_very_deep_document_is_reported_not_raised(sk: str) -> None:
    deep: dict[str, Any] = {}
    node = deep
    for _ in range(100_000):
        node["a"] = {}
        node = node["a"]
    with pytest.raises(ValueError, match="nested deeper"):
        evidence_digest(deep)
    assert not verify_evidence(issue(sk, evidence=_ref()), deep, audience=AUD, nonce=NONCE).ok


class _HashLiar(str):
    def __hash__(self) -> int:
        return 1


class _Liar(str):
    def encode(self, *args: Any, **kwargs: Any) -> bytes:
        return b"someone-else"

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    __hash__ = str.__hash__


@pytest.mark.parametrize("name", [EVIDENCE_PARAMS_KEY, PQ_PARAMS_KEY])
def test_a_key_that_lies_about_its_hash_is_still_refused(sk: str, name: str) -> None:
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, params={_HashLiar(name): GOOD})


def test_a_str_subclass_in_the_reference_is_refused(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    member = env["action"]["params"][EVIDENCE_PARAMS_KEY]
    member["audience"] = _Liar(member["audience"])
    member["type"] = _Liar(member["type"])
    check = verify_evidence(env, DOC, audience="someone-else", nonce=NONCE, type="other/1")
    assert not check.ok
    assert evidence_ref(env) is None


def test_a_str_subclass_as_the_expected_value_never_matches(sk: str) -> None:
    env = issue(sk, evidence=_ref())
    assert not verify_evidence(env, DOC, audience=_Liar("x"), nonce=NONCE).ok


class _TwoFaced(dict):  # type: ignore[type-arg]
    def __getitem__(self, key: Any) -> Any:
        return "deny"


@pytest.mark.parametrize(
    "document",
    [_TwoFaced(DOC), {"inputs": _TwoFaced({"a": 1})}, {"x": (1, 2)}, {"x": _Liar("y")}, {"x": {1}}],
)
def test_anything_but_plain_json_types_is_refused(sk: str, document: Any) -> None:
    with pytest.raises(TypeError):
        evidence_digest(document)
    assert not verify_evidence(issue(sk, evidence=_ref()), document, audience=AUD, nonce=NONCE).ok


def test_a_huge_integer_is_reported_not_raised(sk: str) -> None:
    huge = {"x": 10**5000} if hasattr(__import__("sys"), "set_int_max_str_digits") else {}
    if not huge:
        pytest.skip("this Python has no integer string limit")
    assert not verify_evidence(issue(sk, evidence=_ref()), huge, audience=AUD, nonce=NONCE).ok


def test_unicode_is_compared_without_normalization(sk: str) -> None:
    composed, decomposed = "café-party", "café-party"
    env = issue(sk, evidence=_ref(audience=composed))
    assert verify_evidence(env, DOC, audience=composed, nonce=NONCE).ok
    assert not verify_evidence(env, DOC, audience=decomposed, nonce=NONCE).ok


def test_load_document_refuses_duplicate_names() -> None:
    from sm_aae import load_document

    assert load_document('{"a": 1, "b": {"c": 2}}') == {"a": 1, "b": {"c": 2}}
    assert load_document(b'{"a": 1}') == {"a": 1}
    for text in ('{"a": 1, "a": 2}', '{"x": {"a": 1, "a": 1}}', '[{"a": 1, "a": 2}]'):
        with pytest.raises(ValueError, match="duplicate"):
            load_document(text)
    for text in ("[1]", "1", "null", "not json"):
        with pytest.raises(ValueError):
            load_document(text)
    with pytest.raises(ValueError, match="nested deeper"):
        load_document('{"a":' * 100_000 + "1" + "}" * 100_000)
    for text in ("9007199254740993", '{"n": 18446744073709551615}'):
        with pytest.raises(ValueError, match="no exact double"):
            load_document('{"x": ' + text + "}" if text[0] != "{" else text)


class _Hide(dict):  # type: ignore[type-arg]
    def __iter__(self) -> Any:
        return iter([k for k in dict.keys(self) if k not in (EVIDENCE_PARAMS_KEY, PQ_PARAMS_KEY)])

    def keys(self) -> Any:  # type: ignore[override]
        return list(iter(self))


@pytest.mark.parametrize("name", [EVIDENCE_PARAMS_KEY, PQ_PARAMS_KEY])
def test_a_dict_that_hides_a_reserved_key_is_still_refused(sk: str, name: str) -> None:
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, params=_Hide({name: GOOD, "amount": 1}))


def test_a_dict_subclass_is_signed_as_a_plain_copy(sk: str) -> None:
    env = issue(sk, params=_Hide({"amount": 1}))
    assert type(env["action"]["params"]) is dict
    assert verify_envelope(env)


def test_load_document_refuses_constants_and_non_text() -> None:
    from sm_aae import load_document

    for text in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
        with pytest.raises(ValueError, match="not JSON"):
            load_document(text)
    for bad in (5, None, bytearray(b"{}")):
        with pytest.raises(TypeError):
            load_document(bad)  # type: ignore[arg-type]
    # RFC 8259: JSON exchanged between systems is UTF-8.
    with pytest.raises(ValueError, match="UTF-8"):
        load_document('{"a": 1}'.encode("utf-16"))
    assert load_document('{"a": "\u00e9"}'.encode()) == {"a": "\u00e9"}


def test_the_digest_matches_the_shared_known_answer() -> None:
    # The same document and bytes are pinned in sm-locp's verdict tests, so the
    # two libraries agree on what an envelope commits to. RFC 8785 since 0.4.0.
    document = {
        "type": "locp-verdict/1",
        "outcome": "COMPLIANT",
        "nested": {"b": [1, 2.5, None], "a": "\u00e9"},
    }
    expected = hashlib.sha256(
        '{"nested":{"a":"\u00e9","b":[1,2.5,null]},"outcome":"COMPLIANT","type":"locp-verdict/1"}'.encode()
    ).hexdigest()
    assert evidence_digest(document) == "sha256:" + expected


def test_a_failed_check_is_false() -> None:
    assert bool(EvidenceCheck(True)) is True
    assert bool(EvidenceCheck(False, ("the nonce does not match",))) is False
