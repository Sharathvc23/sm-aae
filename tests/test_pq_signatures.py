# SPDX-License-Identifier: MIT
"""Post-quantum signatures on envelopes: issuing, the wire layout, forgeries.

Spec: ``SPEC.md`` §7.2 (the container), §7.3 (signing), §7.4 (verification),
§7.6 (reporting), §7.8 (hostile input). Needs the ``pq`` extra (``pq_support``).
Which key a verified signature may rest on is in ``test_pq_trust.py``.

The attacker in the forgery tests holds (or can break) the Ed25519 key only.
Everything in an envelope is theirs to write; what they cannot do is make an
ML-DSA signature under the signer's ML-DSA key.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * ``params`` is an object, and the reserved member, when present, is the
    container and nothing else;
  * the canonical bytes are the same for both signatures, apart from ``sig``
    (top level) and the entries' ``sig``;
  * the ML-DSA signer is one from the ``pq`` extra.

GAPS it must not have
  * a hybrid envelope that is not a valid eight-field envelope;
  * the caller's ``params`` changed by issuing;
  * a container that is present, checkable and wrong, accepted under ``auto``;
  * any container shape that makes verification raise.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``ok=True`` after the ML-DSA signature was changed and the envelope
     re-signed with Ed25519        -> ``test_tampered_pq_signature_*``
  2. ``ok=True`` for a hybrid body moved under another Ed25519 key
                                   -> ``test_reissued_under_another_ed25519_key``
  3. a plain envelope that differs from what 0.1.0 produced because the new
     arguments exist               -> ``test_default_output_is_unchanged``

Order: argument errors, forgeries and malformed input first; accepted paths last.
The verify functions' own argument errors are in ``test_pq_arguments.py``.
"""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import envelope_0_1_0 as released
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pq_support import (
    NON_CLASSICAL_POLICIES,
    TS,
    container,
    entry,
    flip_pq_signature,
    forge,
    issue,
    issue_with_member,
    kid_of,
    new_key,
    pq_signer,
    pub_of,
    pubkey_of,
    require_pq,
    resign,
    resolver_for,
    strip_container,
)

from sm_aae import (
    PQ_PARAMS_KEY,
    PQ_PROFILE,
    VerifyResult,
    canonical_bytes,
    envelope_hash,
    issue_envelope,
    order_chain,
    pq_signing_input,
    verify_envelope,
    verify_envelope_detailed,
)

if TYPE_CHECKING:
    from sm_signing import Signer

pytestmark = pytest.mark.usefixtures("_needs_pq")


@pytest.fixture(scope="module")
def _needs_pq() -> None:
    require_pq()


@pytest.fixture(scope="module")
def sk(_needs_pq: None) -> str:
    return new_key()


@pytest.fixture(scope="module")
def pq(_needs_pq: None) -> Signer:
    return pq_signer()


@pytest.fixture(scope="module")
def hybrid(sk: str, pq: Signer) -> dict[str, Any]:
    return issue(sk, pq)


@pytest.fixture
def frozen(hybrid: dict[str, Any]) -> Iterator[None]:
    """Fail the test if it changed the shared hybrid envelope."""
    before = copy.deepcopy(hybrid)
    yield
    assert hybrid == before


def _rejected_at_pq(res: VerifyResult, reason: str, status: str = "failed") -> None:
    assert res.ok is False and not res, res
    assert res.stage == "pq_signature", res
    assert res.classical_ok is True, res
    assert (res.pq_status, res.pq_reason) == (status, reason), res
    assert res.pq_verified is (False if status == "failed" else None)
    assert res.detail == res.pq_detail != ""


# ── issuing: arguments that are programming errors raise ─────────────────────


def test_issue_refuses_a_container_from_two_sources(sk: str, pq: Signer) -> None:
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, pq, params={PQ_PARAMS_KEY: {"v": 1, "signatures": []}})
    with pytest.raises(ValueError, match="params must be an object"):
        issue(sk, pq, params=["not", "an", "object"])
    # The earlier checks still come first and are unchanged.
    with pytest.raises(ValueError, match="unknown outcome"):
        issue(sk, pq, outcome="banana")
    with pytest.raises(ValueError, match="prev_hash"):
        issue(sk, pq, prev_hash="short")
    with pytest.raises(ValueError, match="RFC 3339"):
        issue(sk, pq, issued_at="not-a-date")


def test_issue_refuses_a_signer_that_is_not_ml_dsa(sk: str) -> None:
    from sm_signing import SigAlg, SigningError, generate_secret, load_signer

    ed = load_signer(SigAlg.ED25519, generate_secret(SigAlg.ED25519))
    with pytest.raises(SigningError):
        issue(sk, ed)
    with pytest.raises(SigningError):
        issue(sk, pq=[])


def test_pq_signing_input_needs_a_well_formed_container(sk: str) -> None:
    broken = issue_with_member(sk, {"v": 1, "signatures": []})
    with pytest.raises(ValueError, match="non-empty"):
        pq_signing_input(broken)


# ── forgeries: the attacker holds (or can break) the Ed25519 key only ────────


def test_tampered_pq_signature_resigned_with_the_ed25519_key(
    sk: str, pq: Signer, hybrid: dict[str, Any], frozen: None
) -> None:
    forged = forge(hybrid, sk, flip_pq_signature)
    assert released.verify_envelope(forged)  # a verifier without the extension
    assert verify_envelope(forged, pq_policy="classical")
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_envelope_detailed(forged, pq_policy=policy), "bad-signature")
        res = verify_envelope_detailed(
            forged, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=sk)
        )
        _rejected_at_pq(res, "bad-signature")
        assert res.pq_key_source == "resolver"
        assert verify_envelope(forged, pq_policy=policy) is False
        assert order_chain([forged], pq_policy=policy) is None


def test_tampered_pq_signature_not_resigned_breaks_the_ed25519_signature(
    hybrid: dict[str, Any], frozen: None
) -> None:
    tampered = copy.deepcopy(hybrid)
    flip_pq_signature(tampered)
    assert not released.verify_envelope(tampered)
    for policy in ("classical", *NON_CLASSICAL_POLICIES):
        res = verify_envelope_detailed(tampered, pq_policy=policy)
        assert (res.ok, res.stage, res.classical_ok) == (False, "signature", False)
        assert res.pq_present is True and res.pq_reason == "not-evaluated"
        assert res.pq_verified is None


def test_stripped_container(sk: str, pq: Signer, hybrid: dict[str, Any], frozen: None) -> None:
    # Removed and nothing else changed: the Ed25519 signature covered it.
    stripped = copy.deepcopy(hybrid)
    strip_container(stripped)
    assert not released.verify_envelope(stripped)
    for policy in ("classical", *NON_CLASSICAL_POLICIES):
        res = verify_envelope_detailed(stripped, pq_policy=policy)
        assert (res.stage, res.pq_present) == ("signature", False)
    # Removed and re-signed by a forger: now an ordinary plain envelope. `auto`
    # cannot tell (SPEC §7.10); `pq-required` rejects it, and so does a pin
    # (test_pq_trust.py).
    resigned = forge(hybrid, sk, strip_container)
    auto = verify_envelope_detailed(resigned)
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "no-container")
    res = verify_envelope_detailed(
        resigned, pq_policy="pq-required", pq_key_resolver=resolver_for(pq, signed_by=sk)
    )
    _rejected_at_pq(res, "no-container", "not-checked")
    assert res.pq_present is False


def test_wrong_key_for_kid_carried_in_pub(sk: str, hybrid: dict[str, Any], frozen: None) -> None:
    other = pq_signer()

    def swap_pub(env: dict[str, Any]) -> None:
        entry(env)["pub"] = pub_of(other)

    forged = forge(hybrid, sk, swap_pub)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(forged, pq_policy=policy)
        _rejected_at_pq(res, "kid-mismatch")
        assert res.pq_key_source == "inline"


def test_wrong_key_for_kid_from_the_resolver(sk: str, pq: Signer) -> None:
    other = pq_signer()
    env = issue(sk, pq, include_pq_pub=False)

    def wrong(issuer: str, alg: str, kid: str) -> bytes | None:
        return other.public_key_bytes()

    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy, pq_key_resolver=wrong)
        _rejected_at_pq(res, "kid-mismatch")
        assert res.pq_key_source == "resolver"


@pytest.mark.parametrize(
    ("alg", "reason"),
    [
        ("ed25519", "unknown-alg"),
        ("ML-DSA-65", "unknown-alg"),
        ("ml-dsa-99", "unknown-alg"),
        ("", "unknown-alg"),
        (65, "malformed-container"),
        (None, "malformed-container"),
    ],
)
def test_unknown_alg(sk: str, hybrid: dict[str, Any], alg: Any, reason: str) -> None:
    def set_alg(env: dict[str, Any]) -> None:
        entry(env)["alg"] = alg

    forged = forge(hybrid, sk, set_alg)
    assert released.verify_envelope(forged)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(forged, pq_policy=policy)
        _rejected_at_pq(res, reason)
        assert res.pq_key_source is None


_KID = "sha256:" + "0" * 64
_ENTRY = {"alg": "ml-dsa-65", "kid": _KID, "sig": "AAAA"}


@pytest.mark.parametrize(
    "value",
    [
        None,
        "text",
        7,
        True,
        [],
        {},
        {"v": 1},
        {"v": 1, "signatures": []},
        {"v": 1, "signatures": "x"},
        {"v": 1, "signatures": ["x"]},
        {"v": 1, "signatures": [[]]},
        {"v": "1", "signatures": [_ENTRY]},
        {"v": 2, "signatures": [_ENTRY]},
        {"v": True, "signatures": [_ENTRY]},
        {"v": 1.0, "signatures": [_ENTRY]},
        {"signatures": [_ENTRY]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "sig": "AAAA"}]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": _KID}]},
        {"v": 1, "signatures": [{**_ENTRY, "kid": "sha256:" + "A" * 64}]},
        {"v": 1, "signatures": [{**_ENTRY, "kid": "sha256:" + "0" * 63}]},
        {"v": 1, "signatures": [{**_ENTRY, "kid": "md5:" + "0" * 32}]},
        {"v": 1, "signatures": [{**_ENTRY, "sig": "not base64!"}]},
        {"v": 1, "signatures": [{**_ENTRY, "sig": "AAA"}]},
        {"v": 1, "signatures": [{**_ENTRY, "sig": "AAB="}]},
        {"v": 1, "signatures": [{**_ENTRY, "sig": 5}]},
        {"v": 1, "signatures": [{**_ENTRY, "pub": "garbage"}]},
        {"v": 1, "signatures": [{**_ENTRY, "pub": None}]},
        {
            "v": 1,
            "signatures": [{**_ENTRY, "pub": "z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"}],
        },
    ],
)
def test_malformed_container(sk: str, value: Any) -> None:
    """Whatever sits under the reserved member is the container. A value that is
    not a well-formed version 1 container is a failure, never a skip."""
    env = issue_with_member(sk, value, params={"amount": 1})
    assert released.verify_envelope(env)
    assert verify_envelope(env, pq_policy="classical")
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy)
        _rejected_at_pq(res, "malformed-container")
        assert res.pq_present is True


def test_duplicate_entries_and_a_removed_sig_are_malformed(
    sk: str, hybrid: dict[str, Any], frozen: None
) -> None:
    def duplicate(env: dict[str, Any]) -> None:
        container(env)["signatures"].append(dict(entry(env)))

    def drop_sig(env: dict[str, Any]) -> None:
        del entry(env)["sig"]

    for mutate in (duplicate, drop_sig):
        forged = forge(hybrid, sk, mutate)
        for policy in NON_CLASSICAL_POLICIES:
            _rejected_at_pq(
                verify_envelope_detailed(forged, pq_policy=policy), "malformed-container"
            )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda env: env.__setitem__("outcome", "denied"),
        lambda env: env.__setitem__("agent_id", "agent-2"),
        lambda env: env.__setitem__("policy_id", "rule:other"),
        lambda env: env.__setitem__("issued_at", "2027-01-01T00:00:00+00:00"),
        lambda env: env.__setitem__("prev_hash", "ab" * 32),
        lambda env: env["action"].__setitem__("verb", "refund"),
        lambda env: env["action"].__setitem__("resource", "treasury/2"),
        lambda env: env["action"]["params"].__setitem__("amount", 1_000_000),
        lambda env: env["action"]["params"].__setitem__("note", "added"),
        lambda env: env["action"]["params"].pop("currency"),
    ],
    ids=[
        "outcome",
        "agent_id",
        "policy_id",
        "issued_at",
        "prev_hash",
        "verb",
        "resource",
        "param-changed",
        "param-added",
        "param-removed",
    ],
)
def test_body_changed_and_resigned_classically(
    sk: str, hybrid: dict[str, Any], frozen: None, mutate: Any
) -> None:
    """The ML-DSA signature covers every member the Ed25519 signature covers."""
    forged = forge(hybrid, sk, mutate)
    assert released.verify_envelope(forged)
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_envelope_detailed(forged, pq_policy=policy), "bad-signature")


def test_container_moved_to_another_envelope(sk: str, pq: Signer, hybrid: dict[str, Any]) -> None:
    def transplant(env: dict[str, Any]) -> None:
        env["action"]["params"][PQ_PARAMS_KEY] = copy.deepcopy(container(hybrid))

    target = issue(sk, verb="refund", resource="treasury", params={"amount": 100_000})
    forged = forge(target, sk, transplant)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            forged, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=sk)
        )
        _rejected_at_pq(res, "bad-signature")


def test_reissued_under_another_ed25519_key(pq: Signer, hybrid: dict[str, Any]) -> None:
    """The ML-DSA signature covers ``pubkey``: a hybrid body cannot be moved
    under another Ed25519 key, even one that signs it correctly."""
    other = new_key()

    def take_over(env: dict[str, Any]) -> None:
        env["pubkey"] = pubkey_of(other)

    forged = forge(hybrid, other, take_over)
    assert released.verify_envelope(forged)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            forged, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=other)
        )
        _rejected_at_pq(res, "bad-signature")


def test_one_bad_entry_among_good_ones_rejects(sk: str) -> None:
    first, second = pq_signer(), pq_signer("ml-dsa-87")
    env = issue(sk, [first, second])
    assert len(container(env)["signatures"]) == 2
    resolver = resolver_for(first, second, signed_by=sk)
    assert verify_envelope(env, pq_policy="pq-required", pq_key_resolver=resolver)

    def break_second(e: dict[str, Any]) -> None:
        target = entry(e, 1)
        raw = bytearray(base64.b64decode(target["sig"]))
        raw[-1] ^= 0x01
        target["sig"] = base64.b64encode(bytes(raw)).decode("ascii")

    forged = forge(env, sk, break_second)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(forged, pq_policy=policy, pq_key_resolver=resolver)
        _rejected_at_pq(res, "bad-signature")


def _deep(depth: int) -> Any:
    node: Any = "leaf"
    for _ in range(depth):
        node = {"n": node}
    return node


def test_hostile_envelopes_never_raise(sk: str, pq: Signer, hybrid: dict[str, Any]) -> None:
    """Every candidate below gets a verdict under every policy. None is accepted
    under ``pq-required``; none makes the verifier raise."""
    candidates: list[Any] = [None, 42, "x", [], {}, {"action": None}, {"action": {"params": 5}}]
    for value in (_deep(40), _deep(500), [[[]]] * 2000, {"v": 1, "signatures": [{}] * 5000}):
        candidates.append(issue_with_member(sk, value, params={}))
    for mutate in (
        lambda c: c.__setitem__("x", _deep(40)),
        lambda c: c.__setitem__("signatures", [dict(c["signatures"][0], x=_deep(40))]),
        lambda c: c["signatures"][0].__setitem__("sig", "A" * 1_000_000),
        lambda c: c["signatures"][0].__setitem__("pub", "z" * 1_000_000),
        lambda c: c["signatures"][0].__setitem__("kid", "sha256:" + "0" * 1_000_000),
        lambda c: c["signatures"][0].__setitem__("alg", "ml-dsa-65" * 100_000),
    ):
        candidates.append(forge(hybrid, sk, lambda env, m=mutate: m(container(env))))
    # Not JSON at all: these fail at the Ed25519 step, without raising.
    for value in ({1, 2}, {1: "a", "b": 2}, object(), b"bytes", float("nan")):
        candidates.append(forge(hybrid, sk, lambda env: None) | {"extra": value})
        not_json = copy.deepcopy(hybrid)
        container(not_json)["x"] = value
        candidates.append(not_json)
    # NaN is not JSON either, but Python serializes it, so it can even be signed.
    candidates.append(forge(hybrid, sk, lambda env: container(env).__setitem__("x", float("nan"))))
    extra_member = dict(hybrid, pq={"v": 1})
    candidates.append(extra_member)

    def boom(issuer: str, alg: str, kid: str) -> bytes | None:
        raise RuntimeError("resolver backend is down")

    for candidate in candidates:
        for policy in ("classical", *NON_CLASSICAL_POLICIES):
            for resolver in (None, resolver_for(pq, signed_by=sk), boom):
                res = verify_envelope_detailed(
                    candidate, pq_policy=policy, pq_key_resolver=resolver
                )
                assert isinstance(res, VerifyResult)
                assert res.ok is (res.stage == "accepted")
                if policy == "pq-required":
                    assert not res.ok
                assert verify_envelope(candidate, pq_policy=policy, pq_key_resolver=resolver) is (
                    res.ok
                )
    # A structural failure still says whether the reserved member is there.
    res = verify_envelope_detailed(extra_member)
    assert (res.stage, res.classical_ok, res.pq_present) == ("structure", None, True)
    assert res.pq_reason == "not-evaluated" and res.pq_verified is None


# ── accepted, but reported for what it is ────────────────────────────────────


def test_unverifiable_without_a_key(sk: str, pq: Signer) -> None:
    env = issue(sk, pq, include_pq_pub=False)
    assert "pub" not in entry(env)
    auto = verify_envelope_detailed(env)
    assert auto.ok and auto.stage == "accepted"
    assert (auto.pq_present, auto.pq_status, auto.pq_reason) == (
        True,
        "not-checked",
        "key-unavailable",
    )
    assert auto.pq_verified is None and auto.pq_key_source is None
    _rejected_at_pq(
        verify_envelope_detailed(env, pq_policy="pq-required"), "key-unavailable", "not-checked"
    )


def test_unknown_members_in_the_container_are_signed_and_ignored(sk: str, pq: Signer) -> None:
    from sm_signing import complete_container, prepare_container

    env = issue(sk)
    prepared = prepare_container(pq)
    prepared["x-note"] = {"origin": "hsm-7"}
    prepared["signatures"][0]["x-created"] = "2026-12-05"
    env.pop("sig")
    env["action"]["params"][PQ_PARAMS_KEY] = prepared
    env["action"]["params"][PQ_PARAMS_KEY] = complete_container(prepared, pq, canonical_bytes(env))
    resign(env, sk)
    res = verify_envelope_detailed(
        env, pq_policy="pq-required", pq_key_resolver=resolver_for(pq, signed_by=sk)
    )
    assert res.ok and res.pq_status == "verified"
    # They are covered by the ML-DSA signature, not merely tolerated.
    forged = forge(env, sk, lambda e: container(e).__setitem__("x-note", {"origin": "hsm-8"}))
    _rejected_at_pq(verify_envelope_detailed(forged), "bad-signature")


def test_legacy_envelope_still_passes(sk: str) -> None:
    legacy = issue(sk)
    assert released.verify_envelope(legacy)
    assert verify_envelope(legacy) is True
    for policy in ("classical", "auto"):
        res = verify_envelope_detailed(legacy, pq_policy=policy)
        assert res.ok and res and res.stage == "accepted" and res.detail == "envelope verifies"
        assert res.classical_ok is True and res.pq_present is False
        assert res.pq_status == "not-checked" and res.pq_verified is None
    assert verify_envelope_detailed(legacy).pq_reason == "no-container"
    assert verify_envelope_detailed(legacy, pq_policy="classical").pq_reason == "policy-classical"
    _rejected_at_pq(
        verify_envelope_detailed(legacy, pq_policy="pq-required"), "no-container", "not-checked"
    )


def test_default_output_is_unchanged(sk: str) -> None:
    """Without ``pq_signer`` the new arguments change nothing, byte for byte."""
    fields: dict[str, Any] = {
        "agent_id": "agent-1",
        "verb": "spend",
        "resource": "treasury",
        "params": {"amount": 100, "nested": {"b": [1, 2], "a": None}},
        "policy_id": "rule:spend-limit",
        "outcome": "conditional",
        "prev_hash": "cd" * 32,
        "issued_at": TS,
    }
    old = released.issue_envelope(sk, **fields)
    for extra in ({}, {"pq_signer": None}, {"pq_signer": None, "include_pq_pub": False}):
        new = issue_envelope(sk, **fields, **extra)
        assert json.dumps(new) == json.dumps(old)
        assert canonical_bytes(new) == released.canonical_bytes(old)
        assert envelope_hash(new) == released.envelope_hash(old)
        assert new["action"]["params"] is fields["params"]  # as before: not copied


# ── the accepted paths ───────────────────────────────────────────────────────


def test_hybrid_round_trip_under_every_policy(
    sk: str, pq: Signer, hybrid: dict[str, Any], frozen: None
) -> None:
    assert released.verify_envelope(hybrid)
    assert verify_envelope(hybrid) is True
    classical = verify_envelope_detailed(hybrid, pq_policy="classical")
    assert classical.ok and classical.pq_present is True
    assert (classical.pq_status, classical.pq_reason) == ("not-checked", "policy-classical")
    auto = verify_envelope_detailed(hybrid)
    # Nobody but the envelope vouches for the key: accepted on Ed25519, and the
    # post-quantum signature is reported as not trusted, never as verified.
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    assert auto.pq_verified is None and auto.pq_key_source == "inline"
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            hybrid, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=sk)
        )
        assert res.ok and res.stage == "accepted" and res.detail == "envelope verifies"
        assert (res.classical_ok, res.pq_present, res.pq_status) == (True, True, "verified")
        assert res.pq_key_source == "resolver" and res.pq_pin_required is False
        assert "ml-dsa-65" in res.pq_detail


def test_container_layout(sk: str, pq: Signer, hybrid: dict[str, Any]) -> None:
    assert set(hybrid) == released._FIELDS  # still exactly eight members
    assert set(hybrid["action"]) == released._ACTION_FIELDS
    params = hybrid["action"]["params"]
    assert {k: v for k, v in params.items() if k != PQ_PARAMS_KEY} == {
        "amount": 100,
        "currency": "EUR",
    }
    assert PQ_PARAMS_KEY == "stellarminds.ai.hybrid_signatures"
    box = container(hybrid)
    assert set(box) == {"v", "signatures"} and box["v"] == 1 and len(box["signatures"]) == 1
    only = entry(hybrid)
    assert set(only) == {"alg", "kid", "sig", "pub"}
    assert only["alg"] == "ml-dsa-65"
    assert only["kid"] == kid_of(pq) and only["pub"] == pub_of(pq)
    assert len(base64.b64decode(only["sig"], validate=True)) == 3309  # FIPS 204, ML-DSA-65
    assert only["pub"].startswith("z")
    # The Ed25519 members are what they always were.
    assert hybrid["pubkey"] == pubkey_of(sk) and len(hybrid["sig"]) == 128
    # Size on the wire (SPEC §7.9).
    assert 7_000 < len(json.dumps(hybrid, separators=(",", ":"))) < 8_000
    small = issue(sk, pq, include_pq_pub=False)
    assert 4_500 < len(json.dumps(small, separators=(",", ":"))) < 5_200


def test_signing_order_is_nested(sk: str, pq: Signer, hybrid: dict[str, Any]) -> None:
    """Rebuild both signing inputs by hand, without the library's helpers."""
    from sm_signing import SigAlg, verifier_for

    def dumps(obj: Any) -> bytes:
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    # 1. ML-DSA: over the envelope without `sig` and without the entry's `sig`.
    unsigned = copy.deepcopy(hybrid)
    del unsigned["sig"]
    pq_sig = base64.b64decode(entry(unsigned).pop("sig"))
    message = b"sm-signing/hybrid/v1\x00" + dumps(unsigned)
    assert message == pq_signing_input(hybrid)
    assert message.startswith(PQ_PROFILE.encode("ascii") + b"\x00")
    assert verifier_for(SigAlg.ML_DSA_65, pq.public_key_multibase()).verify(message, pq_sig)
    # 2. Ed25519: over the envelope without `sig`, the entry's `sig` included.
    classical = {k: v for k, v in hybrid.items() if k != "sig"}
    assert entry(classical)["sig"]
    assert dumps(classical) == canonical_bytes(hybrid)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(hybrid["pubkey"])).verify(
        bytes.fromhex(hybrid["sig"]), dumps(classical)
    )
    # The ML-DSA signature does not cover the Ed25519 one, nor itself.
    assert hybrid["sig"].encode() not in message and entry(hybrid)["sig"].encode() not in message


def test_issuing_does_not_change_the_callers_params(sk: str, pq: Signer) -> None:
    params = {"amount": 100, "nested": {"k": [1, 2]}}
    before = copy.deepcopy(params)
    env = issue(sk, pq, params=params)
    assert params == before and PQ_PARAMS_KEY not in params
    assert env["action"]["params"] is not params
    assert env["action"]["params"]["nested"] == {"k": [1, 2]}


def test_hybrid_issuing_is_randomized(sk: str, pq: Signer) -> None:
    first, second = issue(sk, pq), issue(sk, pq)
    assert entry(first)["sig"] != entry(second)["sig"]
    assert first["sig"] != second["sig"] and envelope_hash(first) != envelope_hash(second)
    assert pq_signing_input(first) == pq_signing_input(second)  # same input, fresh randomness
    assert verify_envelope(first) and verify_envelope(second)


def test_without_pub_and_a_resolver(sk: str, pq: Signer) -> None:
    env = issue(sk, pq, include_pq_pub=False, outcome="denied")
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            env, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=sk)
        )
        assert res.ok and res.pq_status == "verified" and res.pq_key_source == "resolver"


@pytest.mark.parametrize("alg", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_every_ml_dsa_parameter_set(sk: str, alg: str) -> None:
    signer = pq_signer(alg)
    env = issue(sk, signer)
    assert entry(env)["alg"] == alg
    assert released.verify_envelope(env)
    res = verify_envelope_detailed(
        env, pq_policy="pq-required", pq_key_resolver=resolver_for(signer, signed_by=sk)
    )
    assert res.ok and res.pq_status == "verified"


def test_hybrid_and_plain_envelopes_chain_together(sk: str, pq: Signer) -> None:
    first = issue(sk, pq, verb="read", params={})
    second = issue(sk, None, verb="spend", prev_hash=envelope_hash(first))
    third = issue(sk, pq, verb="read", prev_hash=envelope_hash(second), include_pq_pub=False)
    chain = [first, second, third]
    shuffled = [third, first, second]
    resolver = resolver_for(pq, signed_by=sk)
    assert released.order_chain(shuffled) == chain
    assert order_chain(shuffled) == chain
    assert order_chain(shuffled, pq_policy="classical") == chain
    assert order_chain(shuffled, pq_key_resolver=resolver) == chain
    # `pq-required` holds every link to the policy: the plain one fails it.
    assert order_chain(shuffled, pq_policy="pq-required", pq_key_resolver=resolver) is None
    hybrid_only = [first, issue(sk, pq, prev_hash=envelope_hash(first))]
    assert (
        order_chain(hybrid_only[::-1], pq_policy="pq-required", pq_key_resolver=resolver)
        == hybrid_only
    )
    assert order_chain(hybrid_only, pq_policy="pq-required") is None  # no trusted key
    # A forged post-quantum signature in one link rejects the chain, even though
    # the forger re-linked and re-signed everything after it.
    bad_first = forge(first, sk, flip_pq_signature)
    relinked = resign(dict(second, prev_hash=envelope_hash(bad_first)), sk)
    assert released.order_chain([bad_first, relinked]) == [bad_first, relinked]
    assert order_chain([bad_first, relinked]) is None
