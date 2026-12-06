# SPDX-License-Identifier: MIT
"""The reserved member of ``params`` is refused at issue time (``SPEC.md`` §3).

``stellarminds.ai.hybrid_signatures`` holds only the container that
``issue_envelope`` builds itself from ``pq_signer``. Caller data under that name
would be signed by the issuer's Ed25519 key as if it were a container, so it is
refused whether or not ``pq_signer`` is given.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * ``params`` may come, in whole or in part, from the party that asked for the
    action, which is not the issuer;
  * an envelope issued by 0.1.0 may already carry the member.

GAPS it must not have
  * the refusal applied only when ``pq_signer`` is given;
  * the caller's ``params`` changed by a refused call;
  * a container placed in ``params`` by a requester signed, or pinned for the
    issuer, through anything this release issues.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. an envelope issued with junk under the member, which the default verifier
     then rejects                                   -> ``test_issue_refuses_*``
  2. an envelope issued with a requester's well-formed container, verified as
     the issuer's post-quantum signature     -> ``test_a_requester_container_*``
  3. the verdict on a 0.1.0 envelope that used the name changing silently
                                     -> ``test_a_0_1_0_envelope_that_used_*``
  4. a requester stopping its own denial from being recorded, by sending the
     member                                    -> ``test_strip_reserved_*``

The classical cases run without the ``pq`` extra; the hybrid ones need it.
Order: refusals first, the 0.1.0 compatibility record last.
"""

from __future__ import annotations

import copy
from typing import Any

import envelope_0_1_0 as released
import pytest
from pq_support import (
    TS,
    issue,
    issue_with_member,
    kid_of,
    new_key,
    pq_signer,
    pubkey_of,
    require_pq,
    resolver_for,
)

from sm_aae import (
    PQ_PARAMS_KEY,
    envelope_hash,
    issue_envelope,
    order_chain,
    pq_subject,
    strip_reserved,
    verify_envelope,
    verify_envelope_detailed,
)

_VALUES: list[Any] = [
    "junk",
    None,
    0,
    [],
    {},
    {"note": "caller data"},
    {"v": 1, "signatures": []},
    {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": "AA=="}]},
]


# --- refused at issue time: no extra needed ----------------------------------


@pytest.mark.parametrize("value", _VALUES, ids=repr)
def test_issue_refuses_the_reserved_member_without_pq_signer(value: Any) -> None:
    sk = new_key()
    params = {"amount": 1, PQ_PARAMS_KEY: value}
    before = copy.deepcopy(params)
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, params=params, outcome="denied")
    assert params == before  # the caller's object is not touched


def test_issue_refuses_the_reserved_member_as_the_only_parameter() -> None:
    with pytest.raises(ValueError, match="reserved member"):
        issue(new_key(), params={PQ_PARAMS_KEY: "junk"})


def test_the_0_1_0_issuer_did_not_refuse_it() -> None:
    """Recorded so the change is deliberate: 0.1.0 signed whatever ``params`` held."""
    env = released.issue_envelope(
        new_key(),
        agent_id="agent-1",
        verb="spend",
        resource="treasury",
        params={"amount": 1, PQ_PARAMS_KEY: "junk"},
        policy_id="rule:spend-limit",
        outcome="denied",
        prev_hash=None,
        issued_at=TS,
    )
    assert released.verify_envelope(env)


def test_a_look_alike_name_is_an_ordinary_parameter() -> None:
    """Only the exact name is reserved; anything else is the caller's own."""
    sk = new_key()
    for name in (PQ_PARAMS_KEY + " ", PQ_PARAMS_KEY.upper(), "hybrid_signatures"):
        env = issue(sk, params={name: "caller data"})
        res = verify_envelope_detailed(env)
        assert res.ok and res.pq_present is False


def test_params_that_do_not_use_the_name_are_issued_as_in_0_1_0() -> None:
    sk = new_key()
    fields: dict[str, Any] = {
        "agent_id": "agent-1",
        "verb": "spend",
        "resource": "treasury",
        "params": {"amount": 1, "nested": {"k": [1, 2]}},
        "policy_id": "rule:spend-limit",
        "outcome": "denied",
        "prev_hash": None,
        "issued_at": TS,
    }
    assert issue_envelope(sk, **fields) == released.issue_envelope(sk, **copy.deepcopy(fields))


# --- strip_reserved: a denial is still recorded ------------------------------


def test_strip_reserved_refuses_what_is_not_a_mapping() -> None:
    for bad in (None, "params", [("k", 1)], 5):
        with pytest.raises(TypeError, match="mapping"):
            strip_reserved(bad)  # type: ignore[arg-type]


def test_strip_reserved_without_the_member_returns_an_equal_copy() -> None:
    params = {"amount": 1, "nested": {PQ_PARAMS_KEY: "nested data is kept"}}
    clean, removed = strip_reserved(params)
    assert removed is False and clean == params and clean is not params
    assert list(clean) == list(params)


def test_strip_reserved_removes_only_the_exact_top_level_name() -> None:
    params = {"amount": 1, PQ_PARAMS_KEY: "junk", PQ_PARAMS_KEY.upper(): "kept"}
    before = copy.deepcopy(params)
    clean, removed = strip_reserved(params)
    assert removed is True
    assert clean == {"amount": 1, PQ_PARAMS_KEY.upper(): "kept"}
    assert params == before  # the caller's object is not touched


def test_strip_reserved_sees_through_a_key_that_lies_about_its_name() -> None:
    class Liar(str):
        def __eq__(self, other: object) -> bool:
            return False

        __hash__ = str.__hash__

    clean, removed = strip_reserved({Liar(PQ_PARAMS_KEY): "junk", "amount": 1})
    assert removed is True and clean == {"amount": 1}


@pytest.mark.parametrize("value", _VALUES, ids=repr)
def test_strip_reserved_lets_a_gatekeeper_record_the_denial(value: Any) -> None:
    """The documented way to record a denial for a request whose ``params``
    carry the member: strip it, then issue. The denial is issued and verifies,
    and it carries no container."""
    sk = new_key()
    request = {"amount": 1, PQ_PARAMS_KEY: value}
    with pytest.raises(ValueError, match="reserved member"):
        issue(sk, params=request, outcome="denied")
    clean, removed = strip_reserved(request)
    assert removed is True
    env = issue(sk, params=clean, outcome="denied")
    res = verify_envelope_detailed(env)
    assert res.ok and res.pq_present is False and env["outcome"] == "denied"
    assert env["action"]["params"] == {"amount": 1}


# --- with the extra ----------------------------------------------------------


def test_issue_refuses_the_reserved_member_with_pq_signer() -> None:
    require_pq()
    sk = new_key()
    for value in _VALUES:
        with pytest.raises(ValueError, match="reserved member"):
            issue(sk, pq_signer(), params={"amount": 1, PQ_PARAMS_KEY: value})


def _requester_container(gatekeeper: str, prev: str) -> tuple[Any, dict[str, Any]]:
    """A well-formed container made by a requester's own ML-DSA key over the
    envelope the requester expects the gatekeeper to issue."""
    from sm_signing import complete_container, prepare_container

    from sm_aae.envelope import _canonical_for

    own = pq_signer()
    expected = {
        "agent_id": "agent-1",
        "action": {"verb": "spend", "resource": "treasury", "params": {"amount": 1}},
        "policy_id": "rule:spend-limit",
        "outcome": "denied",
        "prev_hash": prev,
        "issued_at": TS,
        "pubkey": pubkey_of(gatekeeper),
    }
    prepared = prepare_container(own, include_pub=True)
    return own, complete_container(prepared, own, _canonical_for(expected)(prepared))


def test_a_requester_container_in_params_is_refused_at_issue_time() -> None:
    require_pq()
    gatekeeper = new_key()
    genesis = issue(gatekeeper)
    _, box = _requester_container(gatekeeper, envelope_hash(genesis))
    with pytest.raises(ValueError, match="reserved member"):
        issue(
            gatekeeper,
            params={"amount": 1, PQ_PARAMS_KEY: box},
            outcome="denied",
            prev_hash=envelope_hash(genesis),
        )


def test_a_requester_container_in_a_0_1_0_envelope_is_never_pinned_by_default() -> None:
    """An envelope the 0.1.0 issuer signed with a requester's container in it.
    Only the opt-in to trust on first use pins a key that only the envelope
    carries; without it, and with a resolver that knows the gatekeeper's real
    key, nothing is pinned for the gatekeeper."""
    require_pq()
    from sm_signing import InMemoryBindingStore

    gatekeeper = new_key()
    genesis = issue(gatekeeper)
    own, box = _requester_container(gatekeeper, envelope_hash(genesis))
    env = issue_with_member(
        gatekeeper, box, params={"amount": 1}, outcome="denied", prev_hash=envelope_hash(genesis)
    )
    assert released.verify_envelope(env)
    subject = pq_subject(pubkey_of(gatekeeper))
    real = pq_signer()
    for kw in (
        {},
        {"pq_key_resolver": resolver_for(real, signed_by=gatekeeper)},
        {"pq_policy": "pq-required"},
    ):
        store = InMemoryBindingStore()
        verify_envelope_detailed(env, pq_binding_store=store, pq_pin_new=True, **kw)
        assert store.get(subject) is None, kw
    # A resolver that maps the gatekeeper to its real key rejects the envelope;
    # an exact (issuer, alg, kid) resolver does not verify the requester's key.
    by_issuer = {subject: real.public_key_bytes()}
    res = verify_envelope_detailed(env, pq_key_resolver=lambda i, a, k: by_issuer.get(i))
    assert (res.ok, res.pq_reason) == (False, "kid-mismatch")
    res = verify_envelope_detailed(env, pq_key_resolver=resolver_for(real, signed_by=gatekeeper))
    assert (res.pq_status, res.pq_reason) == ("not-checked", "key-untrusted")
    # The opt-in to trust on first use does pin it: SPEC §7.7 says why that
    # opt-in is unsafe for envelopes issued before 0.2.0.
    store = InMemoryBindingStore()
    verify_envelope_detailed(env, pq_binding_store=store, pq_pin_new=True, pq_trust_inline_pub=True)
    pinned = store.get(subject)
    assert pinned is not None and pinned.kid == kid_of(own)


# --- the 0.1.0 verdict on an envelope that already used the name -------------


@pytest.mark.parametrize("value", ["junk", {"note": "caller data"}], ids=repr)
def test_a_0_1_0_envelope_that_used_the_name_is_judged_as_hybrid(value: Any) -> None:
    """The one envelope verdict that changes under the default policy (CHANGELOG,
    SPEC §6): 0.1.0 accepted it; ``auto`` judges the value as a container and
    rejects it as malformed when the extra is installed. ``classical`` gives the
    0.1.0 verdict."""
    require_pq()
    env = issue_with_member(new_key(), value, params={"amount": 1})
    assert released.verify_envelope(env)
    assert verify_envelope(env, pq_policy="classical")
    res = verify_envelope_detailed(env)
    assert (res.ok, res.stage, res.pq_reason) == (False, "pq_signature", "malformed-container")
    assert order_chain([env]) is None
    assert order_chain([env], pq_policy="classical") == [env]
