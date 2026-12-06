# SPDX-License-Identifier: MIT
"""A key that only the envelope carries is never reported as verified (``SPEC.md`` §7.4, §7.6).

Whoever can forge an envelope's Ed25519 signature can put an ML-DSA key of their
own in an entry's ``pub`` and sign with it. A signature that verifies only under
that key therefore says nothing the Ed25519 signature does not already say. It
is reported as ``not-checked`` / ``key-untrusted`` with key source ``inline``,
and ``pq_verified`` is ``None``, under every policy, with or without a resolver
and with or without ``pq_trust_inline_pub``. The decision is unchanged.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * the profile implementation reports where each entry's key came from;
  * a verifier with no resolver and no pin has no key of its own for anybody;
  * ``pq_trust_inline_pub`` changes what is accepted, never what is reported.

GAPS it must not have
  * the downgrade applied only when a resolver is given;
  * the downgrade changing an accept/reject decision;
  * an envelope with a trusted entry and an inline entry reported as untrusted.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``auto`` with no resolver reports an inline key as verified
                                        -> ``test_no_resolver_*``
  2. trust on first use reports the inline key as verified
                                        -> ``test_trust_on_first_use_*``
  3. a requester's container in an envelope that 0.1.0 issued is reported as
     the issuer's verified post-quantum signature
                                        -> ``test_a_0_1_0_envelope_*``

Order: boundary cases, then the 0.1.0 case, then the verdict table, then
enrolment, and the trusted (happy) path last.
"""

from __future__ import annotations

from typing import Any

import envelope_0_1_0 as released
import pytest
from pq_support import (
    NON_CLASSICAL_POLICIES,
    TS,
    issue,
    issue_with_member,
    new_key,
    pq_signer,
    pubkey_of,
    require_pq,
    resign,
    resolver_for,
)

from sm_aae import (
    PQ_PARAMS_KEY,
    envelope_hash,
    order_chain,
    pq_subject,
    verify_envelope,
    verify_envelope_detailed,
)

pytestmark = pytest.mark.usefixtures("needs_pq")


@pytest.fixture
def needs_pq() -> None:
    require_pq()


def _untrusted(res: Any) -> None:
    assert (res.pq_status, res.pq_reason, res.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert res.pq_verified is None


# --- boundary: the envelope's own key, and nothing else ----------------------


def test_no_resolver_auto_reports_an_inline_key_as_untrusted() -> None:
    env = issue(new_key(), pq_signer())
    res = verify_envelope_detailed(env)
    assert res.ok and res.stage == "accepted" and res.pq_present
    _untrusted(res)
    assert "rests on its Ed25519 signature only" in res.pq_detail


def test_no_resolver_pq_required_still_rejects() -> None:
    env = issue(new_key(), pq_signer())
    res = verify_envelope_detailed(env, pq_policy="pq-required")
    assert (res.ok, res.stage) == (False, "pq_signature")
    _untrusted(res)


def test_a_wrong_inline_signature_is_still_a_failure() -> None:
    """The downgrade applies to a signature that verified, never to one that did
    not: a bad signature stays ``failed`` and rejects."""
    sk = new_key()
    env = issue(sk, pq_signer())
    env["outcome"] = "denied"
    res = verify_envelope_detailed(resign(env, sk))
    assert (res.ok, res.pq_status, res.pq_reason) == (False, "failed", "bad-signature")
    assert res.pq_verified is False


def test_trust_on_first_use_accepts_and_still_reports_untrusted() -> None:
    env = issue(new_key(), pq_signer())
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy, pq_trust_inline_pub=True)
        assert res.ok, policy
        _untrusted(res)
        assert "trust on first use" in res.pq_detail


# --- the 0.1.0 case ----------------------------------------------------------


def test_a_0_1_0_envelope_with_a_requester_container_is_not_reported_as_verified() -> None:
    """0.1.0 signed whatever ``params`` held. A requester that predicted the
    gatekeeper's envelope could put a valid container made with its OWN ML-DSA
    key there. That container must not be reported as the gatekeeper's verified
    post-quantum signature."""
    from sm_signing import complete_container, prepare_container

    from sm_aae.envelope import _canonical_for

    gatekeeper = new_key()
    genesis = issue(gatekeeper)
    expected = {
        "agent_id": "agent-1",
        "action": {"verb": "spend", "resource": "treasury", "params": {"amount": 1}},
        "policy_id": "rule:spend-limit",
        "outcome": "denied",
        "prev_hash": envelope_hash(genesis),
        "issued_at": TS,
        "pubkey": pubkey_of(gatekeeper),
    }
    own = pq_signer()
    prepared = prepare_container(own, include_pub=True)
    box = complete_container(prepared, own, _canonical_for(expected)(prepared))
    env = released.issue_envelope(
        gatekeeper,
        agent_id="agent-1",
        verb="spend",
        resource="treasury",
        params={"amount": 1, PQ_PARAMS_KEY: box},
        policy_id="rule:spend-limit",
        outcome="denied",
        prev_hash=envelope_hash(genesis),
        issued_at=TS,
    )
    assert env == issue_with_member(
        gatekeeper, box, params={"amount": 1}, outcome="denied", prev_hash=envelope_hash(genesis)
    )
    res = verify_envelope_detailed(env)
    assert res.ok  # `auto` accepts on Ed25519, as before
    _untrusted(res)
    assert order_chain([env, genesis]) == [genesis, env]


# --- the decision does not change --------------------------------------------


@pytest.mark.parametrize("trust", [False, True])
@pytest.mark.parametrize("policy", ["classical", *NON_CLASSICAL_POLICIES])
def test_the_verdict_table_is_unchanged(policy: str, trust: bool) -> None:
    """Accept/reject for an envelope whose only key is its own ``pub``: what
    0.2.0 decided before this report was corrected."""
    env = issue(new_key(), pq_signer())
    kw: dict[str, Any] = {"pq_policy": policy, "pq_trust_inline_pub": trust}
    expected_ok = policy != "pq-required" or trust
    res = verify_envelope_detailed(env, **kw)
    assert res.ok is expected_ok
    assert verify_envelope(env, **kw) is expected_ok
    assert (order_chain([env], **kw) == [env]) is expected_ok
    # Under no combination is the inline key reported as verified.
    assert res.pq_status != "verified" and res.pq_verified is not True


def test_a_pinned_signer_with_another_inline_key_is_rejected_as_before() -> None:
    from sm_signing import InMemoryBindingStore

    sk = new_key()
    store = InMemoryBindingStore()
    enrolled = pq_signer()
    verify_envelope_detailed(
        issue(sk, enrolled),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(enrolled, signed_by=sk),
    )
    assert store.get(pq_subject(pubkey_of(sk))) is not None
    other = issue(sk, pq_signer())
    for trust in (False, True):
        res = verify_envelope_detailed(other, pq_binding_store=store, pq_trust_inline_pub=trust)
        assert res.ok is False and res.pq_verified is not True


# --- enrolment ---------------------------------------------------------------


def test_trust_on_first_use_pins_and_the_pin_is_then_verified() -> None:
    """Trust on first use still pins (rule unchanged). The NEXT envelope is
    checked against the pin, which the verifier now holds: that is ``verified``
    with key source ``pinned``."""
    from sm_signing import InMemoryBindingStore

    sk = new_key()
    signer = pq_signer()
    store = InMemoryBindingStore()
    first = issue(sk, signer)
    res = verify_envelope_detailed(
        first, pq_binding_store=store, pq_pin_new=True, pq_trust_inline_pub=True
    )
    assert res.ok
    _untrusted(res)
    assert store.get(pq_subject(pubkey_of(sk))) is not None
    second = verify_envelope_detailed(issue(sk, signer), pq_binding_store=store)
    assert second.ok and (second.pq_status, second.pq_key_source) == ("verified", "pinned")
    assert second.pq_verified is True


# --- happy path: a key the verifier vouches for --------------------------------


def test_a_trusted_entry_next_to_an_inline_one_is_verified() -> None:
    sk = new_key()
    known, unknown = pq_signer(), pq_signer("ml-dsa-87")
    env = issue(sk, [known, unknown])
    res = verify_envelope_detailed(env, pq_key_resolver=resolver_for(known, unknown, signed_by=sk))
    assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "resolver")
    assert res.pq_verified is True


def test_a_resolver_key_is_verified_under_every_policy() -> None:
    sk = new_key()
    signer = pq_signer()
    env = issue(sk, signer)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            env, pq_policy=policy, pq_key_resolver=resolver_for(signer, signed_by=sk)
        )
        assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "resolver")
        assert res.pq_verified is True
