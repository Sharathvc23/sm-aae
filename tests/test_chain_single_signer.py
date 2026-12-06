# SPDX-License-Identifier: MIT
"""A chain is signed by one key (``SPEC.md`` §4).

``order_chain`` accepts a set only when every envelope carries the same Ed25519
``pubkey``. ``agent_id`` is a label the issuer writes, so an envelope that copies
it (and a valid ``prev_hash``) but is signed by another key does not belong to
the chain, under any policy and any verifier configuration.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * every member has already passed single-envelope verification, so its
    ``pubkey`` is 64 hex characters;
  * ``pubkey`` names the key; its hex spelling (upper or lower case) does not.

GAPS it must not have
  * a member under another key accepted because it is valid on its own, under
    its own key's resolver entry or pin;
  * the rule applied under some policies only;
  * a same-key chain rejected because its members spell the key differently.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. a foreign-key tip ordered as part of the chain     -> ``test_foreign_*_tip_*``
  2. a foreign-key member in the middle or at genesis  -> ``test_foreign_key_*``
  3. an upper-case ``pubkey`` treated as another signer -> ``test_same_key_*``

The classical cases run without the ``pq`` extra; the hybrid ones need it.
Order: rejections first, the accepted chains last.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import envelope_0_1_0 as released
import pytest
from pq_support import issue, new_key, pin, pq_signer, require_pq, resign, resolver_for

from sm_aae import envelope_hash, order_chain, verify_envelope

POLICIES = ("classical", "auto", "pq-required")


def _either(*resolvers: Callable[[str, str, str], bytes | None]) -> Any:
    """One resolver over several signers' keys, each still trusted for its own
    signer only: the normal deployment of a verifier that knows many agents."""

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        for r in resolvers:
            found = r(issuer, alg, kid)
            if found is not None:
                return found
        return None

    return resolve


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


# --- classical envelopes: no extra needed ------------------------------------


@pytest.mark.parametrize("policy", POLICIES)
def test_foreign_plain_tip_is_not_part_of_the_chain(policy: str) -> None:
    a, e = new_key(), new_key()
    first = issue(a)
    second = issue(a, prev_hash=envelope_hash(first), outcome="denied")
    tip = issue(e, prev_hash=envelope_hash(second))  # same agent_id, other key
    assert verify_envelope(tip, pq_policy="classical")  # valid on its own
    assert order_chain([first, second, tip], pq_policy=policy) is None
    assert order_chain([tip, second, first], pq_policy=policy) is None


@pytest.mark.parametrize("policy", POLICIES)
def test_foreign_key_member_in_the_middle_rejects_the_chain(policy: str) -> None:
    a, e = new_key(), new_key()
    first = issue(a)
    middle = issue(e, prev_hash=envelope_hash(first))
    last = issue(a, prev_hash=envelope_hash(middle))
    assert order_chain([first, middle, last], pq_policy=policy) is None


@pytest.mark.parametrize("policy", POLICIES)
def test_foreign_key_genesis_rejects_the_chain(policy: str) -> None:
    a, e = new_key(), new_key()
    first = issue(e)
    second = issue(a, prev_hash=envelope_hash(first))
    assert order_chain([first, second], pq_policy=policy) is None


def test_the_0_1_0_verifier_ordered_a_foreign_key_member() -> None:
    """Recorded so the change of verdict is deliberate: 0.1.0 grouped by label only."""
    a, e = new_key(), new_key()
    first = issue(a)
    tip = issue(e, prev_hash=envelope_hash(first))
    assert released.order_chain([first, tip]) == [first, tip]
    assert order_chain([first, tip]) is None


def test_same_key_in_upper_case_hex_is_the_same_signer() -> None:
    """``pubkey`` is compared as the key, not as its spelling."""
    a = new_key()
    first = issue(a)
    second = issue(a, prev_hash=envelope_hash(first))
    upper = copy.deepcopy(second)
    upper["pubkey"] = upper["pubkey"].upper()
    resign(upper, a)
    assert verify_envelope(upper)
    assert order_chain([upper, first]) == [first, upper]


@pytest.mark.parametrize("policy", ("classical", "auto"))
def test_same_key_plain_chain_still_orders(policy: str) -> None:
    a = new_key()
    first = issue(a)
    second = issue(a, prev_hash=envelope_hash(first), outcome="denied")
    third = issue(a, prev_hash=envelope_hash(second))
    assert order_chain([third, first, second], pq_policy=policy) == [first, second, third]


# --- hybrid envelopes: need the extra ----------------------------------------


def _hybrid_chain() -> dict[str, Any]:
    """Signer A's two hybrid envelopes, and tips by signer E (another Ed25519
    key, the same agent_id): one plain, one hybrid under E's own ML-DSA key."""
    require_pq()
    a, e = new_key(), new_key()
    pa, pe = pq_signer(), pq_signer()
    a0 = issue(a, pa)
    a1 = issue(a, pa, prev_hash=envelope_hash(a0), outcome="denied")
    plain_tip = issue(e, prev_hash=envelope_hash(a1), params={"amount": 10**6})
    hybrid_tip = issue(e, pe, prev_hash=envelope_hash(a1), params={"amount": 10**6})
    res_a = resolver_for(pa, signed_by=a)
    res_e = resolver_for(pe, signed_by=e)
    return {
        "a": a,
        "pa": pa,
        "own": [a0, a1],
        "plain_tip": plain_tip,
        "hybrid_tip": hybrid_tip,
        "res_a": res_a,
        "res_ae": _either(res_a, res_e),
    }


def _configurations(c: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every verifier configuration a foreign tip has to get past."""
    pinned = _store()
    pin(pinned, c["a"], c["pa"])
    return {
        "none": {},
        "resolver-a": {"pq_key_resolver": c["res_a"]},
        "resolver-a-and-e": {"pq_key_resolver": c["res_ae"]},
        "a-pinned": {"pq_binding_store": pinned},
        "a-pinned-trust-inline": {"pq_binding_store": pinned, "pq_trust_inline_pub": True},
        "resolver-a-and-e-a-pinned": {"pq_key_resolver": c["res_ae"], "pq_binding_store": pinned},
    }


@pytest.mark.parametrize("tip", ("plain_tip", "hybrid_tip"))
@pytest.mark.parametrize("policy", POLICIES)
def test_foreign_tip_on_a_hybrid_chain_is_rejected_in_every_configuration(
    policy: str, tip: str
) -> None:
    c = _hybrid_chain()
    for name, config in _configurations(c).items():
        chain = [*c["own"], c[tip]]
        assert order_chain(chain, pq_policy=policy, **config) is None, name
        assert order_chain(chain[::-1], pq_policy=policy, **config) is None, name


def test_foreign_hybrid_tip_is_valid_on_its_own_when_its_key_is_trusted() -> None:
    """The tip is rejected as a chain member, not as an envelope."""
    c = _hybrid_chain()
    for policy in POLICIES:
        assert verify_envelope(c["hybrid_tip"], pq_policy=policy, pq_key_resolver=c["res_ae"])


@pytest.mark.parametrize("policy", POLICIES)
def test_same_key_hybrid_chain_still_orders(policy: str) -> None:
    c = _hybrid_chain()
    for name, config in _configurations(c).items():
        if policy == "pq-required" and name == "none":
            continue  # no trusted key at all: rejected, as for one envelope
        own = c["own"]
        assert order_chain(own[::-1], pq_policy=policy, **config) == own, name
