# SPDX-License-Identifier: MIT
"""Pins and chains (``SPEC.md`` §7.7): a pin applies from the signer's first
hybrid envelope onward, and ``order_chain(pq_pin_new=True)`` writes pins only
when every member is accepted under them.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * a chain is signed by one key, so it has one signer and at most one pin;
  * a hybrid envelope's ``prev_hash`` is covered by its ML-DSA signature, so the
    plain envelopes before the first hybrid one are fixed by it;
  * the binding store may be written by another verifier at any moment.

GAPS it must not have
  * enrolling a signer making its own pre-hybrid history fail as a chain;
  * a pinned signer's chain accepted with no envelope checked against the pin;
  * a plain envelope after a hybrid one escaping the pin;
  * a pin written from a chain that the pin would then reject, or from a chain
    that was rejected;
  * a pin that depends on the order the set was given in.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. a pinned signer's all-plain chain accepted   -> ``test_a_chain_without_*``
  2. a plain envelope linked after the first hybrid one accepted
                                                  -> ``test_a_plain_envelope_after_*``
  3. history rejected after enrolment             -> ``test_enrolling_*``
  4. a pin written although a member fails under it -> ``test_nothing_is_pinned_*``
  5. a pin raced by another verifier ignored      -> ``test_a_pin_written_meanwhile_*``

Order: rejections first, enrolment paths last.
"""

from __future__ import annotations

from typing import Any

import pytest
from pq_support import (
    issue,
    kid_of,
    new_key,
    pin,
    pq_signer,
    pubkey_of,
    require_pq,
    resolver_for,
)

from sm_aae import envelope_hash, order_chain, pq_subject, verify_envelope_detailed


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    require_pq()


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _history() -> dict[str, Any]:
    """Signer B: two plain envelopes issued before it had an ML-DSA key, then two
    hybrid ones. The verifier's resolver knows B's ML-DSA key."""
    b, pb = new_key(), pq_signer()
    p0 = issue(b)
    p1 = issue(b, prev_hash=envelope_hash(p0), outcome="denied")
    h2 = issue(b, pb, prev_hash=envelope_hash(p1))
    h3 = issue(b, pb, prev_hash=envelope_hash(h2), outcome="denied")
    return {
        "b": b,
        "pb": pb,
        "chain": [p0, p1, h2, h3],
        "resolver": resolver_for(pb, signed_by=b),
        "subject": pq_subject(pubkey_of(b)),
    }


def _pinned(h: dict[str, Any]) -> Any:
    store = _store()
    pin(store, h["b"], h["pb"])
    return store


# --- a pin still binds where it must -----------------------------------------


def test_a_chain_without_a_hybrid_envelope_is_held_to_the_pin() -> None:
    """Only a hybrid envelope can lift the pin from the plain ones before it."""
    h = _history()
    store = _pinned(h)
    plain_only = h["chain"][:2]
    assert order_chain(plain_only, pq_binding_store=store) is None
    assert order_chain(plain_only, pq_policy="classical", pq_binding_store=store) == plain_only
    # A store without a pin for the signer changes nothing.
    assert order_chain(plain_only, pq_binding_store=_store()) == plain_only


def test_a_plain_envelope_after_the_first_hybrid_one_is_held_to_the_pin() -> None:
    h = _history()
    store = _pinned(h)
    tail = issue(h["b"], prev_hash=envelope_hash(h["chain"][-1]))
    assert order_chain([*h["chain"], tail], pq_binding_store=store) is None
    # Without the pin, plain and hybrid envelopes chain together under `auto`.
    assert order_chain([*h["chain"], tail]) == [*h["chain"], tail]


def test_a_plain_envelope_that_forks_off_the_plain_history_is_held_to_the_pin() -> None:
    """A set that ends in plain envelopes, without the hybrid envelope that
    follows them in the signer's real history, has no hybrid envelope."""
    h = _history()
    store = _pinned(h)
    p0, p1 = h["chain"][:2]
    other = issue(h["b"], prev_hash=envelope_hash(p1), params={"amount": 10**6})
    assert order_chain([p0, p1, other], pq_binding_store=store) is None


def test_the_first_hybrid_envelope_must_verify_under_the_pinned_key() -> None:
    h = _history()
    store = _store()
    pin(store, h["b"], pq_signer())  # another ML-DSA key is pinned for B
    assert order_chain(h["chain"], pq_binding_store=store) is None
    assert order_chain(h["chain"], pq_binding_store=store, pq_key_resolver=h["resolver"]) is None


def test_pq_required_still_needs_every_envelope_to_be_hybrid() -> None:
    h = _history()
    store = _pinned(h)
    assert order_chain(h["chain"], pq_policy="pq-required", pq_binding_store=store) is None
    hybrid = h["chain"][2:]
    # The hybrid part alone has a gap at its start (its genesis is missing).
    assert order_chain(hybrid, pq_policy="pq-required", pq_binding_store=store) is None


def test_a_plain_envelope_of_a_pinned_signer_alone_is_still_rejected() -> None:
    """Position is known only in a chain: verified on its own, a pinned
    signer's plain envelope is rejected under `auto`."""
    h = _history()
    res = verify_envelope_detailed(h["chain"][0], pq_binding_store=_pinned(h))
    assert (res.ok, res.pq_reason, res.pq_pin_required) == (False, "no-container", True)


# --- pq_pin_new on a chain: nothing is written unless every member passes -----


def test_nothing_is_pinned_from_a_rejected_chain() -> None:
    h = _history()
    store = _store()
    with_gap = [h["chain"][0], *h["chain"][2:]]
    got = order_chain(
        with_gap, pq_key_resolver=h["resolver"], pq_binding_store=store, pq_pin_new=True
    )
    assert got is None and store.get(h["subject"]) is None


def test_nothing_is_pinned_when_a_later_plain_envelope_would_fail_the_pin() -> None:
    h = _history()
    store = _store()
    tail = issue(h["b"], prev_hash=envelope_hash(h["chain"][-1]))
    chain = [*h["chain"], tail]
    got = order_chain(chain, pq_key_resolver=h["resolver"], pq_binding_store=store, pq_pin_new=True)
    assert got == chain  # the verdict without pq_pin_new
    assert store.get(h["subject"]) is None


def test_nothing_is_pinned_when_the_ml_dsa_key_changes_within_the_chain() -> None:
    b, k1, k2 = new_key(), pq_signer(), pq_signer()
    h0 = issue(b, k1)
    h1 = issue(b, k2, prev_hash=envelope_hash(h0))
    store = _store()
    resolver = resolver_for(k1, k2, signed_by=b)
    got = order_chain([h1, h0], pq_key_resolver=resolver, pq_binding_store=store, pq_pin_new=True)
    assert got == [h0, h1]
    assert store.get(pq_subject(pubkey_of(b))) is None


def test_nothing_is_pinned_from_an_in_envelope_key_without_the_opt_in() -> None:
    h = _history()
    store = _store()
    got = order_chain(h["chain"], pq_binding_store=store, pq_pin_new=True)
    assert got == h["chain"]
    assert store.get(h["subject"]) is None
    # With the opt-in it is trust on first use, and the pin is written.
    got = order_chain(h["chain"], pq_binding_store=store, pq_pin_new=True, pq_trust_inline_pub=True)
    assert got == h["chain"]
    assert store.get(h["subject"]).kid == kid_of(h["pb"])


def test_nothing_is_pinned_under_classical() -> None:
    h = _history()
    store = _store()
    got = order_chain(
        h["chain"],
        pq_policy="classical",
        pq_key_resolver=h["resolver"],
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert got == h["chain"] and store.get(h["subject"]) is None


def test_a_pin_written_meanwhile_by_another_verifier_rejects_the_chain() -> None:
    from sm_signing import InMemoryBindingStore

    h = _history()
    other = pq_signer()

    class Raced(InMemoryBindingStore):
        """Another verifier pins a different key for B just before this one writes."""

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            if super().get(subject) is None:
                super().pin(subject, other.alg, kid_of(other))
            return super().pin(subject, alg, kid, pub=pub)

    store = Raced()
    got = order_chain(
        h["chain"], pq_key_resolver=h["resolver"], pq_binding_store=store, pq_pin_new=True
    )
    assert got is None
    assert store.get(h["subject"]).kid == kid_of(other)


# --- enrolment keeps history valid --------------------------------------------


def test_enrolling_from_one_envelope_keeps_the_chain_valid() -> None:
    """The enrolment the 0.2.0 docstring first described: pin from one hybrid
    envelope. The signer's plain history before it still forms a chain."""
    h = _history()
    store = _store()
    before = order_chain(h["chain"], pq_binding_store=store)
    assert before == h["chain"]
    res = verify_envelope_detailed(
        h["chain"][2], pq_key_resolver=h["resolver"], pq_binding_store=store, pq_pin_new=True
    )
    assert res.ok and store.get(h["subject"]) is not None
    assert order_chain(h["chain"], pq_binding_store=store) == h["chain"]
    assert order_chain(h["chain"][::-1], pq_binding_store=store) == h["chain"]


def test_enrolling_from_the_chain_pins_and_keeps_the_chain_valid() -> None:
    h = _history()
    store = _store()
    got = order_chain(
        h["chain"][::-1], pq_key_resolver=h["resolver"], pq_binding_store=store, pq_pin_new=True
    )
    assert got == h["chain"]
    pinned = store.get(h["subject"])
    assert pinned is not None and pinned.kid == kid_of(h["pb"])
    # Next time, with the pin alone (no resolver), the same chain is accepted.
    assert order_chain(h["chain"], pq_binding_store=store) == h["chain"]
    assert order_chain(h["chain"], pq_policy="classical", pq_binding_store=store) == h["chain"]


def test_the_pin_does_not_depend_on_the_order_of_the_set() -> None:
    h = _history()
    kids = set()
    for order in (h["chain"], h["chain"][::-1], [h["chain"][i] for i in (2, 0, 3, 1)]):
        store = _store()
        assert (
            order_chain(
                order, pq_key_resolver=h["resolver"], pq_binding_store=store, pq_pin_new=True
            )
            == h["chain"]
        )
        kids.add(store.get(h["subject"]).kid)
    assert kids == {kid_of(h["pb"])}


def test_a_chain_that_is_hybrid_from_its_genesis_is_held_to_the_pin_throughout() -> None:
    b, pb = new_key(), pq_signer()
    h0 = issue(b, pb)
    h1 = issue(b, pb, prev_hash=envelope_hash(h0))
    store = _store()
    pin(store, b, pb)
    assert order_chain([h1, h0], pq_binding_store=store) == [h0, h1]
    assert order_chain([h1, h0], pq_policy="pq-required", pq_binding_store=store) == [h0, h1]
