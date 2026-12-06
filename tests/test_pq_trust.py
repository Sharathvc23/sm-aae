# SPDX-License-Identifier: MIT
"""Which ML-DSA key a verified signature is allowed to rest on.

Spec: ``SPEC.md`` §7.4 (where the key comes from, the trusted-key rule of
``pq-required``), §7.7 (the binding store), §7.8 (limits, no exceptions). Needs
the ``pq`` extra (see ``pq_support``), except the last section, which is about
its absence.

The attacker throughout is the one the extension exists for: someone who can
forge the signer's Ed25519 signature and holds no ML-DSA key of the signer's.
Everything in an envelope is theirs to write, the container and its ``pub``
included.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * the Ed25519 signature verified under ``pubkey``, and the ``did:key`` of that
    key is the name a pin is looked up under;
  * the resolver and the binding store are the verifier's own and are the only
    sources of a key it trusts;
  * a store may hold pins made earlier, by an administrator or by enrolment.

GAPS it must not have
  * ``pq-required`` satisfied by a key the envelope brought with it;
  * a ``pub`` that overrides the key the verifier's resolver has for that ``kid``;
  * a pin created as a side effect of verifying;
  * a pinned signer whose envelopes are accepted without the pinned key's
    signature because the container was removed or cannot be checked;
  * another spelling of ``pubkey`` treated as another, unpinned signer;
  * input sizes that make a verifier decode megabytes, or a resolver failure that
    escapes as an exception or is read as "no key".

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``ok=True`` under ``pq-required`` for an envelope whose container was made
     by the forger's own key        -> ``test_attacker_supplied_pub_*``
  2. ``ok=True`` under ``auto`` for a pinned signer's envelope with the container
     stripped                       -> ``test_pinned_signer_*``
  3. a store that holds a key after a verification that was not asked to pin
                                    -> ``test_no_function_pins_unless_asked``

Order: forgeries and failures first, the accepted paths last.
"""

from __future__ import annotations

import copy
import sys
from collections.abc import Callable, Iterator, Sequence
from typing import TYPE_CHECKING, Any, cast

import envelope_0_1_0 as released
import pytest
from pq_support import (
    NON_CLASSICAL_POLICIES,
    container,
    entry,
    forge,
    issue,
    issue_with_member,
    kid_of,
    new_key,
    pin,
    pq_signer,
    pub_of,
    pubkey_of,
    require_pq,
    resolver_for,
    strip_container,
)

from sm_aae import (
    PQ_KEY_SOURCES,
    VerifyResult,
    envelope_hash,
    order_chain,
    pq_available,
    pq_subject,
    verify_envelope,
    verify_envelope_detailed,
)

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer


@pytest.fixture
def needs_pq() -> None:
    require_pq()


@pytest.fixture
def sk() -> str:
    return new_key()


@pytest.fixture
def pq(needs_pq: None) -> Signer:
    """The signer's genuine ML-DSA key."""
    return pq_signer()


@pytest.fixture
def attacker(needs_pq: None) -> Signer:
    """An ML-DSA key the forger made for itself."""
    return pq_signer()


def _rejected(res: VerifyResult, reason: str, status: str = "failed") -> None:
    assert res.ok is False, res
    assert res.stage == "pq_signature", res
    assert res.classical_ok is True, res
    assert (res.pq_status, res.pq_reason) == (status, reason), res
    assert res.pq_verified is (False if status == "failed" else None)


def _forged_with(sk: str, attacker: Signer | Sequence[Signer], **kw: Any) -> dict[str, Any]:
    """What a forger who can sign with the Ed25519 key produces: an envelope whose
    container was made by an ML-DSA key of the forger's own. It is consistent in
    every respect a verifier can check from the envelope alone."""
    return issue(sk, attacker, **kw)


class SpyStore:
    """A binding store that records every call made to it."""

    def __init__(self) -> None:
        from sm_signing import InMemoryBindingStore

        self._inner = InMemoryBindingStore()
        self.gets: list[str] = []
        self.pins: list[tuple[str, str]] = []

    def get(self, subject: str) -> Any:
        self.gets.append(subject)
        return self._inner.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        self.pins.append((subject, kid))
        return self._inner.pin(subject, alg, kid, pub=pub)


def _spy() -> tuple[SpyStore, BindingStore]:
    spy = SpyStore()
    return spy, cast("BindingStore", spy)


# ── 1. `pq-required` needs a key the verifier trusts ────────────────────────


def test_attacker_supplied_pub_without_a_resolver(sk: str, attacker: Signer) -> None:
    forged = _forged_with(sk, attacker)
    assert released.verify_envelope(forged)
    res = verify_envelope_detailed(forged, pq_policy="pq-required")
    _rejected(res, "key-untrusted", "not-checked")
    assert res.pq_key_source == "inline"
    assert verify_envelope(forged, pq_policy="pq-required") is False
    assert order_chain([forged], pq_policy="pq-required") is None
    # `auto` accepts it on Ed25519, and says that nobody but the envelope vouches
    # for the key: not trusted, never verified.
    auto = verify_envelope_detailed(forged)
    assert auto.ok and (auto.pq_status, auto.pq_reason, auto.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert auto.pq_verified is None


def test_attacker_supplied_pub_with_a_resolver(sk: str, pq: Signer, attacker: Signer) -> None:
    """The verifier knows the signer's real key. The forger's container names the
    forger's key, which the resolver has never heard of."""
    forged = _forged_with(sk, attacker)
    res = verify_envelope_detailed(
        forged, pq_policy="pq-required", pq_key_resolver=resolver_for(pq, signed_by=sk)
    )
    _rejected(res, "key-untrusted", "not-checked")
    assert res.pq_key_source == "inline"
    # Under `auto` too, an unknown key is not an inline key: accepted on Ed25519,
    # and the post-quantum signature is reported as not trusted, never verified.
    auto = verify_envelope_detailed(forged, pq_key_resolver=resolver_for(pq, signed_by=sk))
    assert auto.ok and (auto.pq_status, auto.pq_reason, auto.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    # Unless the caller explicitly trusts in-envelope keys.
    tofu = verify_envelope_detailed(
        forged, pq_key_resolver=resolver_for(pq, signed_by=sk), pq_trust_inline_pub=True
    )
    # Accepted, and still reported as a key nobody vouches for.
    assert tofu.ok and (tofu.pq_status, tofu.pq_reason, tofu.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert tofu.pq_verified is None
    # Naming the genuine `kid` next to the forger's key does not help either.
    relabelled = forge(forged, sk, lambda env: entry(env).__setitem__("kid", kid_of(pq)))
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            relabelled, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=sk)
        )
        _rejected(res, "key-conflict")
        assert res.pq_key_source == "resolver"


def test_a_second_entry_under_the_attackers_key_does_not_help(sk: str, attacker: Signer) -> None:
    forged = _forged_with(sk, [attacker, pq_signer("ml-dsa-87")])
    assert len(container(forged)["signatures"]) == 2
    _rejected(
        verify_envelope_detailed(forged, pq_policy="pq-required"), "key-untrusted", "not-checked"
    )


def test_trusting_inline_keys_is_an_explicit_opt_in(sk: str, attacker: Signer) -> None:
    forged = _forged_with(sk, attacker)
    assert not verify_envelope(forged, pq_policy="pq-required")
    res = verify_envelope_detailed(forged, pq_policy="pq-required", pq_trust_inline_pub=True)
    # Accepted, because the caller asked for trust on first use; and still
    # reported as a key only the envelope vouches for, never as verified.
    assert res.ok and (res.pq_status, res.pq_reason, res.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert res.pq_verified is None and "trust on first use" in res.pq_detail
    # The opt-in does not turn a wrong signature into a right one.
    broken = forge(forged, sk, lambda env: env.__setitem__("outcome", "denied"))
    _rejected(
        verify_envelope_detailed(broken, pq_policy="pq-required", pq_trust_inline_pub=True),
        "bad-signature",
    )


# ── 2. the resolver is always asked, and wins ───────────────────────────────


def test_the_resolver_is_consulted_even_when_pub_is_present(sk: str, pq: Signer) -> None:
    env = issue(sk, pq)
    assert "pub" in entry(env)
    asked: list[tuple[str, str, str]] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        asked.append((issuer, alg, kid))
        return pq.public_key_bytes()

    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy, pq_key_resolver=resolver)
        assert res.ok and res.pq_key_source == "resolver"
    # Asked about THIS envelope's signer (the did:key of `pubkey`), with plain strings.
    assert asked == [(pq_subject(env["pubkey"]), "ml-dsa-65", kid_of(pq))] * 2
    assert all(type(part) is str for part in asked[0])
    # `classical` asks nobody.
    assert verify_envelope(env, pq_policy="classical", pq_key_resolver=resolver)
    assert len(asked) == 2


def test_a_resolver_that_disagrees_with_pub_rejects(sk: str, pq: Signer, attacker: Signer) -> None:
    """The envelope's ``pub`` is one key; the verifier's resolver holds another
    under the same ``kid``. ``pub`` must not win."""
    env = issue(sk, pq)

    def other_key(issuer: str, alg: str, kid: str) -> bytes | None:
        return attacker.public_key_bytes()  # does not hash to `kid`

    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy, pq_key_resolver=other_key)
        _rejected(res, "kid-mismatch")
        assert res.pq_key_source == "resolver"
    # A resolver key that does hash to `kid`, while `pub` is something else:
    # the entry names the genuine kid but carries the attacker's key.
    swapped = forge(env, sk, lambda e: entry(e).__setitem__("pub", pub_of(attacker)))
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            swapped, pq_policy=policy, pq_key_resolver=resolver_for(pq, signed_by=sk)
        )
        _rejected(res, "key-conflict")
        assert res.pq_key_source == "resolver"


@pytest.mark.parametrize(
    "answer",
    ["a string", 12, ["list"], {"a": 1}, True],
    ids=["str", "int", "list", "dict", "bool"],
)
def test_a_resolver_that_answers_nonsense_rejects(sk: str, pq: Signer, answer: Any) -> None:
    env = issue(sk, pq)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(
            env, pq_policy=policy, pq_key_resolver=cast(Any, lambda issuer, alg, kid: answer)
        )
        _rejected(res, "resolver-error")


def test_a_resolver_that_fails_rejects_and_does_not_raise(sk: str, pq: Signer) -> None:
    """A lookup that failed is not a lookup that found nothing: reading it as "no
    key" would turn a fault into an accepted, unchecked envelope."""

    def boom(issuer: str, alg: str, kid: str) -> bytes | None:
        raise ConnectionError("key service unreachable")

    for env in (issue(sk, pq), issue(sk, pq, include_pq_pub=False)):
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_envelope_detailed(env, pq_policy=policy, pq_key_resolver=boom)
            _rejected(res, "resolver-error")
            assert "ConnectionError" in res.pq_detail
        assert order_chain([env], pq_key_resolver=boom) is None
    # No container: the resolver is not needed, and not asked.
    assert verify_envelope(issue(sk), pq_key_resolver=boom) is True


def test_a_key_trusted_for_one_signer_never_verifies_another_signers_envelope(
    needs_pq: None,
) -> None:
    """The resolver is issuer-aware. Two signers, Alice and Bob, each with an
    ML-DSA key the verifier trusts for that signer only. An envelope under
    Alice's Ed25519 key carries a valid ML-DSA signature made with Bob's key.
    It must never come out as verified."""
    from sm_signing import InMemoryBindingStore

    alice_sk, bob_sk = new_key(), new_key()
    alice_pq, bob_pq = pq_signer(), pq_signer()
    alice, bob = pq_subject(pubkey_of(alice_sk)), pq_subject(pubkey_of(bob_sk))
    crossed = issue(alice_sk, bob_pq)  # Alice's Ed25519 key, Bob's ML-DSA key
    successor = issue(alice_sk, alice_pq, prev_hash=envelope_hash(crossed))

    # The simplest resolver, a map from each signer to its own key: asked about
    # Alice, it answers with Alice's key, which is not the key the entry names.
    own = {alice: alice_pq.public_key_bytes(), bob: bob_pq.public_key_bytes()}

    def by_signer(issuer: str, alg: str, kid: str) -> bytes | None:
        return own.get(issuer)

    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(crossed, pq_policy=policy, pq_key_resolver=by_signer)
        _rejected(res, "kid-mismatch")
        assert res.pq_key_source == "resolver"
        # The policy reaches the chain path too.
        assert (
            order_chain([successor, crossed], pq_policy=policy, pq_key_resolver=by_signer) is None
        )

    # An exact (issuer, alg, kid) resolver holding each key for its own signer:
    # Bob's key is unknown for Alice. Never verified; pq-required rejects, auto
    # accepts on Ed25519 and says the post-quantum signature is not trusted.
    alice_keys = resolver_for(alice_pq, signed_by=alice_sk)
    bob_keys = resolver_for(bob_pq, signed_by=bob_sk)

    def exact(issuer: str, alg: str, kid: str) -> bytes | None:
        return alice_keys(issuer, alg, kid) or bob_keys(issuer, alg, kid)

    _rejected(
        verify_envelope_detailed(crossed, pq_policy="pq-required", pq_key_resolver=exact),
        "key-untrusted",
        "not-checked",
    )
    store = cast("BindingStore", InMemoryBindingStore())
    auto = verify_envelope_detailed(
        crossed, pq_key_resolver=exact, pq_binding_store=store, pq_pin_new=True
    )
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    assert store.get(alice) is None  # and nothing was pinned from it

    # Each signer's own envelope still verifies under the same resolvers.
    for resolver in (by_signer, exact):
        for sk, key in ((alice_sk, alice_pq), (bob_sk, bob_pq)):
            res = verify_envelope_detailed(
                issue(sk, key), pq_policy="pq-required", pq_key_resolver=resolver
            )
            assert res.ok and res.pq_key_source == "resolver"


# ── 3. verification never pins unless asked ─────────────────────────────────


def test_no_function_pins_unless_asked(sk: str, pq: Signer) -> None:
    env = issue(sk, pq)
    successor = issue(sk, pq, prev_hash=envelope_hash(env))
    subject = pq_subject(env["pubkey"])
    spy, store = _spy()
    for policy in ("classical", *NON_CLASSICAL_POLICIES):
        for trust in (False, True):
            kw: dict[str, Any] = {
                "pq_policy": policy,
                "pq_binding_store": store,
                "pq_key_resolver": resolver_for(pq, signed_by=sk),
                "pq_trust_inline_pub": trust,
            }
            assert verify_envelope(env, **kw)
            assert verify_envelope_detailed(env, **kw).ok
            assert order_chain([successor, env], **kw) == [env, successor]
    assert spy.pins == []
    assert spy._inner.get(subject) is None
    assert set(spy.gets) == {subject}  # read under the did:key of `pubkey`, never written
    # Asked to pin, with only the envelope's own pub vouching for the key: no pin.
    res = verify_envelope_detailed(env, pq_binding_store=store, pq_pin_new=True)
    assert res.ok and res.pq_status == "not-checked" and "no pin was written" in res.pq_detail
    assert spy.pins == []
    # Asked to pin a key the resolver vouches for: it pins, once.
    trusted = resolver_for(pq, signed_by=sk)
    res = verify_envelope_detailed(
        env, pq_binding_store=store, pq_pin_new=True, pq_key_resolver=trusted
    )
    assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "resolver")
    assert spy.pins == [(subject, kid_of(pq))]
    pinned = spy._inner.get(subject)
    assert pinned is not None and (pinned.kid, pinned.pub) == (kid_of(pq), pub_of(pq))
    # A second request is not a second pin of something else.
    assert verify_envelope(env, pq_binding_store=store, pq_pin_new=True)
    assert spy._inner.get(subject) == pinned
    # A chain never pins: a pin made while walking an unordered set would make
    # the verdict depend on the order of the set.
    spy3, store3 = _spy()
    plain_successor = issue(sk, prev_hash=envelope_hash(env))
    for order in ([env, plain_successor], [plain_successor, env]):
        assert order_chain(order, pq_binding_store=store3) == [env, plain_successor]
    assert spy3.pins == []
    # `classical` never touches the store, even when asked to pin.
    spy2, store2 = _spy()
    assert verify_envelope(env, pq_policy="classical", pq_binding_store=store2, pq_pin_new=True)
    assert (spy2.gets, spy2.pins) == ([], [])


def test_nothing_is_pinned_from_a_rejected_or_plain_envelope(sk: str, pq: Signer) -> None:
    spy, store = _spy()
    plain = issue(sk)
    assert verify_envelope(plain, pq_binding_store=store, pq_pin_new=True)
    bad = forge(issue(sk, pq), sk, lambda env: env.__setitem__("outcome", "denied"))
    assert not verify_envelope(bad, pq_binding_store=store, pq_pin_new=True)
    broken = issue(sk, pq)
    broken["outcome"] = "denied"  # Ed25519 signature no longer verifies
    assert not verify_envelope(broken, pq_binding_store=store, pq_pin_new=True)
    unverifiable = issue(sk, pq, include_pq_pub=False)
    assert verify_envelope(unverifiable, pq_binding_store=store, pq_pin_new=True)
    assert spy.pins == []


def test_pinning_under_pq_required_needs_a_trusted_key(sk: str, attacker: Signer) -> None:
    """Otherwise a forger's first envelope would enrol the forger's key."""
    forged = _forged_with(sk, attacker)
    spy, store = _spy()
    res = verify_envelope_detailed(
        forged, pq_policy="pq-required", pq_binding_store=store, pq_pin_new=True
    )
    _rejected(res, "key-untrusted", "not-checked")
    assert spy.pins == []
    # With both opt-ins the caller asked for trust on first use, and gets it.
    res = verify_envelope_detailed(
        forged,
        pq_policy="pq-required",
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert res.ok and spy.pins == [(pq_subject(forged["pubkey"]), kid_of(attacker))]


def test_an_inline_only_key_is_never_pinned_without_explicit_trust(
    sk: str, pq: Signer, attacker: Signer
) -> None:
    """Never pin an in-envelope key. The attacker holds the signer's Ed25519 key
    and puts an ML-DSA key of their own in ``pub``. If ``pq_pin_new`` pinned it
    under ``auto``, the real signer would be locked out from then on."""
    forged = _forged_with(sk, attacker)
    subject = pq_subject(forged["pubkey"])
    spy, store = _spy()

    # 1. Forged envelope + `auto` + pq_pin_new: accepted on Ed25519, no pin. With
    #    a resolver that does not know the attacker's key it is not even trusted.
    res = verify_envelope_detailed(forged, pq_binding_store=store, pq_pin_new=True)
    assert res.ok and (res.pq_status, res.pq_key_source) == ("not-checked", "inline")
    assert "no pin was written" in res.pq_detail
    res = verify_envelope_detailed(
        forged,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(pq, signed_by=sk),
    )
    assert res.ok and (res.pq_status, res.pq_reason) == ("not-checked", "key-untrusted")
    assert verify_envelope(forged, pq_binding_store=store, pq_pin_new=True)
    assert spy.pins == [] and spy._inner.get(subject) is None

    # 2. The genuine envelope is still accepted, and its key is pinned once a
    #    resolver vouches for it. From then on the attacker's key is refused.
    genuine = issue(sk, pq)
    res = verify_envelope_detailed(
        genuine,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(pq, signed_by=sk),
    )
    assert res.ok and res.pq_key_source == "resolver"
    assert spy.pins == [(subject, kid_of(pq))]
    _rejected(verify_envelope_detailed(forged, pq_binding_store=store), "binding-mismatch")

    # 3. With pq_trust_inline_pub=True the in-envelope key IS pinned: trust on first use.
    spy2, store2 = _spy()
    res = verify_envelope_detailed(
        forged, pq_binding_store=store2, pq_pin_new=True, pq_trust_inline_pub=True
    )
    assert res.ok and res.pq_key_source == "inline"
    assert spy2.pins == [(subject, kid_of(attacker))]

    # 4. A resolver that returns nothing is not "no resolver": no pin under
    #    `auto`, and `pq-required` rejects.
    spy3, store3 = _spy()
    res = verify_envelope_detailed(
        genuine,
        pq_binding_store=store3,
        pq_pin_new=True,
        pq_key_resolver=lambda issuer, alg, kid: None,
    )
    assert res.ok and (res.pq_status, res.pq_reason) == ("not-checked", "key-untrusted")
    assert spy3.pins == []
    _rejected(
        verify_envelope_detailed(
            genuine, pq_policy="pq-required", pq_key_resolver=lambda issuer, alg, kid: None
        ),
        "key-untrusted",
        "not-checked",
    )


def test_a_resolver_written_for_alg_and_kid_is_refused(sk: str, pq: Signer) -> None:
    """A resolver that cannot be told whose key is asked for is a programming error."""
    for env in (issue(sk, pq), issue(sk)):
        with pytest.raises(TypeError, match=r"\(issuer, alg, kid\)"):
            verify_envelope(env, pq_key_resolver=cast(Any, lambda alg, kid: None))
        with pytest.raises(TypeError, match=r"\(issuer, alg, kid\)"):
            order_chain([env], pq_key_resolver=cast(Any, lambda alg, kid: None))


# ── 4. a pin is a commitment, under `auto` too ──────────────────────────────


def test_pinned_signer_with_the_container_stripped(sk: str, pq: Signer) -> None:
    """The move `auto` alone cannot see: remove the container, re-sign with the
    (forged) Ed25519 key. For a pinned signer it is rejected."""
    spy, store = _spy()
    subject = pin(store, sk, pq)
    genuine = issue(sk, pq)
    stripped = forge(genuine, sk, strip_container)
    assert released.verify_envelope(stripped)
    assert verify_envelope(stripped) is True  # no store: an ordinary plain envelope
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(stripped, pq_policy=policy, pq_binding_store=store)
        _rejected(res, "no-container", "not-checked")
        assert res.pq_pin_required is True and res.pq_present is False
        if policy == "auto":  # says why `auto` rejected something it normally accepts
            assert subject in res.pq_detail and "pinned" in res.pq_detail
        assert verify_envelope(stripped, pq_policy=policy, pq_binding_store=store) is False
        assert order_chain([stripped], pq_policy=policy, pq_binding_store=store) is None
    # An envelope that never had a container is in the same position.
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(issue(sk), pq_policy=policy, pq_binding_store=store)
        _rejected(res, "no-container", "not-checked")
    # `classical` ignores the store, as documented.
    assert verify_envelope(stripped, pq_policy="classical", pq_binding_store=store)
    # The genuine envelope passes, on the pinned key.
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(genuine, pq_policy=policy, pq_binding_store=store)
        assert res.ok and (res.pq_key_source, res.pq_pin_required) == ("pinned", True)
    assert spy.pins == [(subject, kid_of(pq))]  # only the administrator's pin


def test_pinned_signer_with_an_uncheckable_or_foreign_container(
    sk: str, pq: Signer, attacker: Signer
) -> None:
    from sm_signing import InMemoryBindingStore

    store = cast("BindingStore", InMemoryBindingStore())
    pin(store, sk, pq)
    # A container made by another key: verified, but not by the pinned key.
    foreign = _forged_with(sk, attacker)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(foreign, pq_policy=policy, pq_binding_store=store)
        _rejected(res, "binding-mismatch")
        assert res.pq_pin_required is True
        # Not even a resolver that vouches for the other key overrides the pin.
        res = verify_envelope_detailed(
            foreign,
            pq_policy=policy,
            pq_binding_store=store,
            pq_key_resolver=resolver_for(attacker, signed_by=sk),
            pq_trust_inline_pub=True,
        )
        _rejected(res, "binding-mismatch")
    # A container the verifier has no key for (the pin recorded no key).
    bare = cast("BindingStore", InMemoryBindingStore())
    bare.pin(pq_subject(pubkey_of(sk)), pq.alg, kid_of(pq))
    without_pub = issue(sk, pq, include_pq_pub=False)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(without_pub, pq_policy=policy, pq_binding_store=bare)
        _rejected(res, "key-unavailable", "not-checked")
        assert res.pq_pin_required is True
    # A pin that recorded the key supplies it.
    res = verify_envelope_detailed(without_pub, pq_binding_store=store)
    assert res.ok and res.pq_key_source == "pinned"


def test_the_pin_names_the_ed25519_key_not_the_agent_id(sk: str, pq: Signer) -> None:
    from sm_signing import SigAlg, did_key

    store_spy, store = _spy()
    subject = pin(store, sk, pq)
    assert subject == did_key(SigAlg.ED25519, bytes.fromhex(pubkey_of(sk)))
    assert subject.startswith("did:key:z6Mk") and len(subject) == 56
    # Same key, another agent_id: the same pin applies.
    renamed = issue(sk, agent_id="some-other-name")
    _rejected(
        verify_envelope_detailed(renamed, pq_binding_store=store), "no-container", "not-checked"
    )
    # Same agent_id, another Ed25519 key: another signer, with no pin. Binding an
    # agent_id to a key is the identity layer's job (THREATMODEL.md).
    other = new_key()
    assert verify_envelope(issue(other), pq_binding_store=store) is True
    assert store_spy.gets[-1] == pq_subject(pubkey_of(other)) != subject


def test_another_spelling_of_pubkey_is_not_another_signer(sk: str, pq: Signer) -> None:
    """``pubkey`` in upper-case hex is the same key. It must find the same pin."""
    from sm_signing import InMemoryBindingStore

    store = cast("BindingStore", InMemoryBindingStore())
    subject = pin(store, sk, pq)
    upper = forge(issue(sk), sk, lambda env: env.__setitem__("pubkey", env["pubkey"].upper()))
    assert upper["pubkey"] != pubkey_of(sk) and released.verify_envelope(upper)
    assert pq_subject(upper["pubkey"]) == subject
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(upper, pq_policy=policy, pq_binding_store=store)
        _rejected(res, "no-container", "not-checked")
        assert res.pq_pin_required is True


def test_a_key_that_identifies_nobody_cannot_be_a_pinned_signer(needs_pq: None) -> None:
    """A small-order Ed25519 key verifies one constant signature for every
    message. With a binding store such a key is refused as a subject."""
    from sm_signing import InMemoryBindingStore

    env = issue(new_key())
    env["pubkey"] = "01" + "00" * 31
    env["sig"] = "01" + "00" * 31 + "00" * 32
    store = cast("BindingStore", InMemoryBindingStore())
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy, pq_binding_store=store)
        if res.stage == "signature":  # an Ed25519 backend that refuses the key outright
            continue
        _rejected(res, "invalid-subject")


def test_a_store_that_fails_is_not_a_verdict(sk: str, pq: Signer) -> None:
    class Down:
        def get(self, subject: str) -> Any:
            raise ConnectionError("store unreachable")

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            raise AssertionError("not reached")

    env = issue(sk, pq)
    for policy in NON_CLASSICAL_POLICIES:
        with pytest.raises(ConnectionError):
            verify_envelope_detailed(env, pq_policy=policy, pq_binding_store=cast(Any, Down()))
    assert verify_envelope(env, pq_policy="classical", pq_binding_store=cast(Any, Down()))


# ── 5. limits ───────────────────────────────────────────────────────────────


def test_oversized_and_overfull_containers_are_malformed(sk: str, pq: Signer) -> None:
    """Each limit is checked on the value as received, before it is decoded."""
    decoded: list[int] = []

    def counting_resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        decoded.append(1)
        return None

    genuine = issue(sk, pq)

    def too_many(env: dict[str, Any]) -> None:
        container(env)["signatures"] = [
            {"alg": "ml-dsa-65", "kid": "sha256:" + f"{i:064x}", "sig": "AAAA"} for i in range(9)
        ]

    def nested(env: dict[str, Any]) -> None:
        node: Any = "leaf"
        for _ in range(33):
            node = {"n": node}
        container(env)["x"] = node

    mutations: list[Callable[[dict[str, Any]], None]] = [
        too_many,
        nested,
        lambda env: entry(env).__setitem__("sig", "A" * 8196),
        lambda env: entry(env).__setitem__("pub", "z" + "1" * 4096),
        lambda env: entry(env).__setitem__("kid", entry(env)["kid"] + "0"),
        lambda env: container(env).__setitem__("x", [[] for _ in range(1100)]),
    ]
    for mutate in mutations:
        forged = forge(genuine, sk, mutate)
        assert released.verify_envelope(forged)
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_envelope_detailed(
                forged, pq_policy=policy, pq_key_resolver=counting_resolver
            )
            _rejected(res, "malformed-container")
    assert decoded == []  # rejected before any key was looked up
    # At the limits, not over them: eight entries are a container.
    eight = issue(sk, [pq_signer("ml-dsa-44") for _ in range(8)])
    assert len(container(eight)["signatures"]) == 8
    assert verify_envelope_detailed(eight, pq_trust_inline_pub=True).ok
    assert verify_envelope_detailed(eight).pq_reason == "key-untrusted"  # checked, not malformed
    with pytest.raises(Exception, match="at most 8"):
        issue(sk, [pq_signer("ml-dsa-44") for _ in range(9)])


# ── 6. what the result says ─────────────────────────────────────────────────


def test_the_result_names_the_key_source_or_none(sk: str, pq: Signer) -> None:
    from sm_signing import InMemoryBindingStore

    env = issue(sk, pq)
    store = cast("BindingStore", InMemoryBindingStore())
    pin(store, sk, pq)
    seen = {
        verify_envelope_detailed(env).pq_key_source,
        verify_envelope_detailed(env, pq_key_resolver=resolver_for(pq, signed_by=sk)).pq_key_source,
        verify_envelope_detailed(env, pq_binding_store=store).pq_key_source,
    }
    assert seen == set(PQ_KEY_SOURCES) == {"inline", "resolver", "pinned"}
    for res in (
        verify_envelope_detailed(issue(sk)),
        verify_envelope_detailed(env, pq_policy="classical"),
        verify_envelope_detailed(issue(sk, pq, include_pq_pub=False)),
        verify_envelope_detailed(dict(env, extra=1)),
    ):
        assert res.pq_key_source is None
    # Truthiness is the decision, never the post-quantum status.
    unchecked = verify_envelope_detailed(issue(sk, pq, include_pq_pub=False))
    assert bool(unchecked) is True and unchecked.pq_verified is None
    assert bool(verify_envelope_detailed(env, pq_policy="pq-required")) is False


# ── without a usable profile implementation ─────────────────────────────────


class DictStore:
    """The smallest binding store: what a verifier's own database adapter is."""

    def __init__(self, pins: dict[str, Any] | None = None) -> None:
        self.pins = dict(pins or {})
        self.writes = 0

    def get(self, subject: str) -> Any:
        return self.pins.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        self.writes += 1
        raise AssertionError("nothing may be pinned without a profile implementation")


@pytest.fixture
def no_pq(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make the hybrid profile implementation unimportable for one test."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    yield


def test_a_pin_still_binds_when_the_implementation_is_missing(no_pq: None) -> None:
    """A missing dependency must not silently undo a pin. Without the ``pq`` extra
    nothing can be verified, so a pinned signer's envelopes are rejected under
    ``auto`` as well, and a signer without a pin is treated as before."""
    assert pq_available() is False
    sk, stranger = new_key(), new_key()
    subject = pq_subject(pubkey_of(sk))
    store = DictStore({subject: ("ml-dsa-65", "sha256:" + "0" * 64)})
    legacy = issue(sk)
    with_container = issue_with_member(sk, {"v": 1, "signatures": [{"alg": "ml-dsa-65"}]})
    for env, reason in ((legacy, "no-container"), (with_container, "backend-unavailable")):
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_envelope_detailed(env, pq_policy=policy, pq_binding_store=cast(Any, store))
            _rejected(res, reason, "not-checked")
            assert res.pq_pin_required is True and "pinned" in res.pq_detail
            assert order_chain([env], pq_policy=policy, pq_binding_store=cast(Any, store)) is None
        assert verify_envelope(env, pq_policy="classical", pq_binding_store=cast(Any, store))
        assert verify_envelope(env)  # no store: as before
    # A signer the store has no pin for.
    other = issue(stranger)
    res = verify_envelope_detailed(other, pq_binding_store=cast(Any, store))
    assert res.ok and (res.pq_reason, res.pq_pin_required) == ("no-container", False)
    assert not verify_envelope(other, pq_policy="pq-required", pq_binding_store=cast(Any, store))
    # Another spelling of the pinned key is not a signer without a pin.
    upper = forge(legacy, sk, lambda env: env.__setitem__("pubkey", env["pubkey"].upper()))
    assert verify_envelope(upper)
    _rejected(
        verify_envelope_detailed(upper, pq_binding_store=cast(Any, store)),
        "no-container",
        "not-checked",
    )
    # Asking to pin pins nothing here.
    assert verify_envelope(other, pq_binding_store=cast(Any, store), pq_pin_new=True)
    assert store.writes == 0


def test_an_implementation_without_the_trust_rules_counts_as_missing(
    needs_pq: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An installed ``sm-signing`` that predates the trusted-key rule would accept
    an envelope's own key under ``pq-required``. It is not asked: it is treated as
    not installed, which fails closed."""
    import sm_signing

    env = issue(new_key(), pq_signer())
    assert verify_envelope_detailed(env).pq_reason == "key-untrusted"  # checked
    monkeypatch.delattr(sm_signing, "KeySource")
    assert pq_available() is False
    res = verify_envelope_detailed(env)
    assert res.ok and (res.pq_status, res.pq_reason) == ("not-checked", "backend-unavailable")
    for kw in ({}, {"pq_trust_inline_pub": True}):
        _rejected(
            verify_envelope_detailed(env, pq_policy="pq-required", **cast(dict[str, Any], kw)),
            "backend-unavailable",
            "not-checked",
        )
    assert copy.deepcopy(env) == env


def test_a_one_key_per_signer_resolver_rejects_an_envelope_signed_with_two_keys(
    needs_pq: None,
) -> None:
    """Documented (SPEC §7.10, ``PQKeyResolver``): a resolver that maps each
    signer to one key answers that key for any ``kid``, so the entry of the
    signer's second key fails. A resolver keyed by ``(issuer, kid)`` that holds
    both keys accepts the same envelope."""
    sk = new_key()
    k65, k87 = pq_signer(), pq_signer("ml-dsa-87")
    env = issue(sk, [k65, k87])
    subject = pq_subject(pubkey_of(sk))
    one_key = {subject: k65.public_key_bytes()}
    res = verify_envelope_detailed(env, pq_key_resolver=lambda i, a, k: one_key.get(i))
    assert (res.ok, res.pq_status, res.pq_reason) == (False, "failed", "kid-mismatch")
    both = resolver_for(k65, k87, signed_by=sk)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(env, pq_policy=policy, pq_key_resolver=both)
        assert res.ok and res.pq_key_source == "resolver", res
