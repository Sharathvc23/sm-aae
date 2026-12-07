# SPDX-License-Identifier: MIT
"""Trust on first use never overrides an enrolled signer (SPEC.md §7.4, §7.10).

The attacker holds the signer's Ed25519 key (or can forge its signatures) and an
ML-DSA key of its own, which the envelope carries in ``pub``. The verifier has
opted in to trust on first use (``pq_trust_inline_pub=True``).

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * the resolver is the verifier's own and tells "I hold keys for this signer,
    not this one" (``PQKeyNotEnrolledError``) apart from "I know nothing of this
    signer" (``None``);
  * a resolver marked issuer-aware keeps that promise; any other one may not.

GAPS it must not have
  * trust on first use applied to a signer the resolver holds keys for;
  * a resolver that answers ``None`` for an enrolled signer's unknown ``kid``
    silently combined with trust on first use;
  * trust on first use taken away from a signer nobody has a record of.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``ok=True`` under ``pq-required`` for the attacker's envelope, the resolver
     holding the genuine key     -> ``test_an_inline_key_never_overrides_*``
  2. the attacker's key pinned, so the genuine signer is refused afterwards
                                 -> ``test_the_attackers_key_is_never_pinned``
  3. a chain accepted and enrolled on the attacker's key
                                 -> ``test_a_chain_with_the_attackers_key``
  4. an inline key reported ``verified`` / ``pq_verified=True``
                                 -> every test below checks ``pq_verified``

Order: forgeries and refusals first, the accepted paths last.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, cast

import pytest
from pq_support import (
    NON_CLASSICAL_POLICIES,
    bare_resolver_for,
    issue,
    kid_of,
    new_key,
    pin,
    pq_signer,
    pubkey_of,
    require_pq,
    resolver_for,
)

from sm_aae import (
    PQ_ISSUER_AWARE_MARKER,
    PQKeyIssuerError,
    PQKeyNotEnrolledError,
    envelope_hash,
    is_issuer_aware,
    order_chain,
    pq_issuer_key_resolver,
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
    return pq_signer()


@pytest.fixture
def attacker(needs_pq: None) -> Signer:
    return pq_signer()


def _store() -> BindingStore:
    from sm_signing import InMemoryBindingStore

    return cast("BindingStore", InMemoryBindingStore())


def _raising(pq: Signer, sk: str) -> Callable[[str, str, str], bytes | None]:
    """A hand-written resolver that keeps the contract and says so."""
    subject = pq_subject(pubkey_of(sk))

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        if issuer != subject:
            return None
        if kid == kid_of(pq):
            return pq.public_key_bytes()
        raise PQKeyNotEnrolledError(kid)

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


# ── an enrolled signer: the opt-in does not apply ──────────────────────────


@pytest.mark.parametrize("helper", [True, False], ids=["helper", "hand-written"])
def test_an_inline_key_never_overrides_the_resolver(
    sk: str, pq: Signer, attacker: Signer, helper: bool
) -> None:
    forged = issue(sk, attacker)
    resolver = resolver_for(pq, signed_by=sk) if helper else _raising(pq, sk)
    required = verify_envelope_detailed(
        forged, pq_policy="pq-required", pq_key_resolver=resolver, pq_trust_inline_pub=True
    )
    assert (required.ok, required.stage) == (False, "pq_signature")
    assert (required.pq_status, required.pq_reason, required.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert "holds other keys for this signer" in required.pq_detail
    assert required.pq_verified is None
    auto = verify_envelope_detailed(forged, pq_key_resolver=resolver, pq_trust_inline_pub=True)
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    assert auto.pq_verified is None


@pytest.mark.parametrize("policy", NON_CLASSICAL_POLICIES)
def test_the_attackers_key_is_never_pinned(
    sk: str, pq: Signer, attacker: Signer, policy: str
) -> None:
    store = _store()
    subject = pq_subject(pubkey_of(sk))
    kw: dict[str, Any] = {
        "pq_policy": policy,
        "pq_key_resolver": resolver_for(pq, signed_by=sk),
        "pq_binding_store": store,
        "pq_trust_inline_pub": True,
        "pq_pin_new": True,
    }
    res = verify_envelope_detailed(issue(sk, attacker), **kw)
    assert res.ok is (policy == "auto") and res.pq_verified is None
    assert store.get(subject) is None
    # The genuine signer is not locked out, and its own key is the one pinned.
    genuine = verify_envelope_detailed(issue(sk, pq), **kw)
    assert genuine.ok and genuine.pq_verified is True and genuine.pq_key_source == "resolver"
    pinned = store.get(subject)
    assert pinned is not None and pinned.kid == kid_of(pq)


@pytest.mark.parametrize("policy", NON_CLASSICAL_POLICIES)
def test_a_pinned_signer_refuses_a_different_inline_key(
    sk: str, pq: Signer, attacker: Signer, policy: str
) -> None:
    store = _store()
    subject = pin(store, sk, pq)
    res = verify_envelope_detailed(
        issue(sk, attacker),
        pq_policy=policy,
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert (res.ok, res.pq_reason, res.pq_verified) == (False, "binding-mismatch", False)
    pinned = store.get(subject)
    assert pinned is not None and pinned.kid == kid_of(pq)


def test_a_chain_with_the_attackers_key(sk: str, pq: Signer, attacker: Signer) -> None:
    genesis = issue(sk, pq)
    forged = issue(sk, attacker, prev_hash=envelope_hash(genesis))
    store = _store()
    kw: dict[str, Any] = {
        "pq_key_resolver": resolver_for(pq, signed_by=sk),
        "pq_binding_store": store,
        "pq_trust_inline_pub": True,
        "pq_pin_new": True,
    }
    assert order_chain([forged, genesis], pq_policy="pq-required", **kw) is None
    assert store.get(pq_subject(pubkey_of(sk))) is None


# ── trust on first use needs a resolver that can say "enrolled" ─────────────


@pytest.mark.parametrize("policy", ["classical", *NON_CLASSICAL_POLICIES])
def test_trust_on_first_use_with_an_unmarked_resolver_is_refused(
    sk: str, pq: Signer, attacker: Signer, policy: str
) -> None:
    """The R1 attack: a resolver that answers ``None`` for the enrolled signer's
    unknown ``kid`` let the attacker's key pass ``pq-required`` and be pinned.
    The call is refused instead, and nothing is pinned."""
    store = _store()
    kw: dict[str, Any] = {
        "pq_policy": policy,
        "pq_key_resolver": bare_resolver_for(pq, signed_by=sk),
        "pq_binding_store": store,
        "pq_trust_inline_pub": True,
        "pq_pin_new": True,
    }
    forged = issue(sk, attacker)
    with pytest.raises(ValueError, match="pq_issuer_key_resolver") as raised:
        verify_envelope_detailed(forged, **kw)
    assert PQ_ISSUER_AWARE_MARKER in str(raised.value)
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        verify_envelope(forged, **kw)
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        order_chain([forged], **kw)
    assert store.get(pq_subject(pubkey_of(sk))) is None


@pytest.mark.parametrize("marker", [1, "yes", False, None])
def test_only_a_marker_that_is_true_counts(sk: str, pq: Signer, marker: Any) -> None:
    resolver = bare_resolver_for(pq, signed_by=sk)
    setattr(resolver, PQ_ISSUER_AWARE_MARKER, marker)
    assert is_issuer_aware(resolver) is False
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        verify_envelope_detailed(issue(sk, pq), pq_key_resolver=resolver, pq_trust_inline_pub=True)


def test_a_resolver_whose_attribute_lookup_fails_is_not_marked() -> None:
    class Hostile:
        def __call__(self, issuer: str, alg: str, kid: str) -> bytes | None:
            return None

        def __getattr__(self, name: str) -> Any:
            raise RuntimeError(name)

    assert is_issuer_aware(Hostile()) is False


def test_the_refusal_needs_no_extra_and_no_envelope() -> None:
    """A mistake in the call: refused before anything is examined, with or
    without the ``pq`` extra."""

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify_envelope_detailed({}, pq_key_resolver=bare, pq_trust_inline_pub=True)
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        order_chain([], pq_key_resolver=bare, pq_trust_inline_pub=True)
    # Without the switch the same resolver is accepted, and the input judged as before.
    assert verify_envelope_detailed({}, pq_key_resolver=bare).stage == "structure"


# ── the helper ─────────────────────────────────────────────────────────────


def test_the_helper_tells_an_enrolled_signer_from_an_unknown_one(
    sk: str, pq: Signer, attacker: Signer
) -> None:
    resolver = resolver_for(pq, signed_by=sk)
    assert is_issuer_aware(resolver) is True
    assert getattr(resolver, PQ_ISSUER_AWARE_MARKER) is True
    subject, other = pq_subject(pubkey_of(sk)), pq_subject(pubkey_of(new_key()))
    alg = str(pq.alg)
    assert resolver(subject, alg, kid_of(pq)) == pq.public_key_bytes()
    with pytest.raises(PQKeyNotEnrolledError):
        resolver(subject, alg, kid_of(attacker))
    assert resolver(other, alg, kid_of(attacker)) is None
    with pytest.raises(PQKeyIssuerError):
        resolver(other, alg, kid_of(pq))
    assert not issubclass(PQKeyNotEnrolledError, PQKeyIssuerError)
    # A key trusted for one signer verifies nothing another signed.
    borrowed = issue(new_key(), pq)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(borrowed, pq_policy=policy, pq_key_resolver=resolver)
        assert (res.ok, res.pq_reason) == (False, "resolver-error")


@pytest.mark.parametrize(
    "trusted",
    [
        [],
        {"did:key:z6Mk": ["z"]},
        {"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK ": []},
        {"did:web:example.com": []},
        {"did:key:" + "z" * 80: []},
        {"x": "not a list"},
    ],
)
def test_the_helper_refuses_a_malformed_map(needs_pq: None, trusted: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        pq_issuer_key_resolver(trusted)


def test_the_helper_refuses_a_map_of_the_wrong_size_or_shape(sk: str, needs_pq: None) -> None:
    subject = pq_subject(pubkey_of(sk))
    with pytest.raises(TypeError):
        pq_issuer_key_resolver({subject: "one key, not a list"})
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({f"did:key:{i}": [] for i in range(4097)})
    with pytest.raises(ValueError):
        pq_issuer_key_resolver({"did:key:z6Mk0OIl": []})  # outside the alphabet


def test_the_helper_refuses_a_key_that_is_not_ml_dsa(sk: str, needs_pq: None) -> None:
    from sm_signing import SigAlg, multikey_encode

    subject = pq_subject(pubkey_of(sk))
    ed = multikey_encode(SigAlg.ED25519, bytes.fromhex(pubkey_of(sk)))
    for keys in (["not multibase"], [ed], [7], ["z" * 5000]):
        with pytest.raises(ValueError):
            pq_issuer_key_resolver({subject: keys})
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({subject: ["z"] * 17})


# ── what does not change ───────────────────────────────────────────────────


@pytest.mark.parametrize("policy", NON_CLASSICAL_POLICIES)
def test_an_unmarked_resolver_without_the_switch_is_unchanged(
    sk: str, pq: Signer, attacker: Signer, policy: str
) -> None:
    resolver = bare_resolver_for(pq, signed_by=sk)
    forged = verify_envelope_detailed(
        issue(sk, attacker), pq_policy=policy, pq_key_resolver=resolver
    )
    assert (forged.pq_status, forged.pq_reason) == ("not-checked", "key-untrusted")
    assert forged.ok is (policy == "auto") and forged.pq_verified is None
    genuine = verify_envelope_detailed(issue(sk, pq), pq_policy=policy, pq_key_resolver=resolver)
    assert genuine.ok and genuine.pq_verified is True and genuine.pq_key_source == "resolver"


def test_trust_on_first_use_still_applies_to_an_unknown_signer(
    sk: str, pq: Signer, needs_pq: None
) -> None:
    """The resolver holds another signer's key only: this one is unknown to it."""
    other = new_key()
    store = _store()
    res = verify_envelope_detailed(
        issue(sk, pq),
        pq_policy="pq-required",
        pq_key_resolver=resolver_for(pq_signer(), signed_by=other),
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert res.ok and (res.pq_status, res.pq_key_source) == ("not-checked", "inline")
    assert res.pq_verified is None
    pinned = store.get(pq_subject(pubkey_of(sk)))
    assert pinned is not None and pinned.kid == kid_of(pq)


def test_trust_on_first_use_without_a_resolver_is_unchanged(
    sk: str, pq: Signer, attacker: Signer
) -> None:
    """No resolver: pure trust on first use. The first key is pinned, and the pin
    then refuses a different key."""
    store = _store()
    kw: dict[str, Any] = {
        "pq_policy": "pq-required",
        "pq_binding_store": store,
        "pq_trust_inline_pub": True,
        "pq_pin_new": True,
    }
    first = verify_envelope_detailed(issue(sk, pq), **kw)
    assert first.ok and first.pq_key_source == "inline" and first.pq_verified is None
    pinned = store.get(pq_subject(pubkey_of(sk)))
    assert pinned is not None and pinned.kid == kid_of(pq)
    later = verify_envelope_detailed(issue(sk, attacker), **kw)
    assert (later.ok, later.pq_reason) == (False, "binding-mismatch")


# ── the low-level check carries the same guard ─────────────────────────────


def _low_level_args(env: dict[str, Any]) -> tuple[Any, Any, str]:
    """The container, ``canonical_for`` and subject the verifier hands to ``pq.check``."""
    from sm_aae import pq as low
    from sm_aae.envelope import _canonical_for

    present, container = low.find_container(env)
    assert present
    return container, _canonical_for(env), low.pq_subject(str(env["pubkey"]))


@pytest.mark.parametrize("switch", [True, 1, "yes"])
@pytest.mark.parametrize("policy", ["classical", *NON_CLASSICAL_POLICIES])
def test_the_low_level_check_refuses_an_unmarked_resolver(
    sk: str, pq: Signer, attacker: Signer, policy: str, switch: Any
) -> None:
    """``pq.check`` called directly with the attacker's valid container (its own
    ML-DSA key inline), a bare resolver and any truthy switch raises before
    anything is examined. Before, ``pq-required`` accepted it by trust on first
    use."""
    from sm_aae import pq as low

    container, canonical_for, subject = _low_level_args(issue(sk, attacker))
    store = _store()

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    for resolver in (bare, bare_resolver_for(pq, signed_by=sk)):
        with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER) as raised:
            low.check(
                True,
                container,
                canonical_for,
                policy=policy,
                resolver=resolver,
                binding_store=store,
                subject=subject,
                trust_inline_pub=switch,
                pin_new=True,
            )
        assert "pq_issuer_key_resolver" in str(raised.value)
    assert store.get(subject) is None


def test_the_low_level_check_refusal_needs_no_extra_and_no_container() -> None:
    from sm_aae import pq as low

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        low.check(
            False,
            None,
            lambda stripped: b"",
            policy="pq-required",
            resolver=bare,
            binding_store=None,
            subject="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            trust_inline_pub=1,
        )


def test_the_low_level_check_with_the_helper_never_trusts_the_attackers_key(
    sk: str, pq: Signer, attacker: Signer
) -> None:
    from sm_aae import pq as low

    container, canonical_for, subject = _low_level_args(issue(sk, attacker))
    checked = low.check(
        True,
        container,
        canonical_for,
        policy="pq-required",
        resolver=resolver_for(pq, signed_by=sk),
        binding_store=None,
        subject=subject,
        trust_inline_pub=True,
    )
    assert not checked.accepted
    assert (checked.status, checked.reason) == ("not-checked", "key-untrusted")


def test_the_low_level_check_without_a_resolver_is_still_trust_on_first_use(
    sk: str, pq: Signer
) -> None:
    from sm_aae import pq as low

    container, canonical_for, subject = _low_level_args(issue(sk, pq))
    checked = low.check(
        True,
        container,
        canonical_for,
        policy="pq-required",
        resolver=None,
        binding_store=None,
        subject=subject,
        trust_inline_pub=True,
    )
    assert checked.accepted and checked.key_source == "inline"
