# SPDX-License-Identifier: MIT
"""Compatibility with the released 0.1.0 verifier, in both directions.

``tests/envelope_0_1_0.py`` is ``sm_aae/envelope.py`` of the published 0.1.0
wheel, byte for byte (``test_pq_vectors.py`` pins its digest). It is the
"verifier that has never heard of the container" of ``SPEC.md`` §7.1.

Claims pinned here, and the wrong answers they exclude:
  * a hybrid envelope verifies under 0.1.0, alone and in a chain. Wrong answer:
    issuers of hybrid envelopes break every deployed verifier.
  * 0.1.0 rejects a ninth top-level member and a fourth ``action`` member, so
    ``action.params`` is the only place the container can go. Wrong answer:
    believing 0.1.0 tolerates unknown members.
  * for a plain envelope, this release issues the same bytes and reaches the
    same verdict as 0.1.0 under the default policy; under ``classical`` it
    reaches the 0.1.0 verdict for every candidate. Wrong answer: any drift.
  * the old call shapes still work.

Order: what 0.1.0 rejects first, agreement on plain input, then hybrid input.
"""

from __future__ import annotations

import copy
import inspect
import json
from typing import TYPE_CHECKING, Any

import envelope_0_1_0 as released
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pq_support import (
    TS,
    container,
    entry,
    flip_pq_signature,
    forge,
    issue,
    new_key,
    pq_signer,
    require_pq,
    resign,
    resolver_for,
)

import sm_aae
from sm_aae import (
    PQ_PARAMS_KEY,
    canonical_bytes,
    envelope_hash,
    issue_envelope,
    order_chain,
    verify_envelope,
    verify_envelope_detailed,
)

if TYPE_CHECKING:
    from sm_signing import Signer

_scalars = st.one_of(st.text(max_size=8), st.integers(), st.booleans(), st.none())
_values = st.recursive(
    _scalars,
    lambda inner: st.one_of(
        st.lists(inner, max_size=3), st.dictionaries(st.text(max_size=6), inner, max_size=3)
    ),
    max_leaves=8,
)
_params = st.dictionaries(st.text(max_size=6), _values, max_size=4)
_idents = st.text(min_size=1, max_size=12)
_outcomes = st.sampled_from(["authorized", "denied", "conditional"])
_fields = st.fixed_dictionaries(
    {
        "agent_id": _idents,
        "verb": st.text(max_size=12),
        "resource": st.text(max_size=12),
        "params": _params,
        "policy_id": st.text(max_size=12),
        "outcome": _outcomes,
        "prev_hash": st.one_of(st.none(), st.binary(min_size=32, max_size=32).map(bytes.hex)),
        "issued_at": st.just(TS),
    }
)

# What a party that can write anything puts in place of a member.
_junk = st.one_of(
    _values,
    st.just("authorized"),
    st.just("0" * 64),
    st.just("0" * 128),
    st.just({"verb": "v", "resource": "r", "params": {}}),
    st.just({"v": 1, "signatures": []}),
)


@pytest.fixture(scope="module")
def sk() -> str:
    return new_key()


@pytest.fixture(scope="module")
def pq() -> Signer:
    require_pq()
    return pq_signer()


# ── what the released verifier does with an unknown member ──────────────────


def test_released_verifier_rejects_unknown_members_outside_params(sk: str) -> None:
    """The fact the carrier was chosen on. 0.1.0 accepts an envelope only with
    exactly eight members and an ``action`` of exactly three; ``action.params``
    is the one object it leaves open."""
    env = issue(sk)
    assert released.verify_envelope(env)
    box = {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": "AA=="}]}
    ninth = resign(dict(copy.deepcopy(env), **{PQ_PARAMS_KEY: box}), sk)
    assert not released.verify_envelope(ninth)
    fourth = copy.deepcopy(env)
    fourth["action"][PQ_PARAMS_KEY] = box
    assert not released.verify_envelope(resign(fourth, sk))
    inside = copy.deepcopy(env)
    inside["action"]["params"][PQ_PARAMS_KEY] = box
    assert released.verify_envelope(resign(inside, sk))
    # This release keeps the same structural rule: the field set did not change.
    for candidate in (ninth, fourth):
        res = verify_envelope_detailed(candidate, pq_policy="classical")
        assert (res.ok, res.stage) == (False, "structure")


# ── plain input: same bytes out, same verdict ───────────────────────────────


@given(fields=_fields)
@settings(max_examples=150, deadline=None)
def test_plain_issue_is_byte_identical_to_0_1_0(fields: dict[str, Any]) -> None:
    sk = "5a" * 32
    old = released.issue_envelope(sk, **copy.deepcopy(fields))
    new = issue_envelope(sk, **copy.deepcopy(fields))
    assert json.dumps(new) == json.dumps(old)
    assert canonical_bytes(new) == released.canonical_bytes(old)
    assert envelope_hash(new) == released.envelope_hash(old)
    assert verify_envelope(new) and released.verify_envelope(new)


@given(fields=_fields, member=st.sampled_from(sorted(released._FIELDS)), junk=_junk)
@settings(max_examples=300, deadline=None)
def test_verdict_on_a_changed_plain_envelope_matches_0_1_0(
    fields: dict[str, Any], member: str, junk: Any
) -> None:
    """Replace any one member with anything. Under ``classical`` the verdict is
    the released one for every candidate. Under the default policy it is the
    released one too, as long as ``params`` does not use the reserved member."""
    sk = "5a" * 32
    for resigned in (False, True):
        env = released.issue_envelope(sk, **copy.deepcopy(fields))
        env[member] = junk
        if resigned and member not in ("sig", "pubkey"):
            try:
                resign(env, sk)
            except (TypeError, ValueError):
                continue
        try:
            expected = released.verify_envelope(env)
            expected_chain = released.order_chain([env])
        except TypeError:
            # 0.1.0 raised on an unhashable `outcome`; fixed since.
            expected, expected_chain = False, None
        assert verify_envelope(env, pq_policy="classical") is expected
        assert verify_envelope_detailed(env, pq_policy="classical").ok is expected
        assert verify_envelope(env) is expected
        assert order_chain([env]) == expected_chain


@given(n=st.integers(min_value=1, max_value=6), fields=_fields, drop=st.booleans())
@settings(max_examples=60, deadline=None)
def test_plain_chain_verdict_matches_0_1_0(n: int, fields: dict[str, Any], drop: bool) -> None:
    sk = "5a" * 32
    envs: list[dict[str, Any]] = []
    prev: str | None = None
    for i in range(n):
        env = issue_envelope(sk, **{**copy.deepcopy(fields), "prev_hash": prev, "verb": f"v{i}"})
        envs.append(env)
        prev = envelope_hash(env)
    shuffled = envs[::-1]
    if drop and n > 2:
        del shuffled[1]
    expected = released.order_chain(shuffled)
    assert order_chain(shuffled) == expected
    assert order_chain(shuffled, pq_policy="classical") == expected


def test_old_call_shapes_still_work(sk: str) -> None:
    for name in released.__dict__:
        if not name.startswith("_") and name in ("OUTCOMES", "Envelope"):
            assert getattr(sm_aae, name) == getattr(released, name)
    for name in ("canonical_bytes", "envelope_hash", "issue_envelope", "order_chain"):
        assert name in sm_aae.__all__
    env = issue_envelope(
        sk,
        agent_id="a",
        verb="v",
        resource="r",
        params={},
        policy_id="p",
        outcome="authorized",
        prev_hash=None,
        issued_at=TS,
    )
    assert verify_envelope(env) is True  # one positional argument, a bool back
    assert order_chain([env]) == [env]  # one positional argument
    # Everything new is keyword-only and has a default.
    for function, old in (
        (issue_envelope, released.issue_envelope),
        (verify_envelope, released.verify_envelope),
        (order_chain, released.order_chain),
    ):
        new_params = inspect.signature(function).parameters
        old_params = inspect.signature(old).parameters
        assert list(new_params)[: len(old_params)] == list(old_params)
        for name, parameter in new_params.items():
            if name in old_params:
                assert parameter.kind == old_params[name].kind
                assert parameter.default == old_params[name].default
            else:
                assert name.startswith("pq_") or name in ("include_pq_pub", "evidence")
                assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
                assert parameter.default is not inspect.Parameter.empty
    assert inspect.signature(verify_envelope).parameters["pq_policy"].default == "auto"


def test_resign_helper_matches_the_library(sk: str) -> None:
    env = issue(sk)
    assert resign(copy.deepcopy(env), sk) == env


# ── hybrid input under the released verifier ────────────────────────────────


@given(fields=_fields, with_pub=st.booleans())
@settings(max_examples=25, deadline=None)
def test_hybrid_envelopes_verify_under_the_0_1_0_verifier(
    pq: Signer, fields: dict[str, Any], with_pub: bool
) -> None:
    sk = "5a" * 32
    env = issue_envelope(sk, **copy.deepcopy(fields), pq_signer=pq, include_pq_pub=with_pub)
    assert released.verify_envelope(env)
    assert set(env) == released._FIELDS and set(env["action"]) == released._ACTION_FIELDS
    assert released.envelope_hash(env) == envelope_hash(env)
    assert released.canonical_bytes(env) == canonical_bytes(env)
    # The action's own parameters are all still there, unchanged.
    params = dict(env["action"]["params"])
    del params[PQ_PARAMS_KEY]
    assert params == fields["params"]
    res = verify_envelope_detailed(
        env, pq_policy="pq-required", pq_key_resolver=resolver_for(pq, signed_by=sk)
    )
    assert res.ok and res.pq_status == "verified"


def test_the_0_1_0_verifier_still_rejects_a_changed_hybrid_envelope(sk: str, pq: Signer) -> None:
    env = issue(sk, pq)
    for mutate in (
        lambda e: e.__setitem__("outcome", "denied"),
        lambda e: e["action"]["params"].__setitem__("amount", 5),
        lambda e: e["action"]["params"].pop(PQ_PARAMS_KEY),
        flip_pq_signature,
        lambda e: entry(e).__setitem__("kid", "sha256:" + "0" * 64),
        lambda e: container(e).__setitem__("v", 2),
    ):
        changed = copy.deepcopy(env)
        mutate(changed)
        assert not released.verify_envelope(changed)
        assert not verify_envelope(changed, pq_policy="classical")
        assert verify_envelope_detailed(changed).stage == "signature"


def test_chain_over_hybrid_envelopes_under_the_0_1_0_verifier(sk: str, pq: Signer) -> None:
    envs: list[dict[str, Any]] = []
    prev: str | None = None
    for i in range(5):
        env = issue(sk, pq if i % 2 == 0 else None, verb=f"v{i}", prev_hash=prev)
        envs.append(env)
        prev = envelope_hash(env)
    shuffled = [envs[3], envs[0], envs[4], envs[2], envs[1]]
    assert released.order_chain(shuffled) == envs == order_chain(shuffled)
    # Dropping a hybrid interior link is a gap for both.
    gap = [e for e in shuffled if e is not envs[2]]
    assert released.order_chain(gap) is None and order_chain(gap) is None
    # The link covers the container: a successor of the forged copy is not a
    # successor of the genuine envelope.
    forged = forge(envs[0], sk, flip_pq_signature)
    assert envelope_hash(forged) != envelope_hash(envs[0])
    assert released.order_chain([forged, envs[1]]) is None
