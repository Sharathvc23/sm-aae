# SPDX-License-Identifier: MIT
"""The verify functions' post-quantum arguments, and the result object.

None of this needs the ``pq`` extra, so it runs in every environment. The hybrid
envelope used here is a stored vector.

Rules pinned here, and the wrong answers they exclude:
  * an unknown ``pq_policy`` raises. Wrong answer: it selects a weaker policy.
  * a switch that widens trust or writes a pin must be a real ``bool``, and a
    request to pin needs somewhere to pin. Wrong answer: a truthy string turns
    trust-on-first-use on; a pin request silently does nothing.
  * the result reports "not checked" as ``None``, never as ``True``.
  * a failure inside the profile implementation is a rejection, not a crash and
    not an acceptance.

Order: errors first, the result object last.
"""

from __future__ import annotations

from typing import Any

import pytest
from pq_support import NON_CLASSICAL_POLICIES, PQ_VECTOR_PATHS, issue, load_vector, new_key

from sm_aae import (
    PQ_PARAMS_KEY,
    VerifyResult,
    order_chain,
    pq_signing_input,
    verify_envelope,
    verify_envelope_detailed,
)
from sm_aae import pq as pq_module


@pytest.fixture(scope="module")
def hybrid() -> dict[str, Any]:
    vector = load_vector(PQ_VECTOR_PATHS[0])
    assert vector["id"] == "pq-01-hybrid-with-pub"
    envelope: dict[str, Any] = vector["envelope"]
    return envelope


@pytest.mark.parametrize("policy", ["", "AUTO", "pq_required", "required", None, 1, b"auto"])
def test_unknown_pq_policy_raises_everywhere(hybrid: dict[str, Any], policy: Any) -> None:
    with pytest.raises(ValueError, match="unknown pq_policy"):
        verify_envelope(hybrid, pq_policy=policy)
    with pytest.raises(ValueError, match="unknown pq_policy"):
        verify_envelope_detailed(hybrid, pq_policy=policy)
    with pytest.raises(ValueError, match="unknown pq_policy"):
        order_chain([hybrid], pq_policy=policy)
    with pytest.raises(ValueError, match="unknown pq_policy"):
        order_chain([], pq_policy=policy)  # even with nothing to verify
    with pytest.raises(ValueError, match="unknown pq_policy"):
        verify_envelope(None, pq_policy=policy)  # even for a candidate that is not one


def test_resolver_and_store_of_the_wrong_shape_raise(hybrid: dict[str, Any]) -> None:
    bad: Any = {"kid": b"key"}
    with pytest.raises(TypeError, match="pq_key_resolver must be callable"):
        verify_envelope_detailed(hybrid, pq_key_resolver=bad)
    for store in ({}, object(), type("OnlyGet", (), {"get": lambda self, subject: None})()):
        with pytest.raises(TypeError, match="pq_binding_store must provide"):
            verify_envelope_detailed(hybrid, pq_binding_store=store)  # type: ignore[arg-type]


def test_switches_must_be_bools_and_pinning_needs_a_store(hybrid: dict[str, Any]) -> None:
    for name in ("pq_trust_inline_pub", "pq_pin_new"):
        for value in (1, "yes", None, [True]):
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_envelope_detailed(hybrid, **{name: value})
    for value in (1, "yes", None, [True]):
        with pytest.raises(TypeError, match="pq_trust_inline_pub must be a bool"):
            order_chain([hybrid], pq_trust_inline_pub=value)  # type: ignore[arg-type]
    for value in (1, "yes", None, [True]):
        with pytest.raises(TypeError, match="pq_pin_new must be a bool"):
            order_chain([hybrid], pq_pin_new=value)  # type: ignore[arg-type]
    for policy in ("classical", *NON_CLASSICAL_POLICIES):
        with pytest.raises(ValueError, match="pq_pin_new needs pq_binding_store"):
            verify_envelope(hybrid, pq_policy=policy, pq_pin_new=True)
        with pytest.raises(ValueError, match="pq_pin_new needs pq_binding_store"):
            order_chain([hybrid], pq_policy=policy, pq_pin_new=True)


def test_pq_signing_input_of_an_envelope_without_a_container_raises() -> None:
    with pytest.raises(ValueError, match="has no"):
        pq_signing_input(issue(new_key()))
    with pytest.raises(ValueError, match="has no"):
        pq_signing_input({"action": "not-an-object"})


def test_a_failure_inside_the_implementation_is_a_rejection(
    hybrid: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The implementation bounds nesting itself. Should it ever run out of stack
    anyway, that is a failed check: not an exception, and not "not checked"."""

    def exhausted(*args: Any, **kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(pq_module, "_load_verify_hybrid", lambda: exhausted)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_envelope_detailed(hybrid, pq_policy=policy)
        assert (res.ok, res.stage) == (False, "pq_signature")
        assert (res.pq_status, res.pq_reason) == ("failed", "malformed-container")
        assert res.pq_verified is False and res.classical_ok is True
    assert verify_envelope(hybrid, pq_policy="classical") is True


def test_find_container_never_raises() -> None:
    find = pq_module.find_container
    for candidate in (None, 5, "x", [], {}, {"action": None}, {"action": {"params": []}}):
        assert find(candidate) == (False, None)
    assert find({"action": {"params": {"other": 1}}}) == (False, None)
    # Present whatever the value is: a null container is malformed, not absent.
    assert find({"action": {"params": {PQ_PARAMS_KEY: None}}}) == (True, None)
    assert find({"action": {"params": {PQ_PARAMS_KEY: {"v": 1}}}}) == (True, {"v": 1})


def test_result_object() -> None:
    accepted = VerifyResult(True, "accepted", "envelope verifies")
    assert accepted and accepted.ok
    # Defaults say that nothing was established about a post-quantum signature.
    assert accepted.classical_ok is None and accepted.pq_present is False
    assert (accepted.pq_status, accepted.pq_reason) == ("not-checked", "not-evaluated")
    assert accepted.pq_verified is None and accepted.pq_key_source is None
    assert accepted.pq_pin_required is False and accepted.pq_detail == ""
    rejected = VerifyResult(False, "pq_signature", "why", pq_status="failed")
    assert not rejected and rejected.pq_verified is False
    for source in ("resolver", "pinned"):
        trusted = VerifyResult(True, "accepted", "", pq_status="verified", pq_key_source=source)
        assert trusted.pq_verified is True
    # A key nobody vouches for is never True, even if a status says "verified".
    for source in ("inline", None):
        untrusted = VerifyResult(True, "accepted", "", pq_status="verified", pq_key_source=source)
        assert untrusted.pq_verified is None
    # Not-checked is None even on an accepted result: never True.
    assert VerifyResult(True, "accepted", "", pq_status="not-checked").pq_verified is None
    with pytest.raises(AttributeError):
        accepted.ok = False  # type: ignore[misc]
