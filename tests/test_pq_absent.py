# SPDX-License-Identifier: MIT
"""Behaviour without the ``pq`` extra (``SPEC.md`` §7.5).

``sm_aae`` must import and work without the hybrid profile implementation. These
tests run in every environment: the ``no_pq`` fixture makes the implementation
unimportable, which is exactly what an install without the extra looks like, and
in such an install the fixture changes nothing.

Rules pinned here, and the wrong answers they exclude:
  * ``auto``: a container is not examined; the envelope is accepted on its
    Ed25519 signature and reported ``not-checked`` / ``backend-unavailable``.
    Wrong answer: ``verified``.
  * ``pq-required``: rejected. Wrong answer: accepted because nothing could be
    checked (a silent downgrade).
  * issuing a hybrid envelope: an error that says what to install. Wrong answer:
    an envelope silently issued without the post-quantum signature.
  * importing ``sm_aae`` and handling plain envelopes never imports the
    implementation. Wrong answer: an ``ImportError`` for users without the extra.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import envelope_0_1_0 as released
import pytest
from pq_support import (
    CLASSICAL_VECTORS,
    PQ_VECTOR_PATHS,
    REPO_ROOT,
    issue,
    issue_with_member,
    load_vector,
    new_key,
)

import sm_aae
from sm_aae import (
    PQ_PARAMS_KEY,
    PQ_POLICIES,
    PQ_STATUSES,
    PQUnavailableError,
    VerifyResult,
    envelope_hash,
    issue_envelope,
    order_chain,
    pq_available,
    pq_signing_input,
    pq_subject,
    verify_envelope,
    verify_envelope_detailed,
)


@pytest.fixture
def no_pq(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make the hybrid profile implementation unimportable for one test."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    yield


def _has_container(envelope: dict[str, Any]) -> bool:
    return PQ_PARAMS_KEY in envelope["action"]["params"]


def test_availability_is_reported(no_pq: None) -> None:
    assert pq_available() is False


def test_a_base_install_is_not_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    """``sm-signing`` is a core dependency, so importing it does not show the
    extra. Without a cryptography release that has ML-DSA the extra is absent: a
    hybrid signature is not checked, and ``pq-required`` rejects."""
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mldsa", None)
    assert pq_available() is False
    env = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    res = verify_envelope_detailed(env)
    assert (res.pq_status, res.pq_reason) == ("not-checked", "backend-unavailable")
    assert "install" in res.pq_detail
    assert not verify_envelope(env, pq_policy="pq-required")


def test_constants_are_stable() -> None:
    assert PQ_POLICIES == ("classical", "auto", "pq-required")
    assert PQ_STATUSES == ("verified", "failed", "not-checked")
    assert PQ_PARAMS_KEY == "stellarminds.ai.hybrid_signatures"
    assert sm_aae.PQ_PROFILE == "sm-signing/hybrid/v1"


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_profile_vectors_without_the_extra(path: Path, no_pq: None) -> None:
    v = load_vector(path)
    envelope = v["envelope"]
    plain_ok = v["expected_outcome"] == "verify_pass"
    present = _has_container(envelope)

    classical = verify_envelope_detailed(envelope, pq_policy="classical")
    assert classical.ok is plain_ok

    auto = verify_envelope_detailed(envelope)  # the default policy
    assert auto.ok is plain_ok, f"{v['id']}: {auto}"
    assert auto.pq_verified is None and auto.pq_status == "not-checked"
    assert auto.pq_present is present
    assert verify_envelope(envelope) is plain_ok is released.verify_envelope(envelope)

    required = verify_envelope_detailed(envelope, pq_policy="pq-required")
    assert required.ok is False, f"{v['id']}: {required}"
    assert required.pq_verified is None

    if plain_ok:
        reason = "backend-unavailable" if present else "no-container"
        assert (auto.stage, auto.pq_reason) == ("accepted", reason)
        assert (required.stage, required.pq_reason) == ("pq_signature", reason)
        assert required.classical_ok is True
        assert verify_envelope(envelope, pq_policy="pq-required") is False
    else:
        assert auto.stage == required.stage == "signature"


def test_a_container_is_not_examined_without_the_extra(no_pq: None) -> None:
    """Even a container that is plainly malformed is only reported as not checked:
    without the extra this verifier does not implement the extension."""
    sk = new_key()
    for value in (None, "text", {"v": 1, "signatures": []}, {"v": 99}):
        env = issue_with_member(sk, value, params={})
        res = verify_envelope_detailed(env)
        assert res.ok and res.pq_present is True
        assert (res.pq_status, res.pq_reason) == ("not-checked", "backend-unavailable")
        assert "pq" in res.pq_detail and "install" in res.pq_detail
        assert not verify_envelope(env, pq_policy="pq-required")
        assert order_chain([env]) == [env]
        assert order_chain([env], pq_policy="pq-required") is None


def test_issuing_a_hybrid_envelope_without_the_extra_raises(no_pq: None) -> None:
    sk = new_key()
    with pytest.raises(PQUnavailableError, match=r"sm-aae\[pq\]"):
        issue(sk, pq=cast(Any, object()))
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    with pytest.raises(PQUnavailableError, match=r"sm-aae\[pq\]"):
        pq_signing_input(hybrid)
    # Ordinary issuing and verifying are untouched.
    first = issue(sk)
    second = issue(sk, prev_hash=envelope_hash(first))
    assert verify_envelope(first) and order_chain([second, first]) == [first, second]
    res = verify_envelope_detailed(first)
    assert isinstance(res, VerifyResult) and res.ok and res.pq_reason == "no-container"


def test_plain_corpus_without_the_extra(no_pq: None) -> None:
    cases = json.loads(CLASSICAL_VECTORS.read_text(encoding="utf-8"))["cases"]
    for case in cases:
        made = issue_envelope(case["private_key"], **case["inputs"])
        assert json.dumps(made) == json.dumps(case["envelope"])
        assert verify_envelope(made)


def test_pq_subject_needs_no_extra(no_pq: None) -> None:
    """The name a key is pinned under is computed with the standard library."""
    v = load_vector(PQ_VECTOR_PATHS[0])
    (subject,) = v["pq_variants"]["pinned-key"]["pq_pinned_keys"]
    assert pq_subject(v["envelope"]["pubkey"]) == subject
    assert pq_subject("00" * 32) == "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP"
    assert pq_subject("AB" * 32) == pq_subject("ab" * 32)  # one key, one name
    for bad in ("", "00" * 31, "zz" * 32, "00" * 31 + "  ", None, 5, b"\x00" * 32):
        with pytest.raises(ValueError):
            pq_subject(cast(Any, bad))


_PROBE = """
import json, sys
import sm_aae
from sm_aae import (envelope_hash, issue_envelope, order_chain, verify_envelope,
                    verify_envelope_detailed)
sk = "11" * 32
kw = dict(agent_id="a", verb="v", resource="r", params={"n": 1}, policy_id="p",
          outcome="authorized", issued_at="2026-07-04T00:00:00+00:00")
first = issue_envelope(sk, prev_hash=None, **kw)
second = issue_envelope(sk, prev_hash=envelope_hash(first), **kw)
assert verify_envelope(first) and verify_envelope_detailed(second).ok
assert order_chain([second, first]) == [first, second]
assert not verify_envelope(first, pq_policy="pq-required")
hybrid = json.load(open(sys.argv[1]))["envelope"]
verify_envelope(hybrid, pq_policy="classical")
print(json.dumps({"imported": "sm_signing" in sys.modules}))
"""


def test_plain_use_never_imports_the_implementation() -> None:
    """In a fresh interpreter: importing ``sm_aae``, issuing, verifying and
    chaining plain envelopes, and verifying a hybrid one under ``classical``,
    leave ``sm_signing`` unimported, whether or not it is installed."""
    done = subprocess.run(
        [sys.executable, "-c", _PROBE, str(PQ_VECTOR_PATHS[0])],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"imported": False}


def test_the_issuer_resolver_needs_the_extra(no_pq: None) -> None:
    with pytest.raises(PQUnavailableError, match="pq"):
        sm_aae.pq_issuer_key_resolver({})
