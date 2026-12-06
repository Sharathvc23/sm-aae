# SPDX-License-Identifier: MIT
"""The stored vectors: the plain corpus and the post-quantum signature corpus.

``vectors/aae/0.1/envelopes.json`` was written by the published 0.1.0 wheel.
Plain envelopes are deterministic, so this release must reproduce each of them
byte for byte: that is the proof that the default output did not change.

``vectors/aae/0.1-pq-signatures/`` is the corpus of ``SPEC.md`` §7 (format:
§7.11). ML-DSA signing is randomized, so these are stored, never regenerated.
Each vector states the verdict of a verifier without the extension and, per
policy and per verifier configuration, the verdict of one with it.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * a vector's ``envelope`` reaches the verifier exactly as stored;
  * the verifier's resolver holds exactly ``pq_public_keys`` and its store
    exactly ``pq_pinned_keys``; nothing else is trusted.

GAPS it must not have
  * a plain envelope whose bytes differ from what 0.1.0 produced;
  * a verdict under ``classical`` that differs from the 0.1.0 verifier's;
  * a stored vector that silently changed (each envelope's Ed25519 signature
    and signing-input digest are re-derived from the stored bytes).

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``ok=True`` for a vector whose expected outcome is a failure, or the right
     ``ok`` with the wrong status / reason / key source  -> ``test_profile_verdict``
  2. the same input giving different bytes than 0.1.0    -> ``test_plain_*``
  3. a chain that orders under ``pq-required`` although one envelope has no
     post-quantum signature                              -> ``test_chain_vector``
  4. a chain that orders although one envelope is signed by another key, each
     envelope being valid on its own          -> ``test_foreign_key_chain_vector*``

Order: failures and compatibility first, the accepted paths last.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import envelope_0_1_0 as released
import pytest
from pq_support import (
    CLASSICAL_VECTORS,
    NON_CLASSICAL_POLICIES,
    PQ_VECTOR_PATHS,
    PQ_VECTORS_DIR,
    load_vector,
    require_pq,
    vector_cases,
    vector_configurations,
    vector_resolver,
    vector_store,
)

from sm_aae import (
    PQ_PARAMS_KEY,
    PQ_PROFILE,
    canonical_bytes,
    envelope_hash,
    issue_envelope,
    order_chain,
    pq_signing_input,
    pq_subject,
    verify_envelope,
    verify_envelope_detailed,
)

#: ``outcome`` in a vector -> the ``stage`` the verifier reports.
STAGE = {
    "verify_pass": "accepted",
    "signature_fail": "signature",
    "pq_signature_fail": "pq_signature",
}

PLAIN = json.loads(CLASSICAL_VECTORS.read_text(encoding="utf-8"))
PLAIN_CASES = [pytest.param(case, id=case["id"]) for case in PLAIN["cases"]]
PQ_PATHS = [pytest.param(path, id=path.stem) for path in PQ_VECTOR_PATHS]


def _run(envelope: dict[str, Any], config: dict[str, Any], policy: str) -> Any:
    return verify_envelope_detailed(
        envelope,
        pq_policy=policy,
        pq_key_resolver=vector_resolver(config),
        pq_binding_store=vector_store(config),
        pq_trust_inline_pub=bool(config.get("pq_trust_inline_pub", False)),
    )


# ── the frozen 0.1.0 verifier is the released one ────────────────────────────


def test_frozen_verifier_is_the_released_file() -> None:
    """``tests/envelope_0_1_0.py`` is ``sm_aae/envelope.py`` of the published
    0.1.0 wheel, byte for byte. The digest is the one in that wheel's RECORD."""
    digest = hashlib.sha256(Path(released.__file__).read_bytes()).digest()
    record = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    assert record == "9mqWYjYlStHGIA35CeWe-frSVXJhRsEQaUwcMswuuWM"


# ── the plain corpus: nothing about a plain envelope changed ─────────────────


def test_plain_corpus_was_written_by_the_released_version() -> None:
    assert PLAIN["produced_by"] == "sm-aae 0.1.0"
    assert len(PLAIN["cases"]) == 4


def test_plain_corpus_does_not_use_the_reserved_member() -> None:
    for case in PLAIN["cases"]:
        assert PQ_PARAMS_KEY not in case["envelope"]["action"]["params"]
        assert PQ_PARAMS_KEY not in json.dumps(case)


@pytest.mark.parametrize("case", PLAIN_CASES)
def test_plain_envelope_is_reproduced_byte_for_byte(case: dict[str, Any]) -> None:
    stored = case["envelope"]
    made = issue_envelope(case["private_key"], **case["inputs"])
    assert made == stored
    # Same bytes, not merely equal objects: member order included.
    assert json.dumps(made) == json.dumps(stored)
    assert hashlib.sha256(canonical_bytes(made)).hexdigest() == case["canonical_sha256"]
    assert envelope_hash(made) == case["envelope_hash"]
    # And the released code gives the same again.
    assert json.dumps(released.issue_envelope(case["private_key"], **case["inputs"])) == (
        json.dumps(stored)
    )


@pytest.mark.parametrize("case", PLAIN_CASES)
def test_plain_envelope_verifies_under_every_policy_but_pq_required(
    case: dict[str, Any],
) -> None:
    env = case["envelope"]
    assert released.verify_envelope(env)
    for policy in ("classical", "auto"):
        res = verify_envelope_detailed(env, pq_policy=policy)
        assert res.ok and res.stage == "accepted" and res.classical_ok is True
        assert res.pq_present is False and res.pq_verified is None
    assert verify_envelope(env) is True
    required = verify_envelope_detailed(env, pq_policy="pq-required")
    assert not required.ok
    assert (required.stage, required.pq_reason) == ("pq_signature", "no-container")


def test_plain_chain_orders_as_before() -> None:
    chain = [c["envelope"] for c in PLAIN["cases"][:3]]
    shuffled = [chain[2], chain[0], chain[1]]
    assert order_chain(shuffled) == chain == released.order_chain(shuffled)
    assert order_chain(shuffled, pq_policy="classical") == chain
    assert order_chain(shuffled, pq_policy="pq-required") is None
    # The fourth case is another agent under another key: a foreign-chain splice.
    assert order_chain([*chain, PLAIN["cases"][3]["envelope"]]) is None


# ── the post-quantum corpus ──────────────────────────────────────────────────


def test_profile_corpus_is_present_and_marked() -> None:
    assert len(PQ_VECTOR_PATHS) == 12
    for path in PQ_VECTOR_PATHS:
        v = load_vector(path)
        assert v["id"] == path.stem
        assert v["profile"] == "pq-signatures"
        assert set(v["expected_pq"]) == set(NON_CLASSICAL_POLICIES)
        assert v["expected_outcome"] in ("verify_pass", "signature_fail")
        for _, config in vector_configurations(v):
            assert set(config["expected_pq"]) == set(NON_CLASSICAL_POLICIES)


@pytest.mark.parametrize("path", PQ_PATHS)
def test_classical_policy_gives_the_plain_verdict(path: Path) -> None:
    v = load_vector(path)
    res = verify_envelope_detailed(v["envelope"], pq_policy="classical")
    assert res.stage == STAGE[v["expected_outcome"]], res
    assert res.pq_verified is None
    assert verify_envelope(v["envelope"], pq_policy="classical") is res.ok


@pytest.mark.parametrize("path", PQ_PATHS)
def test_the_0_1_0_verifier_gives_the_plain_verdict(path: Path) -> None:
    """The compatibility requirement in testable form: a verifier that predates
    the extension reaches ``expected_outcome`` on every vector."""
    v = load_vector(path)
    assert released.verify_envelope(v["envelope"]) is (v["expected_outcome"] == "verify_pass")
    # Every stored envelope still has exactly the eight members of v0.1.
    assert set(v["envelope"]) == released._FIELDS
    assert set(v["envelope"]["action"]) == released._ACTION_FIELDS


@pytest.mark.parametrize(("path", "configuration"), vector_cases())
@pytest.mark.parametrize("policy", NON_CLASSICAL_POLICIES)
def test_profile_verdict(path: Path, configuration: str, policy: str) -> None:
    require_pq()
    v = load_vector(path)
    config = dict(vector_configurations(v))[configuration]
    expected = config["expected_pq"][policy]
    res = _run(v["envelope"], config, policy)
    assert res.stage == STAGE[expected["outcome"]], res
    assert res.ok is (expected["outcome"] == "verify_pass")
    if "pq_status" not in expected:  # the Ed25519 signature already fails
        assert res.classical_ok is False
        assert res.pq_reason == "not-evaluated"
        return
    assert res.classical_ok is True
    assert (res.pq_status, res.pq_reason) == (expected["pq_status"], expected["pq_reason"]), res
    assert res.pq_key_source == expected.get("pq_key_source"), res
    assert res.pq_pin_required is bool(config.get("pq_pinned_keys"))
    assert res.pq_present is (PQ_PARAMS_KEY in v["envelope"]["action"]["params"])


def test_a_vector_that_carries_its_key_depends_on_who_vouches_for_it() -> None:
    """One stored envelope, four verifiers: the bytes are the same, the verdict
    under ``pq-required`` is decided by the verifier's own record of the key."""
    require_pq()
    v = load_vector(PQ_VECTOR_PATHS[0])
    assert v["id"] == "pq-01-hybrid-with-pub"
    configs = dict(vector_configurations(v))
    verdicts = {name: _run(v["envelope"], c, "pq-required").ok for name, c in configs.items()}
    assert verdicts == {
        "base": False,
        "trusted-key": True,
        "pinned-key": True,
        "pinned-other-key": False,
        "trust-inline-pub": True,
    }


def test_pinned_subject_is_the_did_key_of_the_envelope_pubkey() -> None:
    for path in PQ_VECTOR_PATHS:
        v = load_vector(path)
        for _, config in vector_configurations(v):
            for subject in config.get("pq_pinned_keys", {}):
                assert subject == pq_subject(v["envelope"]["pubkey"])


def test_signing_input_digests() -> None:
    require_pq()
    seen = 0
    for path in PQ_VECTOR_PATHS:
        v = load_vector(path)
        if "pq_signing_input_sha256" not in v:
            continue
        message = pq_signing_input(v["envelope"])
        assert message.startswith(PQ_PROFILE.encode("ascii") + b"\x00")
        assert hashlib.sha256(message).hexdigest() == v["pq_signing_input_sha256"]
        seen += 1
    assert seen == 8


def test_vector_key_material_rebuilds_the_keys() -> None:
    require_pq()
    from pq_support import kid_of, pq_signer, pub_of, pubkey_of

    v = load_vector(PQ_VECTOR_PATHS[0])
    assert pubkey_of(v["private_keys"]["issuer"]) == v["envelope"]["pubkey"]
    signer = pq_signer(seed=bytes.fromhex(v["private_keys"]["pq_issuer"]))
    entry = v["envelope"]["action"]["params"][PQ_PARAMS_KEY]["signatures"][0]
    assert (kid_of(signer), pub_of(signer)) == (entry["kid"], entry["pub"])


def _chain_vector() -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    v = load_vector(PQ_VECTORS_DIR / "pq-10-hybrid-chain-linked.json")
    assert v["id"] == "pq-10-hybrid-chain-linked"
    chain, expected = v["chain"], v["expected_chain"]
    assert expected["classical"] == expected["auto"] and expected["pq-required"] is None
    return v, chain, [chain[i] for i in expected["classical"]]


def test_chain_vector_without_the_extension() -> None:
    v, chain, genesis_first = _chain_vector()
    assert genesis_first[1] == v["envelope"]
    assert genesis_first[0]["prev_hash"] is None
    # A verifier without the extension orders the mixed chain.
    assert released.order_chain(chain) == genesis_first
    assert order_chain(chain, pq_policy="classical") == genesis_first


def test_chain_vector() -> None:
    require_pq()
    v, chain, genesis_first = _chain_vector()
    resolver = vector_resolver(v)
    assert order_chain(chain, pq_key_resolver=resolver) == genesis_first
    assert order_chain(chain, pq_policy="pq-required", pq_key_resolver=resolver) is None
    # Without its plain tail the chain is intact under `pq-required` too.
    hybrid_only = genesis_first[:2]
    assert order_chain(hybrid_only[::-1], pq_policy="pq-required", pq_key_resolver=resolver) == (
        hybrid_only
    )
    # Changing the predecessor's post-quantum signature breaks the link.
    forged = json.loads(json.dumps(genesis_first))
    forged[0]["action"]["params"][PQ_PARAMS_KEY]["signatures"][0]["sig"] = "AAAA"
    assert envelope_hash(forged[0]) != forged[1]["prev_hash"]
    assert order_chain(forged, pq_policy="classical") is None


def _foreign_key_vector() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    v = load_vector(PQ_VECTORS_DIR / "pq-12-chain-foreign-key-tip.json")
    assert v["id"] == "pq-12-chain-foreign-key-tip"
    assert v["expected_chain"] == {"classical": None, "auto": None, "pq-required": None}
    return v, v["chain"]


def test_foreign_key_chain_vector_is_one_agent_two_keys() -> None:
    v, chain = _foreign_key_vector()
    assert len({e["agent_id"] for e in chain}) == 1
    assert len({e["pubkey"] for e in chain}) == 2
    assert v["envelope"] in chain
    assert v["envelope"]["pubkey"] != chain[1]["pubkey"]


def test_foreign_key_chain_vector_without_the_extension() -> None:
    """The verdict changed on purpose: 0.1.0 ordered the set, this release does not."""
    v, chain = _foreign_key_vector()
    assert released.order_chain(chain) == [chain[i] for i in v["expected_chain_0_1_0"]]
    assert order_chain(chain, pq_policy="classical") is None
    assert all(verify_envelope(e, pq_policy="classical") for e in chain)


def test_foreign_key_chain_vector() -> None:
    require_pq()
    v, chain = _foreign_key_vector()
    resolver = vector_resolver(v)
    for policy in NON_CLASSICAL_POLICIES:
        # Every envelope verifies on its own, under a key trusted for its signer ...
        for env in chain:
            res = verify_envelope_detailed(env, pq_policy=policy, pq_key_resolver=resolver)
            assert res.ok and res.pq_key_source == "resolver", res
        # ... and the set is still not one chain.
        assert order_chain(chain, pq_policy=policy, pq_key_resolver=resolver) is None
    # Without the foreign tip the issuer's own envelopes form a chain.
    own = [e for e in chain if e != v["envelope"]]
    assert len(own) == 2
    assert order_chain(own, pq_policy="pq-required", pq_key_resolver=resolver) == own
