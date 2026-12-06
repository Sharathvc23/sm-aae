# SPDX-License-Identifier: MIT
"""Vector generator for the optional post-quantum signatures of ``SPEC.md`` §7.

Writes ``vectors/aae/0.1-pq-signatures/``. How the vectors are run is in
``SPEC.md`` §7.11.

These vectors are kept apart from ``vectors/aae/0.1/`` on purpose. That file is
the plain corpus, which every implementation reproduces byte for byte. The
post-quantum signatures are optional, so their vectors must not change it.

**Not reproducible byte for byte.** Keys are derived from fixed seeds, so every
``pubkey``, ``kid`` and ``pub`` is stable. ML-DSA signing (FIPS 204) is
randomized, so each run produces different ``sig`` values, and with them
different Ed25519 signatures and chain links. The committed files are the
reference; tests read them and never regenerate. For that reason this tool never
re-signs an existing vector unless ``--force`` is given: it keeps the
``envelope`` (and ``chain``) that is on disk, byte for byte, and rewrites only
what is stated about it (the description, the expected verdicts, the keys a
verifier is given).

This builds envelopes directly (sorted-key compact JSON + raw keys) and does not
call ``sm_aae.issue_envelope``: the library is then tested against envelopes it
did not produce. Container handling and ML-DSA go through the public API of the
``sm-signing`` package (the ``pq`` extra).

Each output file holds::

    "profile":          "pq-signatures",
    "expected_outcome": <verdict of a verifier that does NOT implement §7: any
                         v0.1 verifier, policy "classical">,
    "expected_pq": {    <verdict of a verifier that implements §7 and has an
                         ML-DSA backend, per policy, in the vector's base
                         configuration: a key resolver over "pq_public_keys" if
                         the vector has that member, otherwise no resolver; no
                         binding store; an envelope's own "pub" not trusted>
      "auto":        {"outcome": ..., "pq_status": ..., "pq_reason": ...,
                      "pq_key_source": ...},
      "pq-required": {"outcome": ..., "pq_status": ..., "pq_reason": ...,
                      "pq_key_source": ...}
    },
    "pq_public_keys":   {"<signer did:key>": ["<multibase>", ...]}
                                                   # optional: the keys the
                                                   # verifier trusts, each for
                                                   # one signer (its key
                                                   # resolver)
    "pq_variants": {    <optional: the same envelope judged by a verifier that is
                         configured differently. Each variant states its whole
                         configuration and the verdicts under it>
      "<name>": {
        "description":         "...",
        "pq_public_keys":      {"<did:key>": ["<multibase>"]},    # optional
        "pq_pinned_keys":      {"<subject>": {"alg": ..., "kid": ...,
                                              "pub": ...}},       # optional
        "pq_trust_inline_pub": true,                              # optional
        "expected_pq":         {"auto": {...}, "pq-required": {...}}
      }
    },
    "pq_signing_input_sha256": "<hex>",            # optional: SHA-256 of the
                                                   # ML-DSA signing input
    "private_keys":     {"issuer": "<hex Ed25519 seed>",
                         "pq_issuer": "<hex ML-DSA seed>"},
    "envelope":         {...}

``pq_key_source`` is ``resolver``, ``pinned`` or ``inline``; it is left out where
no key was used.

Usage (from the repo root, with the ``pq`` extra installed)::

    python tests/pq_vector_gen.py            # write missing vectors; refresh what
                                             # is stated about existing ones
    python tests/pq_vector_gen.py --force    # re-sign and overwrite all
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sm_signing import (
    SigAlg,
    Signer,
    complete_container,
    did_key,
    hybrid_signing_input,
    key_id,
    load_signer,
    multikey_encode,
    prepare_container,
    strip_signatures,
)

PROFILE = "pq-signatures"
PARAMS_KEY = "stellarminds.ai.hybrid_signatures"
OUTPUT_DIR = Path(__file__).resolve().parents[1] / "vectors" / "aae" / "0.1-pq-signatures"

# Fixed seeds. Test material: never use these keys.
ISSUER_SEED = b"aae-vector-issuer-seed-32bytes!!"
PQ_SEED = b"aae-vector-pq-issuer-seed-32by!!"
PQ_OTHER_SEED = b"aae-vector-pq-other-seed-32byte!"
#: A second signer, used only to say whose key PQ_OTHER is in pq-11.
OTHER_ISSUER_SEED = b"aae-vector-other-issuer-seed-32!"

ISSUER_KEY = Ed25519PrivateKey.from_private_bytes(ISSUER_SEED)
ISSUER_PUB = ISSUER_KEY.public_key().public_bytes_raw()
#: What a binding store is keyed by: the did:key of the envelope's Ed25519 key.
SUBJECT = did_key(SigAlg.ED25519, ISSUER_PUB)
OTHER_ISSUER_KEY = Ed25519PrivateKey.from_private_bytes(OTHER_ISSUER_SEED)
OTHER_ISSUER_PUB = OTHER_ISSUER_KEY.public_key().public_bytes_raw()
OTHER_SUBJECT = did_key(SigAlg.ED25519, OTHER_ISSUER_PUB)

# ML-DSA-65 keys from fixed 32-byte seeds (FIPS 204 key generation from a seed is
# deterministic). The second key never signs: it only supplies a `kid` and a pin
# that do not belong to the first.
PQ: Signer = load_signer(SigAlg.ML_DSA_65, PQ_SEED)
PQ_OTHER: Signer = load_signer(SigAlg.ML_DSA_65, PQ_OTHER_SEED)
PQ_KID = key_id(PQ.public_key_bytes())
PQ_PUB = multikey_encode(PQ.alg, PQ.public_key_bytes())
PQ_OTHER_KID = key_id(PQ_OTHER.public_key_bytes())
PQ_OTHER_PUB = multikey_encode(PQ_OTHER.alg, PQ_OTHER.public_key_bytes())

#: The verifier's resolver: the ML-DSA key trusted for the issuer's did:key only.
TRUSTED = {SUBJECT: [PQ_PUB]}
PINNED = {SUBJECT: {"alg": "ml-dsa-65", "kid": PQ_KID, "pub": PQ_PUB}}
PINNED_OTHER = {SUBJECT: {"alg": "ml-dsa-65", "kid": PQ_OTHER_KID, "pub": PQ_OTHER_PUB}}


# ── envelopes, built without the library ─────────────────────────────────────


def canonical(envelope: dict) -> bytes:
    """SPEC §3.1: sorted-key compact JSON of the envelope without ``sig``."""
    body = {k: v for k, v in envelope.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def envelope_hash(envelope: dict) -> str:
    """SPEC §3.3: SHA-256 of the full envelope, ``sig`` included."""
    body = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def body(
    verb: str,
    resource: str,
    params: dict,
    policy_id: str,
    outcome: str,
    issued_at: str,
    prev_hash: str | None = None,
    pubkey: bytes = ISSUER_PUB,
) -> dict:
    """An unsigned envelope: seven members, no ``sig``."""
    return {
        "agent_id": "agent-1",
        "action": {"verb": verb, "resource": resource, "params": params},
        "policy_id": policy_id,
        "outcome": outcome,
        "prev_hash": prev_hash,
        "issued_at": issued_at,
        "pubkey": pubkey.hex(),
    }


def ed_sign(envelope: dict, key: Ed25519PrivateKey = ISSUER_KEY) -> dict:
    """(Re)compute ``sig`` over the envelope as it stands."""
    envelope.pop("sig", None)
    envelope["sig"] = key.sign(canonical(envelope)).hex()
    return envelope


def hybrid_sign(
    envelope: dict,
    *,
    include_pub: bool = True,
    pq: Signer = PQ,
    key: Ed25519PrivateKey = ISSUER_KEY,
) -> dict:
    """SPEC §7.3: ML-DSA over the body with the unsigned container, then Ed25519."""
    params = envelope["action"]["params"]
    params[PARAMS_KEY] = prepare_container(pq, include_pub=include_pub)
    params[PARAMS_KEY] = complete_container(params[PARAMS_KEY], pq, canonical(envelope))
    return ed_sign(envelope, key)


def hybrid_sign_entry(envelope: dict, entry: dict) -> dict:
    """Like :func:`hybrid_sign`, but with a hand-written entry (no ``sig`` yet):
    the genuine key signs whatever the entry says."""
    params = envelope["action"]["params"]
    params[PARAMS_KEY] = {"v": 1, "signatures": [dict(entry)]}
    signature = PQ.sign(hybrid_signing_input(canonical(envelope)))
    signed = {"alg": entry["alg"], "kid": entry["kid"]}
    signed["sig"] = base64.b64encode(signature).decode("ascii")
    signed.update({k: v for k, v in entry.items() if k not in signed})
    params[PARAMS_KEY] = {"v": 1, "signatures": [signed]}
    return ed_sign(envelope)


def signing_input_sha256(envelope: dict) -> str:
    """Hex SHA-256 of the ML-DSA signing input of a hybrid envelope."""
    unsigned = copy.deepcopy(envelope)
    params = unsigned["action"]["params"]
    params[PARAMS_KEY] = strip_signatures(params[PARAMS_KEY])
    return hashlib.sha256(hybrid_signing_input(canonical(unsigned))).hexdigest()


# ── what a vector states ─────────────────────────────────────────────────────


def _expect(outcome: str, status: str, reason: str, key_source: str | None = None) -> dict:
    expected = {"outcome": outcome, "pq_status": status, "pq_reason": reason}
    if key_source is not None:
        expected["pq_key_source"] = key_source
    return expected


def _verified(key_source: str) -> dict:
    return _expect("verify_pass", "verified", "verified", key_source)


def _pq_fail(reason: str, status: str = "failed", key_source: str | None = None) -> dict:
    return _expect("pq_signature_fail", status, reason, key_source)


def _both(expected: dict) -> dict:
    return {"auto": dict(expected), "pq-required": dict(expected)}


def _untrusted_pass() -> dict:
    """Accepted, with a post-quantum signature that verifies only under the
    envelope's own ``pub``: reported as not trusted, never as verified."""
    return _expect("verify_pass", "not-checked", "key-untrusted", "inline")


def _inline_only() -> dict:
    """An envelope whose only key is its own ``pub``, judged by a verifier with
    no key of its own."""
    return {
        "auto": _untrusted_pass(),
        "pq-required": _pq_fail("key-untrusted", "not-checked", "inline"),
    }


def _variant(description: str, expected_pq: dict, **configuration: Any) -> dict:
    return {"description": description, **configuration, "expected_pq": expected_pq}


TRUSTED_KEY = "The verifier's key resolver holds the signer's ML-DSA key."
PINNED_KEY = "The verifier's binding store holds this key as the pin for the signer."


def emit(
    vector_id: str,
    *,
    force: bool,
    build: Callable[[], dict],
    description: str,
    spec_ref: str,
    expected_outcome: str,
    expected_pq: dict,
    pq_public_keys: dict | None = None,
    pq_variants: dict | None = None,
    signing_input: bool = True,
    expected_chain: dict | None = None,
    expected_chain_0_1_0: list[int] | None = None,
    private_keys: dict | None = None,
) -> dict:
    """Write one vector. ``build`` returns ``{"envelope": ...}`` (and optionally
    ``"chain"``); it is only called when the vector does not exist yet, or with
    ``--force``."""
    path = OUTPUT_DIR / f"{vector_id}.json"
    if path.exists() and not force:
        stored = json.loads(path.read_text(encoding="utf-8"))
        material = {k: stored[k] for k in ("envelope", "chain") if k in stored}
        kept = "kept"
    else:
        material = build()
        kept = "signed"
    vector: dict[str, Any] = {
        "id": vector_id,
        "description": description,
        "spec_ref": spec_ref,
        "profile": PROFILE,
        "expected_outcome": expected_outcome,
        "expected_pq": expected_pq,
    }
    if pq_public_keys is not None:
        vector["pq_public_keys"] = pq_public_keys
    if pq_variants is not None:
        vector["pq_variants"] = pq_variants
    if signing_input:
        vector["pq_signing_input_sha256"] = signing_input_sha256(material["envelope"])
    vector["private_keys"] = private_keys or {
        "issuer": ISSUER_SEED.hex(),
        "pq_issuer": PQ_SEED.hex(),
    }
    vector["envelope"] = material["envelope"]
    if "chain" in material:
        vector["chain"] = material["chain"]
        vector["expected_chain"] = expected_chain
        if expected_chain_0_1_0 is not None:
            vector["expected_chain_0_1_0"] = expected_chain_0_1_0
    path.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(f"  {kept:6} {path.name}")
    return vector


# ── the vectors ──────────────────────────────────────────────────────────────


def pq_01(force: bool) -> dict:
    def build() -> dict:
        envelope = body(
            "spend",
            "treasury",
            {"amount": 100, "currency": "EUR"},
            "rule:spend-limit",
            "authorized",
            "2026-12-05T10:00:00+00:00",
        )
        return {"envelope": hybrid_sign(envelope)}

    return emit(
        "pq-01-hybrid-with-pub",
        force=force,
        build=build,
        description=(
            "Hybrid envelope: Ed25519 signature plus one ML-DSA-65 signature whose "
            "container carries the public key in 'pub'. The container sits in "
            "action.params next to the action's own parameters. A verifier with no key "
            "of its own accepts it under 'auto' and reports the key source 'inline'; "
            "under 'pq-required' it rejects it, because nobody but the envelope vouches "
            "for the key."
        ),
        spec_ref="SPEC.md §7.2, §7.3, §7.4, §7.7",
        expected_outcome="verify_pass",
        expected_pq=_inline_only(),
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY, _both(_verified("resolver")), pq_public_keys=TRUSTED
            ),
            "pinned-key": _variant(PINNED_KEY, _both(_verified("pinned")), pq_pinned_keys=PINNED),
            "pinned-other-key": _variant(
                "The verifier's binding store holds a different ML-DSA key as the pin for "
                "the signer. The signature verifies, but not under the pinned key.",
                _both(_pq_fail("binding-mismatch")),
                pq_pinned_keys=PINNED_OTHER,
            ),
            "trust-inline-pub": _variant(
                "The verifier opted in to counting a key that only the envelope's own "
                "'pub' vouches for (trust on first use).",
                _both(_untrusted_pass()),
                pq_trust_inline_pub=True,
            ),
        },
    )


def pq_02(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "delete", "doc/7", {}, "rule:retention", "denied", "2026-12-05T10:05:00+00:00"
        )
        return {"envelope": hybrid_sign(envelope, include_pub=False)}

    emit(
        "pq-02-hybrid-without-pub-key-resolved",
        force=force,
        build=build,
        description=(
            "Hybrid envelope without 'pub' (the smaller form), recording a denial. The "
            "verifier's key resolver holds the key, so the signature verifies under a "
            "trusted key and both policies accept."
        ),
        spec_ref="SPEC.md §7.2, §7.4, §7.9",
        expected_outcome="verify_pass",
        expected_pq=_both(_verified("resolver")),
        pq_public_keys=TRUSTED,
    )


def pq_03(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "read",
            "doc/7",
            {"fields": ["title"]},
            "rule:read-allow",
            "authorized",
            "2026-12-05T10:10:00+00:00",
        )
        return {"envelope": hybrid_sign(envelope, include_pub=False)}

    emit(
        "pq-03-hybrid-without-pub-key-unavailable",
        force=force,
        build=build,
        description=(
            "Hybrid envelope without 'pub', and the verifier has no key for it. Under "
            "'auto' it is accepted on its Ed25519 signature and reported not checked; "
            "under 'pq-required' it is rejected."
        ),
        spec_ref="SPEC.md §7.4, §7.6",
        expected_outcome="verify_pass",
        expected_pq={
            "auto": _expect("verify_pass", "not-checked", "key-unavailable"),
            "pq-required": _pq_fail("key-unavailable", "not-checked"),
        },
        pq_variants={
            "pinned-key": _variant(
                "The verifier's binding store holds the signer's pin, and the pin "
                "recorded the key itself, so the pin supplies the key.",
                _both(_verified("pinned")),
                pq_pinned_keys=PINNED,
            ),
        },
    )


def pq_04(force: bool) -> None:
    def build() -> dict:
        envelope = hybrid_sign(
            body(
                "transfer",
                "escrow/42",
                {"amount": 2500},
                "rule:escrow",
                "authorized",
                "2026-12-05T10:15:00+00:00",
            )
        )
        entry = envelope["action"]["params"][PARAMS_KEY]["signatures"][0]
        raw = bytearray(base64.b64decode(entry["sig"]))
        raw[0] ^= 0xFF
        entry["sig"] = base64.b64encode(bytes(raw)).decode("ascii")
        return {"envelope": ed_sign(envelope)}

    emit(
        "pq-04-pq-signature-tampered",
        force=force,
        build=build,
        description=(
            "The ML-DSA signature was altered and the envelope re-signed with the "
            "Ed25519 key, as a forger who holds only that key could do. The Ed25519 "
            "signature verifies; the ML-DSA signature does not. A verifier that does not "
            "implement the extension accepts it; one that does rejects it under 'auto' "
            "and 'pq-required'."
        ),
        spec_ref="SPEC.md §7.4, §7.10",
        expected_outcome="verify_pass",
        expected_pq=_both(_pq_fail("bad-signature", key_source="inline")),
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY,
                _both(_pq_fail("bad-signature", key_source="resolver")),
                pq_public_keys=TRUSTED,
            ),
        },
    )


def pq_05(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "read", "ledger/2026", {}, "rule:read-allow", "authorized", "2026-12-05T10:20:00+00:00"
        )
        entry = {"alg": "ml-dsa-65", "kid": PQ_OTHER_KID, "pub": PQ_PUB}
        return {"envelope": hybrid_sign_entry(envelope, entry)}

    emit(
        "pq-05-kid-mismatch",
        force=force,
        build=build,
        description=(
            "The entry's 'kid' is the identifier of another key than the one in 'pub'. "
            "The ML-DSA signature itself is genuine. A key that does not hash to its "
            "'kid' is a failure, not a missing key."
        ),
        spec_ref="SPEC.md §7.2, §7.4",
        expected_outcome="verify_pass",
        expected_pq=_both(_pq_fail("kid-mismatch", key_source="inline")),
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY + " It has no key under the 'kid' the entry names.",
                _both(_pq_fail("kid-mismatch", key_source="inline")),
                pq_public_keys=TRUSTED,
            ),
        },
    )


def pq_06(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "read", "doc/8", {}, "rule:read-allow", "authorized", "2026-12-05T10:25:00+00:00"
        )
        envelope["action"]["params"][PARAMS_KEY] = {
            "v": 1,
            "signatures": [{"alg": "ed25519", "kid": PQ_KID, "sig": "AAAA"}],
        }
        return {"envelope": ed_sign(envelope)}

    emit(
        "pq-06-unknown-alg",
        force=force,
        build=build,
        description=(
            "The entry names an algorithm outside the allowed set ('ed25519' is not a "
            "post-quantum algorithm). An entry a verifier cannot evaluate is a failure "
            "under 'auto' and 'pq-required'; it is never skipped."
        ),
        spec_ref="SPEC.md §7.2, §7.10",
        expected_outcome="verify_pass",
        expected_pq=_both(_pq_fail("unknown-alg")),
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY, _both(_pq_fail("unknown-alg")), pq_public_keys=TRUSTED
            ),
        },
        signing_input=False,
    )


def pq_07(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "read", "doc/9", {}, "rule:read-allow", "authorized", "2026-12-05T10:30:00+00:00"
        )
        envelope["action"]["params"][PARAMS_KEY] = {
            "v": 2,
            "signatures": [{"alg": "ml-dsa-65", "kid": PQ_KID, "sig": "AAAA"}],
        }
        return {"envelope": ed_sign(envelope)}

    emit(
        "pq-07-malformed-container",
        force=force,
        build=build,
        description=(
            "The reserved member is present but is not a version 1 container ('v' is "
            "2). A malformed container is a failure under 'auto' and 'pq-required'."
        ),
        spec_ref="SPEC.md §7.2, §7.8",
        expected_outcome="verify_pass",
        expected_pq=_both(_pq_fail("malformed-container")),
        signing_input=False,
    )


def pq_08(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "read",
            "doc/1",
            {"fields": ["title"]},
            "rule:read-allow",
            "authorized",
            "2026-12-05T10:35:00+00:00",
        )
        return {"envelope": ed_sign(envelope)}

    emit(
        "pq-08-no-container",
        force=force,
        build=build,
        description=(
            "A plain envelope: no container. 'auto' accepts it and reports that there "
            "is no post-quantum signature; 'pq-required' rejects it. For a signer that "
            "has a pin, 'auto' rejects it too: this is what an envelope looks like after "
            "a forger removed the container and re-signed."
        ),
        spec_ref="SPEC.md §7.4, §7.7, §7.10",
        expected_outcome="verify_pass",
        expected_pq={
            "auto": _expect("verify_pass", "not-checked", "no-container"),
            "pq-required": _pq_fail("no-container", "not-checked"),
        },
        pq_variants={
            "pinned-key": _variant(
                PINNED_KEY + " A pin makes a verified signature a requirement.",
                _both(_pq_fail("no-container", "not-checked")),
                pq_pinned_keys=PINNED,
            ),
        },
        signing_input=False,
    )


def pq_09(force: bool) -> None:
    def build() -> dict:
        envelope = hybrid_sign(
            body(
                "spend",
                "treasury",
                {"amount": 5},
                "rule:spend-limit",
                "authorized",
                "2026-12-05T10:40:00+00:00",
            )
        )
        del envelope["action"]["params"][PARAMS_KEY]
        return {"envelope": envelope}  # not re-signed

    emit(
        "pq-09-container-stripped",
        force=force,
        build=build,
        description=(
            "The container was removed from a hybrid envelope and nothing else was "
            "changed. The Ed25519 signature covers the container, so it no longer "
            "verifies: every verifier rejects the envelope, whether or not it implements "
            "the extension."
        ),
        spec_ref="SPEC.md §7.3",
        expected_outcome="signature_fail",
        expected_pq=_both({"outcome": "signature_fail"}),
        signing_input=False,
    )


def pq_10(force: bool) -> None:
    def build() -> dict:
        first = hybrid_sign(
            body("read", "doc/1", {}, "rule:read-allow", "authorized", "2026-12-05T11:00:00+00:00")
        )
        second = hybrid_sign(
            body(
                "spend",
                "treasury",
                {"amount": 10},
                "rule:deny",
                "denied",
                "2026-12-05T11:01:00+00:00",
                envelope_hash(first),
            ),
            include_pub=False,
        )
        third = ed_sign(
            body(
                "read",
                "doc/2",
                {},
                "rule:read-allow",
                "authorized",
                "2026-12-05T11:02:00+00:00",
                envelope_hash(second),
            )
        )
        return {"envelope": second, "chain": [third, first, second]}

    emit(
        "pq-10-hybrid-chain-linked",
        force=force,
        build=build,
        description=(
            "A chain of three envelopes of one agent, given out of order in 'chain': a "
            "hybrid genesis (with 'pub'), a hybrid successor (without 'pub'; it is "
            "'envelope') and a plain successor. 'prev_hash' covers the full signed "
            "envelope, container included, so hybrid and plain envelopes chain "
            "together. 'expected_chain' gives, per policy, the genesis-first order as "
            "indexes into 'chain', or null where the chain is rejected: under "
            "'pq-required' the plain envelope has no post-quantum signature."
        ),
        spec_ref="SPEC.md §3.3, §4, §7.4",
        expected_outcome="verify_pass",
        expected_pq=_both(_verified("resolver")),
        pq_public_keys=TRUSTED,
        expected_chain={"classical": [1, 2, 0], "auto": [1, 2, 0], "pq-required": None},
    )


def pq_11(force: bool) -> None:
    def build() -> dict:
        envelope = body(
            "read",
            "ledger",
            {"page": 3},
            "rule:read-own",
            "authorized",
            "2026-12-06T09:00:00+00:00",
        )
        params = envelope["action"]["params"]
        params[PARAMS_KEY] = prepare_container(PQ_OTHER, include_pub=True)
        params[PARAMS_KEY] = complete_container(params[PARAMS_KEY], PQ_OTHER, canonical(envelope))
        return {"envelope": ed_sign(envelope)}

    untrusted = {
        "auto": _untrusted_pass(),
        "pq-required": _pq_fail("key-untrusted", "not-checked", "inline"),
    }
    emit(
        "pq-11-key-of-another-signer",
        force=force,
        build=build,
        description=(
            "Two signers, each with an ML-DSA key of its own. This envelope is signed "
            "with the issuer's Ed25519 key, and its ML-DSA signature was made with the "
            "OTHER signer's ML-DSA key, carried in 'pub'. A key is trusted for one "
            "signer: a verifier that holds that key for the other signer does not trust "
            "it here, so the post-quantum signature is never reported as verified. A "
            "verifier with no key of its own cannot tell: 'auto' verifies under the "
            "envelope's own key (inline) and 'pq-required' rejects."
        ),
        spec_ref="SPEC.md §7.4, §7.6, §7.7",
        expected_outcome="verify_pass",
        expected_pq=_inline_only(),
        pq_variants={
            "each-signer-has-its-key": _variant(
                "The verifier's key resolver holds one ML-DSA key per signer: the "
                "issuer's own key for the issuer, and the key that signed for the other "
                "signer.",
                untrusted,
                pq_public_keys={SUBJECT: [PQ_PUB], OTHER_SUBJECT: [PQ_OTHER_PUB]},
            ),
            "key-trusted-for-the-other-signer-only": _variant(
                "The verifier's key resolver holds the key that signed, but for the "
                "other signer; it holds no key for this envelope's signer.",
                untrusted,
                pq_public_keys={OTHER_SUBJECT: [PQ_OTHER_PUB]},
            ),
            "key-trusted-for-this-signer": _variant(
                "The verifier registered the same ML-DSA key for this envelope's "
                "signer as well: then it is this signer's key.",
                _both(_verified("resolver")),
                pq_public_keys={SUBJECT: [PQ_OTHER_PUB], OTHER_SUBJECT: [PQ_OTHER_PUB]},
            ),
        },
        private_keys={
            "issuer": ISSUER_SEED.hex(),
            "pq_issuer": PQ_OTHER_SEED.hex(),
            "other_issuer": OTHER_ISSUER_SEED.hex(),
        },
    )


def pq_12(force: bool) -> None:
    def build() -> dict:
        first = hybrid_sign(
            body("read", "doc/3", {}, "rule:read-allow", "authorized", "2026-12-06T12:00:00+00:00")
        )
        second = hybrid_sign(
            body(
                "read",
                "doc/4",
                {},
                "rule:read-allow",
                "authorized",
                "2026-12-06T12:01:00+00:00",
                envelope_hash(first),
            )
        )
        tip = hybrid_sign(
            body(
                "spend",
                "treasury",
                {"amount": 40},
                "rule:spend-limit",
                "authorized",
                "2026-12-06T12:02:00+00:00",
                envelope_hash(second),
                pubkey=OTHER_ISSUER_PUB,
            ),
            pq=PQ_OTHER,
            key=OTHER_ISSUER_KEY,
        )
        return {"envelope": tip, "chain": [tip, first, second]}

    emit(
        "pq-12-chain-foreign-key-tip",
        force=force,
        build=build,
        description=(
            "Two hybrid envelopes of agent-1 signed by the issuer, then a third that "
            "carries the same agent_id and links to the second, but is signed by the "
            "other signer's Ed25519 and ML-DSA keys ('envelope'). The verifier's key "
            "resolver holds one ML-DSA key per signer, so each envelope verifies on its "
            "own under every policy. A chain is signed by one key (SPEC.md §4), so the "
            "set is rejected under every policy: 'expected_chain' is null throughout. "
            "'expected_chain_0_1_0' is the order the 0.1.0 verifier gave, before the "
            "rule."
        ),
        spec_ref="SPEC.md §4, §7.4",
        expected_outcome="verify_pass",
        expected_pq=_both(_verified("resolver")),
        pq_public_keys={SUBJECT: [PQ_PUB], OTHER_SUBJECT: [PQ_OTHER_PUB]},
        expected_chain={"classical": None, "auto": None, "pq-required": None},
        expected_chain_0_1_0=[1, 2, 0],
        private_keys={
            "issuer": OTHER_ISSUER_SEED.hex(),
            "pq_issuer": PQ_OTHER_SEED.hex(),
            "other_issuer": ISSUER_SEED.hex(),
        },
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if any(a not in ("--force",) for a in args):
        print(__doc__)
        return 2
    force = "--force" in args
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Post-quantum signature vectors in {OUTPUT_DIR}\n")
    writers = (pq_01, pq_02, pq_03, pq_04, pq_05, pq_06, pq_07, pq_08, pq_09, pq_10, pq_11, pq_12)
    for write in writers:
        write(force)
    print(f"\nDone. {len(writers)} vectors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
