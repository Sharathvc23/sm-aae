# SPDX-License-Identifier: MIT
"""Support for the post-quantum signature tests.

The hybrid tests need the ``pq`` extra (``pip install -e '.[pq]'``): a working
ML-DSA backend. Where it is missing they are skipped. A skip must never be how CI
goes green, so CI sets ``SM_AAE_REQUIRE_PQ=1``, and then a missing or unusable
extra is an error instead of a skip (:func:`require_pq`).

Nothing in this module imports the extra at import time, so the test modules
that use it can be collected in an environment without it.
"""

from __future__ import annotations

import base64
import copy
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sm_aae import PQ_PARAMS_KEY, issue_envelope, pq_subject

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

REQUIRE_PQ_ENV = "SM_AAE_REQUIRE_PQ"

REPO_ROOT = Path(__file__).resolve().parents[1]
CLASSICAL_VECTORS = REPO_ROOT / "vectors" / "aae" / "0.1" / "envelopes.json"
PQ_VECTORS_DIR = REPO_ROOT / "vectors" / "aae" / "0.1-pq-signatures"
PQ_VECTOR_PATHS = sorted(PQ_VECTORS_DIR.glob("*.json"))

NON_CLASSICAL_POLICIES = ("auto", "pq-required")
TS = "2026-07-04T00:00:00+00:00"


def pq_usable() -> Exception | None:
    """``None`` when ML-DSA signing works here, else the reason it does not."""
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:  # any failure at all means "not usable here"
        return exc
    return None


def require_pq() -> None:
    """Skip the calling test without the ``pq`` extra; fail it when
    ``SM_AAE_REQUIRE_PQ=1`` says the extra must be there."""
    problem = pq_usable()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(
            f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable here; install the 'pq' extra"
        ) from problem
    pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def load_vector(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def new_key() -> str:
    """A fresh Ed25519 signing key, as the hex string ``issue_envelope`` takes."""
    return Ed25519PrivateKey.generate().private_bytes_raw().hex()


def pubkey_of(signing_key: str) -> str:
    """The ``pubkey`` member an envelope signed with ``signing_key`` carries."""
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signing_key))
    return key.public_key().public_bytes_raw().hex()


def issue(signing_key: str, pq: Any = None, **kw: Any) -> dict[str, Any]:
    """An envelope with sensible defaults; ``pq`` is the ``pq_signer`` argument."""
    fields: dict[str, Any] = {
        "agent_id": "agent-1",
        "verb": "spend",
        "resource": "treasury",
        "params": {"amount": 100, "currency": "EUR"},
        "policy_id": "rule:spend-limit",
        "outcome": "authorized",
        "prev_hash": None,
        "issued_at": TS,
    }
    fields.update(kw)
    if pq is not None:
        fields["pq_signer"] = pq
    return issue_envelope(signing_key, **fields)


def issue_with_member(signing_key: str, value: Any, **kw: Any) -> dict[str, Any]:
    """An envelope whose ``params`` carries ``value`` under the reserved member,
    signed by ``signing_key``. ``issue_envelope`` refuses to make one, so it is
    built the way the 0.1.0 issuer (which did not refuse it) or a holder of the
    Ed25519 key could: issue a plain envelope, add the member, re-sign."""
    env = issue(signing_key, **kw)
    env["action"]["params"][PQ_PARAMS_KEY] = value
    return resign(env, signing_key)


def pq_signer(alg: str = "ml-dsa-65", seed: bytes | None = None) -> Signer:
    """A fresh ML-DSA signer, or the one derived from ``seed``."""
    from sm_signing import SigAlg, generate_secret, load_signer

    suite = SigAlg(alg)
    return load_signer(suite, seed if seed is not None else generate_secret(suite))


def kid_of(signer: Signer) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def pub_of(signer: Signer) -> str:
    """The ``pub`` member for ``signer``: multibase(multicodec || raw public key)."""
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def container(envelope: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], envelope["action"]["params"][PQ_PARAMS_KEY])


def entry(envelope: dict[str, Any], index: int = 0) -> dict[str, Any]:
    return cast(dict[str, Any], container(envelope)["signatures"][index])


def resign(envelope: dict[str, Any], signing_key: str) -> dict[str, Any]:
    """(Re)compute the Ed25519 signature the way every issuer does, in place.

    Deliberately does not call the library: sorted-key compact JSON of the
    envelope without ``sig``, signed with the raw key.
    """
    envelope.pop("sig", None)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signing_key))
    body = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope["sig"] = key.sign(body).hex()
    return envelope


def forge(
    envelope: dict[str, Any], signing_key: str, mutate: Callable[[dict[str, Any]], None]
) -> dict[str, Any]:
    """Model an attacker who holds (or can break) the Ed25519 key only: change a
    copy of ``envelope`` with ``mutate`` and re-sign it classically, so that the
    post-quantum check is all that stands between the forgery and acceptance."""
    forged = copy.deepcopy(envelope)
    mutate(forged)
    return resign(forged, signing_key)


def flip_pq_signature(envelope: dict[str, Any]) -> None:
    """Flip one byte of the first entry's ML-DSA signature, keeping valid base64."""
    target = entry(envelope)
    sig = bytearray(base64.b64decode(target["sig"]))
    sig[0] ^= 0xFF
    target["sig"] = base64.b64encode(bytes(sig)).decode("ascii")


def strip_container(envelope: dict[str, Any]) -> None:
    """Remove the reserved member from ``action.params``."""
    del envelope["action"]["params"][PQ_PARAMS_KEY]


def resolver_for(*signers: Signer, signed_by: str) -> Callable[[str, str, str], bytes | None]:
    """A key resolver that trusts the public keys of ``signers`` for ONE signer:
    the holder of the Ed25519 signing key ``signed_by``. Built by
    ``pq_issuer_key_resolver``: it raises ``PQKeyNotEnrolledError`` for any other
    ``kid`` of that signer, answers ``None`` for any other signer, and is marked
    issuer-aware."""
    from sm_aae import pq_issuer_key_resolver

    return pq_issuer_key_resolver({pq_subject(pubkey_of(signed_by)): [pub_of(s) for s in signers]})


def bare_resolver_for(*signers: Signer, signed_by: str) -> Callable[[str, str, str], bytes | None]:
    """Like :func:`resolver_for`, but written by hand: an exact
    ``(issuer, alg, kid)`` lookup that answers ``None`` for anything else, without
    the issuer-aware marker. It cannot say that it holds keys for a signer."""
    issuer = pq_subject(pubkey_of(signed_by))
    keys = {(issuer, str(s.alg), kid_of(s)): s.public_key_bytes() for s in signers}

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        return keys.get((issuer, alg, kid))

    return resolve


def pin(store: BindingStore, signing_key: str, signer: Signer) -> str:
    """Record ``signer``'s key as the pin for the holder of ``signing_key``, as an
    administrator (or an earlier enrolment) would have. Returns the subject."""
    subject = pq_subject(pubkey_of(signing_key))
    store.pin(subject, signer.alg, kid_of(signer), pub=pub_of(signer))
    return subject


def vector_configurations(vector: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """``(name, configuration)`` for a profile vector: its base configuration,
    then each of its ``pq_variants`` (``SPEC.md`` §7.11). A configuration holds
    ``expected_pq`` and whichever of ``pq_public_keys``, ``pq_pinned_keys`` and
    ``pq_trust_inline_pub`` it sets."""
    base: dict[str, Any] = {"expected_pq": vector["expected_pq"]}
    if "pq_public_keys" in vector:
        base["pq_public_keys"] = vector["pq_public_keys"]
    return [("base", base), *vector.get("pq_variants", {}).items()]


def vector_cases() -> list[Any]:
    """One pytest case per (vector, configuration)."""
    return [
        pytest.param(path, name, id=f"{path.stem}/{name}")
        for path in PQ_VECTOR_PATHS
        for name, _ in vector_configurations(load_vector(path))
    ]


def vector_resolver(config: dict[str, Any]) -> Callable[[str, str, str], bytes | None] | None:
    """The key resolver a vector configuration prescribes, or ``None``.

    ``pq_public_keys`` maps a signer (the ``did:key`` of an envelope's
    ``pubkey``) to the multibase ML-DSA keys trusted **for that signer**."""
    published = config.get("pq_public_keys")
    if not published:
        return None
    import hashlib

    from sm_signing import multikey_decode

    keys: dict[tuple[str, str, str], bytes] = {}
    for issuer, encoded_keys in published.items():
        for encoded in encoded_keys:
            alg, raw = multikey_decode(encoded)
            keys[(issuer, str(alg), "sha256:" + hashlib.sha256(raw).hexdigest())] = raw

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        return keys.get((issuer, alg, kid))

    return resolve


def vector_store(config: dict[str, Any]) -> BindingStore | None:
    """The binding store a vector configuration prescribes: one that holds exactly
    its ``pq_pinned_keys``, or ``None``."""
    pinned = config.get("pq_pinned_keys")
    if not pinned:
        return None
    from sm_signing import InMemoryBindingStore, SigAlg

    store = InMemoryBindingStore()
    for subject, key in pinned.items():
        store.pin(subject, SigAlg(key["alg"]), key["kid"], pub=key.get("pub"))
    return cast("BindingStore", store)
