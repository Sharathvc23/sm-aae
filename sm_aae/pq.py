# SPDX-License-Identifier: MIT
"""Optional post-quantum signatures on envelopes — ``SPEC.md`` §7.

An envelope keeps its Ed25519 ``sig`` and MAY carry one or more ML-DSA (FIPS 204)
signatures next to it, in a container stored under one reserved member of
``action.params``::

    "action": {
      "verb": "...", "resource": "...",
      "params": {
        "stellarminds.ai.hybrid_signatures": {
          "v": 1,
          "signatures": [
            {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
          ]
        }
      }
    }

``action.params`` is the one open object of the envelope and is inside the signed
body, so the Ed25519 signature covers the whole container and the envelope still
has exactly eight members: a verifier that has never heard of the container
accepts it on its Ed25519 signature.

This module is the only place ``sm_aae`` touches the hybrid profile. The profile
itself (container layout, signing input, policies, key binding) is implemented by
the ``sm-signing`` package, installed by the ``pq`` extra
(``pip install 'sm-aae[pq]'``). It is imported lazily, inside the functions that
need it: importing ``sm_aae``, and issuing or verifying an envelope that has no
container, never imports it (unless a binding store is given, whose pins also
govern an envelope without a container). Without it a container cannot be
checked, which is reported as ``not-checked`` / ``backend-unavailable``, never as
verified.

Where the ML-DSA key comes from decides what a verified signature is worth. The
verifier's key resolver is always asked and its answer wins; otherwise the key is
the entry's own ``pub``, or the key recorded in the signer's pin. ``pq-required``
counts only a key the verifier trusts (resolver or pin): a signature that
verifies under nothing but the envelope's own ``pub`` is ``not-checked`` /
``key-untrusted`` there, because whoever can forge the Ed25519 signature can put
a key of their own in ``pub``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

#: The reserved member of ``action.params`` that holds the hybrid container. It
#: is not an action parameter: a consumer that interprets or compares ``params``
#: disregards it.
PQ_PARAMS_KEY = "stellarminds.ai.hybrid_signatures"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the envelope's canonical
#: bytes (see :func:`sm_aae.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: ``VerifyResult.pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``VerifyResult.pq_reason`` when the post-quantum check did not run at all:
#: verification stopped before it.
PQ_NOT_EVALUATED = "not-evaluated"

#: ``VerifyResult.pq_key_source`` values: where the ML-DSA key behind
#: ``pq_status`` came from. ``resolver``: the verifier's key resolver returned it.
#: ``pinned``: it is the key pinned for the signer in the binding store.
#: ``inline``: only the envelope's own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: Looks up a raw ML-DSA public key by ``(alg, kid)`` among the keys the verifier
#: trusts. It is asked for every container entry, with or without ``pub``, and a
#: key it returns is the key that is used: it is checked against ``kid``, and an
#: entry whose ``pub`` is a different key fails (``key-conflict``). Returns
#: ``None`` when it has no key for that ``kid``. If it raises, or returns
#: anything else, the envelope is rejected (``resolver-error``).
PQKeyResolver = Callable[[str, str], bytes | None]

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-aae[pq]'"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_MULTICODEC = b"\xed\x01"  # varint(0xed), the ed25519-pub multicodec


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for an envelope whose Ed25519 signature verified."""

    #: The decision under the policy (the Ed25519 signature is already known good).
    accepted: bool
    #: The envelope carries the container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``: where the key behind ``status`` came
    #: from. ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the signer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def check_policy(policy: str) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the envelope's, and an unknown name
    is a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    ``cryptography`` build with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.

    An installed ``sm-signing`` older than the version the extra requires does not
    count: it does not apply the key-trust rules this module relies on.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose. It exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input; an older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def _base58btc(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    digits = ""
    while number:
        number, remainder = divmod(number, 58)
        digits = _B58_ALPHABET[remainder] + digits
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return _B58_ALPHABET[0] * leading_zeros + digits


def pq_subject(pubkey: str) -> str:
    """The name a post-quantum key is pinned under for an envelope signer.

    ``pubkey`` is an envelope's ``pubkey`` member: 64 hex characters, the raw
    Ed25519 public key. The result is that key's ``did:key`` in its one canonical
    spelling, ``"did:key:z"`` followed by the base58btc of the two bytes
    ``0xed 0x01`` and the key. A binding store is looked up (and, on request,
    written) under this string. It names the Ed25519 key, not ``agent_id``: this
    library does not bind an ``agent_id`` to a key.

    Raises ``ValueError`` if ``pubkey`` is not 64 hex characters.
    """
    if not isinstance(pubkey, str) or len(pubkey) != 64:
        raise ValueError("pubkey must be 64 hex characters: a raw Ed25519 public key")
    raw = bytes.fromhex(pubkey)
    if len(raw) != 32:  # bytes.fromhex skips whitespace
        raise ValueError("pubkey must be 64 hex characters: a raw Ed25519 public key")
    return "did:key:z" + _base58btc(_ED25519_MULTICODEC + raw)


def _check_without_implementation(
    present: bool, *, required: bool, binding_store: BindingStore | None, subject: str
) -> PQCheck:
    """The verdict of a verifier that has no profile implementation (``SPEC.md``
    §7.5). Nothing in the container is examined.

    A binding store is still honoured as far as it can be: a pin is a commitment
    that a signature from the pinned key verifies, and that cannot be established
    here, so an envelope from a pinned signer is rejected under ``auto`` too. The
    alternative, accepting it as "not checked", would let a missing dependency
    silently undo the pin.
    """
    status, reason = PQ_NOT_CHECKED, "backend-unavailable" if present else "no-container"
    detail = (
        f"the post-quantum container was not checked; {_INSTALL_HINT}"
        if present
        else "the envelope carries no post-quantum container"
    )
    if binding_store is None:
        return PQCheck(not required, present, status, reason, detail)
    pinned = binding_store.get(subject) is not None
    if pinned:
        detail = (
            f"{subject} has a pinned post-quantum key, so a verified signature from "
            f"that key is required; {detail}"
        )
    return PQCheck(
        not required and not pinned, present, status, reason, detail, pin_required=pinned
    )


def find_container(envelope: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of ``envelope``.

    ``present`` is true when ``action.params`` is an object that has the
    :data:`PQ_PARAMS_KEY` member, whatever its value. Never raises.
    """
    if not isinstance(envelope, dict):
        return False, None
    action = envelope.get("action")
    if not isinstance(action, dict):
        return False, None
    params = action.get("params")
    if not isinstance(params, dict) or PQ_PARAMS_KEY not in params:
        return False, None
    return True, params[PQ_PARAMS_KEY]


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    include_pub: bool,
) -> dict[str, Any]:
    """Build the signed container for an envelope.

    ``canonical_for(container)`` returns the envelope's canonical bytes with
    ``container`` embedded and without the Ed25519 ``sig``. It is called once,
    with the container whose entries have no ``sig`` yet.
    """
    try:
        from sm_signing import complete_container, prepare_container
    except ImportError as exc:
        raise PQUnavailableError(
            f"issuing a hybrid envelope needs the hybrid profile implementation; {_INSTALL_HINT}"
        ) from exc
    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for an envelope that carries ``container``."""
    try:
        from sm_signing import hybrid_signing_input, strip_signatures
    except ImportError as exc:
        raise PQUnavailableError(
            f"computing the post-quantum signing input needs the hybrid profile "
            f"implementation; {_INSTALL_HINT}"
        ) from exc
    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for an envelope whose
    Ed25519 signature has already verified.

    ``subject`` is :func:`pq_subject` of the envelope's ``pubkey``: the Ed25519
    key that verified the signature, as a ``did:key``. It is what a pin in
    ``binding_store`` is looked up (and, with ``pin_new``, recorded) under.

    ``trust_inline_pub`` lets a key that only the envelope's own ``pub`` vouches
    for satisfy ``pq-required``. ``pin_new`` lets an accepted envelope whose every
    entry verified pin its key for a signer that has no pin yet; verification
    never writes to the store otherwise.

    Never raises for a bad envelope, nor for a resolver that raises. An exception
    raised by ``binding_store`` itself propagates: it says the store is
    unavailable, which is not a property of the envelope. With the ``pq`` extra
    missing, a container is not examined at all: ``auto`` accepts on the Ed25519
    signature and says so (``not-checked`` / ``backend-unavailable``) unless the
    signer is pinned; ``pq-required`` rejects.
    """
    if policy == "classical":
        return PQCheck(
            True,
            present,
            PQ_NOT_CHECKED,
            "policy-classical",
            "policy 'classical' ignores the post-quantum container",
        )
    required = policy == "pq-required"
    if not present and binding_store is None:
        # Nothing to check and no pin to consult: the profile implementation is
        # not needed, and not imported.
        return PQCheck(
            not required,
            False,
            PQ_NOT_CHECKED,
            "no-container",
            "the envelope carries no post-quantum container",
        )
    verify_hybrid = _load_verify_hybrid()
    if verify_hybrid is None:
        return _check_without_implementation(
            present, required=required, binding_store=binding_store, subject=subject
        )
    if present and container is None:
        return PQCheck(
            False, True, PQ_FAILED, "malformed-container", "container must be a JSON object"
        )
    try:
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=resolver,
            binding_store=binding_store,
            subject=subject if binding_store is not None else None,
            trust_inline_pub=trust_inline_pub,
            pin_new=pin_new,
        )
    except RecursionError:
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "malformed-container",
            "container is nested too deeply to process",
        )
    return PQCheck(
        bool(result.accepted),
        present,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )
