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
the entry's own ``pub``, or the key recorded in the signer's pin. Only a key the
verifier trusts (resolver or pin) makes a signature *verified*: one that verifies
under nothing but the envelope's own ``pub`` is reported as ``not-checked`` /
``key-untrusted`` under every policy, because whoever can forge the Ed25519
signature can put a key of their own in ``pub``. ``pq-required`` rejects it;
``auto`` accepts the envelope on its Ed25519 signature.

A trusted key is trusted **for one signer**. The resolver is asked
``(issuer, alg, kid)``, where ``issuer`` is :func:`pq_subject` of the envelope's
``pubkey``: the Ed25519 key that signed it, as a ``did:key``. A key the verifier
holds for another signer is not a key for this one.

Trust on first use (``pq_trust_inline_pub=True``) applies only to a signer the
verifier has no record of: no key in its resolver and no pin. For a signer the
resolver holds keys for (it raises :class:`PQKeyNotEnrolledError` for any other
``kid``) or one with a pin, a key only the envelope carries is never trusted and
never pinned, whatever the switch says. Because a resolver that merely returns
``None`` cannot say "enrolled", the switch is accepted together with a resolver
only when the resolver is marked issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`), as
:func:`pq_issuer_key_resolver` marks the one it builds; otherwise the call raises
``ValueError``.
"""

from __future__ import annotations

import hashlib
import importlib
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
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

#: ``resolver(issuer, alg, kid) -> bytes | None``: the raw ML-DSA public key the
#: verifier trusts **for that issuer**, or ``None`` when it holds none.
#:
#: ``issuer`` is :func:`pq_subject` of the envelope's ``pubkey``: the Ed25519
#: ``did:key`` that signed the envelope being checked. ``alg`` and ``kid`` are
#: those of the container entry, as plain strings. A key is trusted only for the
#: issuer it was registered for: a resolver must never answer for one issuer with
#: a key it holds for another, or any signer whose key the verifier holds could
#: sign as any other.
#:
#: It is asked for every container entry, with or without ``pub``, and a key it
#: returns is the key that is used: it is checked against ``kid``, and an entry
#: whose ``pub`` is a different key fails (``key-conflict``). When it returns
#: ``None``, the envelope's own ``pub`` is not trusted in its place
#: (``key-untrusted``). Two exceptions let it say more than ``None``:
#:
#: * :class:`PQKeyIssuerError`: it holds the key, but for another signer. The
#:   envelope is rejected (``resolver-error``) under ``auto`` as well as
#:   ``pq-required``.
#: * :class:`PQKeyNotEnrolledError`: it holds keys for this signer, and ``kid`` is
#:   none of them. Treated as ``None``, except that trust on first use
#:   (``pq_trust_inline_pub``) then does not apply to this signer: a key the
#:   envelope carries never overrides a signer the resolver knows. A resolver that
#:   holds keys per signer MUST raise it, or trust on first use cannot tell an
#:   enrolled signer from an unknown one.
#:
#: If it raises anything else, or returns anything but key bytes or ``None``, the
#: envelope is rejected (``resolver-error``). :func:`pq_issuer_key_resolver` builds
#: one that follows this whole contract from a map of signer to keys, and knows
#: every key of a signer that issues with several ML-DSA keys (``issue_envelope``
#: accepts several ``pq_signer``).
#:
#: ``pq_trust_inline_pub=True`` together with a resolver is accepted only when the
#: resolver carries the attribute named by :data:`PQ_ISSUER_AWARE_MARKER` set to
#: ``True``: a promise that it never answers ``None`` for a signer it holds keys
#: for (it raises :class:`PQKeyNotEnrolledError` instead).
#: :func:`pq_issuer_key_resolver` sets it; a hand-written resolver that keeps the
#: promise may set it too. Without it the call raises ``ValueError``.
PQKeyResolver = Callable[[str, str, str], bytes | None]

#: The attribute that marks a key resolver as issuer-aware (see :data:`PQKeyResolver`).
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"

#: Bounds on the map :func:`pq_issuer_key_resolver` accepts.
MAX_TRUSTED_ISSUERS = 4096
MAX_KEYS_PER_ISSUER = 16
#: Longest multibase public key accepted (the profile's own bound).
MAX_PUB_CHARS = 4096
#: Longest text taken as a ``did:key`` before it is decoded. An Ed25519 ``did:key``
#: in its one spelling is 56 characters.
MAX_DID_KEY_CHARS = 64

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-aae[pq]'"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_MULTICODEC = b"\xed\x01"  # varint(0xed), the ed25519-pub multicodec


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


class PQKeyIssuerError(LookupError):
    """Raised by :func:`pq_issuer_key_resolver` for a key the verifier trusts, but only
    for another signer. The profile turns it into a rejection (``resolver-error``)."""


class PQKeyNotEnrolledError(LookupError):
    """Raised by a key resolver: it holds ML-DSA keys for this signer, and the key
    named by ``kid`` is not one of them.

    It is "no key" for this entry, as ``None`` is, with one difference: the signer is
    enrolled, so a key that only the envelope's own ``pub`` vouches for is never
    trusted for it, even with ``pq_trust_inline_pub=True``. Trust on first use
    applies only to a signer the verifier has no record of. Under ``auto`` such an
    entry is ``not-checked`` / ``key-untrusted``, under ``pq-required`` the envelope
    is rejected, and ``pq_pin_new`` never pins the key the envelope carries. Not a
    subclass of :class:`PQKeyIssuerError`, nor the reverse.
    """


def is_issuer_aware(resolver: object) -> bool:
    """Whether ``resolver`` is marked issuer-aware: its :data:`PQ_ISSUER_AWARE_MARKER`
    attribute is ``True`` (not merely truthy). Such a resolver promises to raise
    :class:`PQKeyNotEnrolledError` for an unknown ``kid`` of a signer it holds keys
    for, which is what lets ``pq_trust_inline_pub`` tell an enrolled signer from an
    unknown one."""
    try:
        return getattr(resolver, PQ_ISSUER_AWARE_MARKER, False) is True
    except Exception:  # a resolver whose attribute lookup fails is simply not marked
        return False


def require_issuer_aware(trust_inline_pub: Any, resolver: Any) -> None:
    """Raise ``ValueError`` when trust on first use is asked for together with a
    resolver that is not marked issuer-aware (:func:`is_issuer_aware`).

    Any truthy ``trust_inline_pub`` counts as asking for it, so a non-``bool``
    switch that reaches a lower layer cannot slip past this guard. With no
    resolver the switch is pure trust on first use and is not refused here."""
    if trust_inline_pub and resolver is not None and not is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a pq_key_resolver needs an issuer-aware "
            "resolver: build it with pq_issuer_key_resolver(...), or set "
            f"{PQ_ISSUER_AWARE_MARKER} = True on a resolver that raises "
            "PQKeyNotEnrolledError for an unknown kid of a signer it holds keys for"
        )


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
    """Whether the ``pq`` extra is installed: ``sm-signing``'s hybrid profile and a
    cryptography release that has the ML-DSA module.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    build of the cryptography library with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.

    An installed ``sm-signing`` older than the version the extra requires does not
    count: it does not apply the key-trust rules this module relies on.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``sm-signing`` is a core dependency, so its import alone does not show the
    extra. What the extra adds is a cryptography release with the ML-DSA module
    (48 or later), so that module is imported first.

    ``KeySource`` is imported with it on purpose. It exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input; an older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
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


def _base58btc_decode(text: str) -> bytes | None:
    """The bytes ``text`` encodes in base58btc, or ``None`` for a character outside
    the alphabet. The caller bounds the length first."""
    number = 0
    for char in text:
        digit = _B58_ALPHABET.find(char)
        if digit < 0:
            return None
        number = number * 58 + digit
    leading_zeros = len(text) - len(text.lstrip(_B58_ALPHABET[0]))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading_zeros + body


def _canonical_subject(subject: object) -> bool:
    """Whether ``subject`` is an Ed25519 ``did:key`` in its one canonical spelling,
    as :func:`pq_subject` writes it. The text is bounded before it is decoded."""
    if not isinstance(subject, str) or len(subject) > MAX_DID_KEY_CHARS:
        return False
    if not subject.startswith("did:key:z"):
        return False
    raw = _base58btc_decode(subject[len("did:key:z") :])
    if raw is None or len(raw) != 34 or not raw.startswith(_ED25519_MULTICODEC):
        return False
    return "did:key:z" + _base58btc(raw) == subject


def pq_issuer_key_resolver(trusted: Mapping[str, Iterable[str]]) -> PQKeyResolver:
    """A :data:`PQKeyResolver` over ``trusted``: for each signer (:func:`pq_subject`
    of an envelope's ``pubkey``, the canonical Ed25519 ``did:key``), the ML-DSA
    public keys the verifier trusts **for that signer**, each as a container's
    ``pub`` member is written: multibase (base58btc, leading ``z``) of
    ``multicodec || raw public key``. List every key a signer issues with.

    The resolver returns a key only for the signer it is listed under. Asked about a
    key that is listed, but only under other signers, it raises
    :class:`PQKeyIssuerError`, so the envelope is rejected (``resolver-error``) under
    ``auto`` as well as ``pq-required``. Asked about a signer it holds keys for,
    under a ``kid`` that is none of them, it raises :class:`PQKeyNotEnrolledError`,
    so ``pq_trust_inline_pub`` cannot put a key the envelope carries in place of
    that signer's enrolled keys. Asked about a signer it holds no key for, it
    returns ``None``. The resolver it returns is marked issuer-aware
    (:data:`PQ_ISSUER_AWARE_MARKER`), so ``pq_trust_inline_pub=True`` may be combined
    with it.

    Raises ``ValueError`` / ``TypeError`` for a map that is not of this shape (a
    signer that is not a canonical Ed25519 ``did:key``, a key that is not a
    multibase ML-DSA public key, more than :data:`MAX_TRUSTED_ISSUERS` signers or
    :data:`MAX_KEYS_PER_ISSUER` keys for one), and :class:`PQUnavailableError`
    without the ``pq`` extra.
    """
    try:
        from sm_signing import SigningError, multikey_decode
    except ImportError as exc:
        raise PQUnavailableError(
            f"a resolver over ML-DSA public keys needs the hybrid profile implementation; "
            f"{_INSTALL_HINT}"
        ) from exc
    if not isinstance(trusted, Mapping):
        raise TypeError("trusted keys must be a mapping: signer did:key -> list of public keys")
    if len(trusted) > MAX_TRUSTED_ISSUERS:
        raise ValueError(f"more than {MAX_TRUSTED_ISSUERS} signers")
    by_issuer: dict[tuple[str, str, str], bytes] = {}
    known: set[tuple[str, str]] = set()
    enrolled: set[str] = set()
    for issuer, keys in trusted.items():
        if not _canonical_subject(issuer):
            raise ValueError("a signer is not a canonical Ed25519 did:key")
        if isinstance(keys, str | bytes) or not isinstance(keys, Iterable):
            raise TypeError(f"the keys of {issuer} must be a list of multibase public keys")
        listed = list(keys)
        if len(listed) > MAX_KEYS_PER_ISSUER:
            raise ValueError(f"more than {MAX_KEYS_PER_ISSUER} keys for {issuer}")
        for encoded in listed:
            if not isinstance(encoded, str) or len(encoded) > MAX_PUB_CHARS:
                raise ValueError(f"a key of {issuer} is not a multibase ML-DSA public key")
            try:
                alg, raw = multikey_decode(encoded, max_len=MAX_PUB_CHARS)
            except (ValueError, SigningError) as exc:
                raise ValueError(
                    f"a key of {issuer} is not a multibase ML-DSA public key: {exc}"
                ) from exc
            if not alg.is_post_quantum:
                raise ValueError(f"a key of {issuer} is an {alg} key, not an ML-DSA public key")
            kid = "sha256:" + hashlib.sha256(raw).hexdigest()
            by_issuer[(issuer, str(alg), kid)] = raw
            known.add((str(alg), kid))
            enrolled.add(issuer)

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        found = by_issuer.get((issuer, str(alg), kid))
        if found is not None:
            return found
        if (str(alg), kid) in known:
            raise PQKeyIssuerError(f"key {kid} is trusted for another signer, not for {issuer}")
        if issuer in enrolled:
            raise PQKeyNotEnrolledError(f"key {kid} is not one of the keys trusted for {issuer}")
        return None

    # It raises PQKeyNotEnrolledError as the contract asks, so trust on first use may
    # be combined with it.
    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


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

    ``resolver`` is the verifier's ``(issuer, alg, kid)`` resolver. It is never
    handed to the profile implementation as it is: a closure over ``subject`` is,
    so a key can only be found under the signer of this envelope.

    A signature that verifies only under the envelope's own ``pub`` is reported
    as ``not-checked`` / ``key-untrusted`` (key source ``inline``) whatever the
    policy, the resolver and ``trust_inline_pub``. ``trust_inline_pub`` changes
    the decision, never that report: such a key then satisfies ``pq-required``,
    and ``pin_new`` may pin it (trust on first use). Without it, ``pin_new`` pins
    only a key the verifier vouches for (``resolver`` or ``pinned``).

    ``trust_inline_pub`` applies only to a signer the verifier has no record of.
    For a signer the resolver holds keys for (it raised
    :class:`PQKeyNotEnrolledError`), a key the envelope carries is treated exactly
    as without the switch: ``key-untrusted``, rejected under ``pq-required``,
    never pinned. For a pinned signer the profile implementation already refuses
    any key but the pinned one (``binding-mismatch``).

    ``pin_new`` lets an accepted envelope whose every entry verified pin its key
    for a signer that has no pin yet; verification never writes to the store
    otherwise. The pin is written as the last act, after the envelope is
    accepted.

    Never raises for a bad envelope, nor for a resolver that raises. An exception
    raised by ``binding_store`` itself propagates: it says the store is
    unavailable, which is not a property of the envelope. With the ``pq`` extra
    missing, a container is not examined at all: ``auto`` accepts on the Ed25519
    signature and says so (``not-checked`` / ``backend-unavailable``) unless the
    signer is pinned; ``pq-required`` rejects.

    Raises ``ValueError`` when ``trust_inline_pub`` is truthy and ``resolver`` is
    not marked issuer-aware (:func:`require_issuer_aware`), under every policy and
    before anything is examined, as :func:`verify_envelope` does.
    """
    require_issuer_aware(trust_inline_pub, resolver)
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
    # SPEC §3.1 decides integer or float by how a number is written, so a container
    # whose ``v`` is written ``1.0`` is not version 1 here, whatever the hybrid
    # profile library makes of it.
    if present and isinstance(container, Mapping):
        version = container.get("v")
        if type(version) is not int or version != 1:
            return PQCheck(
                False, True, PQ_FAILED, "malformed-container", "container 'v' must be the integer 1"
            )
    # Pins are always staged, so a pin resting on a key only the envelope carries
    # can be withdrawn before it is written. The post-quantum check is the last
    # check of a verification, so the stage is committed here, once accepted.
    stage: DeferredPins | None = None
    if pin_new and binding_store is not None:
        stage = DeferredPins(binding_store)
    enrolled: set[tuple[str, str]] = set()
    try:
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=resolver_for_issuer(resolver, subject, enrolled),
            binding_store=stage if stage is not None else binding_store,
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
    checked = PQCheck(
        bool(result.accepted),
        present,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )
    # Trust on first use is for a signer the verifier has no record of. When the
    # resolver said it holds keys for this signer, a key the envelope carries is
    # treated as without the switch.
    checked = _distrust_inline(
        checked,
        result.entries,
        policy=policy,
        resolver=resolver,
        stage=stage,
        subject=subject,
        trust_inline_pub=trust_inline_pub and not enrolled,
        enrolled=bool(enrolled),
    )
    if stage is None:
        return checked
    if not checked.accepted:
        stage.discard()
        return checked
    conflict = stage.commit()
    if conflict is None:
        return checked
    return PQCheck(False, present, PQ_FAILED, "binding-mismatch", conflict, pin_required=True)


def resolver_for_issuer(
    resolver: PQKeyResolver | None,
    issuer: str,
    enrolled: set[tuple[str, str]] | None = None,
) -> Callable[[Any, str], bytes | None] | None:
    """The verifier's resolver, narrowed to one issuer.

    The profile implementation asks ``(alg, kid)``. What it is given is a closure
    over the ``issuer`` of the envelope being checked, so the verifier's resolver
    always answers the question "is this the key of *this* signer". A
    :class:`PQKeyNotEnrolledError` is answered with ``None`` (no key for this entry)
    and noted in ``enrolled``: the signer is known, so trust on first use does not
    apply to it.
    """
    if resolver is None:
        return None

    def resolve(alg: Any, kid: str) -> bytes | None:
        try:
            return resolver(issuer, str(alg), kid)
        except PQKeyNotEnrolledError:
            if enrolled is not None:
                enrolled.add((str(alg), kid))
            return None

    return resolve


class DeferredPins:
    """A binding store that reads ``store`` and holds back what would be pinned.

    The profile implementation is given this object instead of the verifier's
    store: :meth:`get` reads the real store, :meth:`pin` only records the
    request, and :meth:`commit` writes it once the envelope is accepted and the
    pin is known not to rest on a key only the envelope carries. A rejected
    envelope leaves the real store untouched.
    """

    def __init__(self, store: BindingStore) -> None:
        self._store = store
        self._pending: dict[str, Any] = {}

    def get(self, subject: str) -> Any:
        return self._store.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        # Only the profile implementation calls this, so it is importable here.
        from sm_signing import BindingConflict, PinnedBinding

        held = self._pending.get(subject)
        if held is not None:
            if (held.alg, held.kid) == (alg, kid):
                return held
            raise BindingConflict(
                f"{subject} is already being pinned to {held.alg} {held.kid}; refusing {alg} {kid}"
            )
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=time.time(), pub=pub)
        self._pending[subject] = binding
        return binding

    def unstage(self, subject: str) -> bool:
        """Drop the pin held for ``subject``, if any. Returns whether there was one."""
        return self._pending.pop(subject, None) is not None

    def discard(self) -> None:
        """Drop every held pin without writing it."""
        self._pending = {}

    def commit(self) -> str | None:
        """Write the held pins to the real store. Returns ``None``, or one
        sentence saying why a pin could not be written: the subject was pinned to
        another key in the meantime. The caller then rejects the envelope."""
        if not self._pending:
            return None
        from sm_signing import BindingConflict

        pending, self._pending = self._pending, {}
        for subject, held in pending.items():
            try:
                written = self._store.pin(subject, held.alg, held.kid, pub=held.pub)
            except BindingConflict as exc:
                return str(exc)
            if (written.alg, written.kid) != (held.alg, held.kid):
                return (
                    f"{subject} is pinned to {written.alg} {written.kid}; "
                    f"refusing {held.alg} {held.kid}"
                )
        return None


class StagedPins(DeferredPins):
    """:class:`DeferredPins` whose :meth:`get` answers with a held pin first.

    Used by :func:`sm_aae.order_chain` to verify a whole chain as it would be
    verified once the pins it stages are written, before writing any of them.
    """

    def get(self, subject: str) -> Any:
        held = self._pending.get(subject)
        return held if held is not None else self._store.get(subject)

    @property
    def pending(self) -> bool:
        """Whether a pin is held and not yet written."""
        return bool(self._pending)


def _distrust_inline(
    checked: PQCheck,
    entries: Sequence[Any],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    stage: DeferredPins | None,
    subject: str,
    trust_inline_pub: bool,
    enrolled: bool = False,
) -> PQCheck:
    """The rule for a key only the envelope carries (key source ``inline``).

    1. Such a key is never *reported* as verified, under any policy, with or
       without a resolver and with or without ``trust_inline_pub``: whoever can
       forge the Ed25519 signature can put an ML-DSA key of their own in ``pub``
       and sign with it. Unless another entry verified under a key the verifier
       vouches for (resolver or pin), the result is ``not-checked`` /
       ``key-untrusted`` with key source ``inline``, and ``pq_verified`` is
       ``None``.
    2. The decision is unchanged by the report. Without ``trust_inline_pub``,
       ``auto`` accepts on the Ed25519 signature (unless the signer is pinned)
       and ``pq-required`` rejects, as the profile implementation already
       decides. With it (trust on first use), the envelope is accepted as before.
    3. Without ``trust_inline_pub``, a pin staged on the strength of such an
       entry is withdrawn: a pin is written only when every entry verified under
       a key the verifier vouches for. Otherwise whoever holds the Ed25519 key
       could pin an ML-DSA key of their own and lock the real signer out.

    ``trust_inline_pub`` is passed here as ``False`` when the resolver holds keys
    for this signer (``enrolled``), even if the verifier set the switch: the
    profile implementation was told to trust such a key and has accepted it under
    ``pq-required`` too, so that decision is withdrawn here.
    """
    inline_only = [
        e
        for e in entries
        if str(e.status) == PQ_VERIFIED
        and e.key_source is not None
        and str(e.key_source) == PQ_KEY_INLINE
    ]
    if not inline_only:
        return checked
    if checked.status == PQ_VERIFIED:
        trusted = [
            e
            for e in entries
            if str(e.status) == PQ_VERIFIED
            and e.key_source is not None
            and str(e.key_source) != PQ_KEY_INLINE
        ]
        if trusted:
            checked = replace(
                checked,
                key_source=str(trusted[0].key_source),
                detail=f"accepted: {trusted[0].detail}",
            )
        else:
            accepted = checked.accepted and (
                trust_inline_pub or (not checked.pin_required and policy != "pq-required")
            )
            checked = replace(
                checked,
                accepted=accepted,
                status=PQ_NOT_CHECKED,
                reason="key-untrusted",
                detail=_inline_detail(resolver is not None, trust_inline_pub, enrolled, accepted),
                key_source=PQ_KEY_INLINE,
            )
    if not trust_inline_pub and stage is not None and stage.unstage(subject):
        why = (
            "the key resolver holds other keys for this signer"
            if enrolled
            else "pq_trust_inline_pub=True pins it on first use"
        )
        checked = replace(
            checked,
            detail=(
                f"{checked.detail}; no pin was written: only the envelope's own 'pub' "
                f"vouches for its key ({why})"
            ),
        )
    return checked


def _inline_detail(
    has_resolver: bool, trust_inline_pub: bool, enrolled: bool = False, accepted: bool = True
) -> str:
    """One sentence for an envelope whose ML-DSA signature verifies only under
    its own ``pub``."""
    if enrolled:
        nobody = (
            "the key resolver holds other keys for this signer, so pq_trust_inline_pub "
            "does not apply"
        )
    elif has_resolver:
        nobody = "the key resolver holds no key for this signer and kid"
    else:
        nobody = "no key resolver or pin vouches for that key"
    head = "the ML-DSA signature verifies only under the envelope's own 'pub', and " + nobody
    if trust_inline_pub:
        return (
            f"accepted by trust on first use (pq_trust_inline_pub=True): {head}; the "
            "post-quantum signature is reported as not trusted"
        )
    if not accepted:
        return f"rejected: {head}, so the post-quantum signature is not trusted"
    return (
        f"{head}, so the post-quantum signature is not trusted; the envelope rests on "
        "its Ed25519 signature only"
    )
