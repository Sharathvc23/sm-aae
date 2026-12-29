# SPDX-License-Identifier: MIT
"""Signed pre-action authorization envelopes forming a per-agent hash chain.

An *envelope* is a small signed JSON object issued **before** an action
executes: who asked to do what, which policy entry decided, and what the
decision was. Refusals are first-class — a denied request yields a signed
envelope exactly like a grant, so "we said no" is provable later, not merely
an absence of evidence.

An envelope has exactly eight fields:

- ``agent_id`` — whatever identity string the caller's system yields.
- ``action`` — ``{"verb": str, "resource": str, "params": dict}``.
- ``policy_id`` — the policy entry that produced the outcome.
- ``outcome`` — ``"authorized"`` | ``"denied"`` | ``"conditional"``.
- ``prev_hash`` — hex SHA-256 of the same agent's previous envelope (``None``
  for the first): deleting or reordering history breaks the chain.
- ``issued_at`` — RFC 3339 timestamp, **always caller-supplied**; validated
  here, never generated.
- ``sig`` — hex Ed25519 signature over the canonical form minus ``sig``.
- ``pubkey`` — hex of the issuer's raw 32-byte Ed25519 public key.

Determinism: sorted-key compact JSON canonicalization, deterministic Ed25519
(RFC 8032), caller-supplied time — identical inputs give byte-identical
envelopes. Hostile input never raises out of the verifiers.

An envelope MAY also carry post-quantum (ML-DSA, FIPS 204) signatures next to
its Ed25519 signature (``SPEC.md`` §7). They live in one reserved member of
``action.params``, so the envelope keeps exactly these eight fields. They are
optional on both sides: ``issue_envelope(..., pq_signer=...)`` adds them, and the
``pq_policy`` argument of the verify functions decides what a verifier requires
of them. See :mod:`sm_aae.pq`. Such an envelope is not byte-reproducible: ML-DSA
signing is randomized.

Example::

    env = issue_envelope(sk_hex, agent_id="a1", verb="read", resource="doc/1",
                         params={}, policy_id="rule:0", outcome="authorized",
                         prev_hash=None, issued_at="2026-01-01T00:00:00+00:00")
    assert verify_envelope(env)
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sm_aae import pq as _pq
from sm_aae.evidence import EVIDENCE_PARAMS_KEY, EvidenceRef
from sm_aae.pq import PQ_PARAMS_KEY, PQKeyResolver

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

Envelope = dict[str, Any]
"""An authorization envelope document (plain dict; see the module docstring)."""

OUTCOMES: frozenset[str] = frozenset({"authorized", "denied", "conditional"})
"""The closed set of permitted ``outcome`` values."""

_FIELDS = frozenset(
    {"agent_id", "action", "policy_id", "outcome", "prev_hash", "issued_at", "sig", "pubkey"}
)
_ACTION_FIELDS = frozenset({"verb", "resource", "params"})

#: RFC 3339 §5.6 ``date-time``: full date, ``T``, full time with an optional
#: fraction, then ``Z`` or a numeric offset. ``T`` and ``Z`` may be lower case
#: (RFC 3339 §5.6, note). ASCII digits only. The hour (00-23) and the offset's
#: range (hours 00-23, minutes 00-59) are checked here, because
#: ``datetime.fromisoformat`` accepts offset minutes 60-99 (``+05:60``) and, from
#: Python 3.14, reads ``24:00:00`` as the next midnight.
_RFC3339 = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt](?:[01][0-9]|2[0-3]):[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)

_ED25519_P = 2**255 - 19

#: The seven y-coordinate encodings (sign bit cleared) of the eight edwards25519
#: points of order 1, 2, 4 or 8, including the non-canonical spellings ``p`` and
#: ``p + 1``. With the sign bit set or clear they are the 14 encodings of a
#: small-order point. No private key exists for such a point, and one signature
#: made without any secret verifies every message under it.
_ED25519_SMALL_ORDER_Y: frozenset[bytes] = frozenset(
    bytes.fromhex(encoded)
    for encoded in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def ed25519_key_problem(public_key: bytes) -> str | None:
    """Why ``public_key`` cannot name a signer, or ``None`` when it can.

    ``"length"`` for anything but 32 bytes, ``"small-order"`` for one of the 14
    encodings of a point of order 1, 2, 4 or 8, and ``"non-canonical"`` for a
    y-coordinate that is not reduced modulo p (y >= p). A verifier refuses an
    envelope whose ``pubkey`` is such a key (``SPEC.md`` §3.2): under a
    small-order key a constant signature verifies every envelope, and a
    non-canonical key is a second spelling of another key. Never raises.

    Example::

        assert ed25519_key_problem(bytes.fromhex(env["pubkey"])) is None
    """
    if not isinstance(public_key, bytes | bytearray) or len(public_key) != 32:
        return "length"
    masked = bytes(public_key[:31]) + bytes([public_key[31] & 0x7F])
    if masked in _ED25519_SMALL_ORDER_Y:
        return "small-order"
    if int.from_bytes(masked, "little") >= _ED25519_P:
        return "non-canonical"
    return None


def is_rfc3339(value: object) -> bool:
    """Whether ``value`` is an RFC 3339 §5.6 ``date-time`` with a valid calendar date,
    time and offset. A leap second (``:60``) is refused: it cannot be checked
    without a table of leap seconds. Never raises.

    ``datetime.fromisoformat`` alone is not this test: it also accepts ISO 8601
    forms RFC 3339 excludes (a bare date, week dates, the basic format, a space
    for ``T``), and what it accepts differs between Python versions.

    Example::

        assert is_rfc3339("2026-01-01T00:00:00+00:00")
    """
    if not isinstance(value, str) or _RFC3339.fullmatch(value) is None:
        return False
    try:
        datetime.fromisoformat(value.upper())
    except ValueError:
        return False
    return True


def _is_hex(value: object, length: int) -> bool:
    """Return whether *value* is a hex string of exactly *length* characters."""
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def canonical_bytes(envelope: Envelope) -> bytes:
    """Canonical signing bytes: sorted-key compact JSON of the envelope minus ``sig``.

    Example::

        payload = canonical_bytes(env)
    """
    body = {k: v for k, v in envelope.items() if k != "sig"}
    # allow_nan=False: NaN and the infinities are not JSON (SPEC.md §3.1); a
    # value outside JSON raises ValueError instead of being signed.
    return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def envelope_hash(envelope: Envelope) -> str:
    """Hex SHA-256 of the full canonical envelope **including** ``sig``.

    This is the value a successor's ``prev_hash`` points at. Including the
    signature means the chain commits to the signed artifact itself, not just
    its content — swapping a signature breaks every later link.

    Example::

        h = envelope_hash(env)
    """
    body = json.dumps(envelope, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _with_container(envelope: Envelope, container: dict[str, Any]) -> Envelope:
    """A copy of ``envelope`` whose hybrid container is ``container``.

    Only ``action`` and ``action.params`` are copied; ``envelope`` is not changed.
    """
    body = dict(envelope)
    action = dict(envelope["action"])
    action["params"] = {**action["params"], PQ_PARAMS_KEY: container}
    body["action"] = action
    return body


def _canonical_for(envelope: Envelope) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the canonical bytes of ``envelope`` (no ``sig``)
    with ``container`` in place of the one it carries. This is the ``C`` of the
    post-quantum signing input."""

    def canonical_for(container: dict[str, Any]) -> bytes:
        return canonical_bytes(_with_container(envelope, container))

    return canonical_for


def pq_signing_input(envelope: Envelope) -> bytes:
    """The exact bytes an ML-DSA key signs for a hybrid envelope (``SPEC.md``
    §7.3): the profile identifier, one zero byte, then the envelope's canonical
    bytes computed with every container entry's ``sig`` absent.

    Raises ``ValueError`` if ``envelope`` carries no well-formed container, and
    :class:`sm_aae.PQUnavailableError` without the ``pq`` extra.

    Example::

        message = pq_signing_input(hybrid_env)
    """
    present, container = _pq.find_container(envelope)
    if not present:
        raise ValueError(f"envelope has no {PQ_PARAMS_KEY!r} member in action.params")
    return _pq.signing_input(container, _canonical_for(envelope))


def strip_reserved(params: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    """``params`` without the reserved member, and whether it was there.

    :func:`issue_envelope` refuses ``params`` that contain a reserved member:
    ``"stellarminds.ai.hybrid_signatures"`` (:data:`sm_aae.PQ_PARAMS_KEY`) or
    ``"stellarminds.ai.evidence"`` (:data:`sm_aae.EVIDENCE_PARAMS_KEY`). When
    ``params`` comes from a requester, that refusal is something the requester
    can trigger. A gatekeeper that must still record its decision, a denial in
    particular, passes the requester's ``params`` through this function and
    issues the envelope with the result::

        clean, removed = strip_reserved(request_params)
        env = issue_envelope(sk_hex, agent_id=agent, verb=verb, resource=resource,
                             params=clean, policy_id="rule:7", outcome="denied",
                             prev_hash=prev, issued_at=now)

    ``removed`` says that the requester sent the member. What the gatekeeper does
    with that (log it, or name it in its own ``params`` member) is its choice; the
    envelope is issued either way, so a requester cannot stop its own refusal
    from being recorded.

    The result is a new plain ``dict`` with the same members in the same order,
    minus every key equal to a reserved name; ``params`` is not modified, and
    nested values are not copied. Only the top level is reserved: nested
    occurrences of the name are ordinary data and are kept. Raises ``TypeError``
    if ``params`` is not a mapping.
    """
    if not isinstance(params, Mapping):
        raise TypeError(f"params must be a mapping, got {type(params).__name__}")
    clean: dict[str, Any] = {}
    removed = False
    for key, value in params.items():
        # ``str.__eq__``, not ``==``: a key whose own ``__eq__`` lies about its
        # name must still be removed.
        if isinstance(key, str) and (
            str.__eq__(key, PQ_PARAMS_KEY) is True or str.__eq__(key, EVIDENCE_PARAMS_KEY) is True
        ):
            removed = True
            continue
        clean[key] = value
    return clean, removed


def _has_key(params: dict[Any, Any], name: str) -> bool:
    """Whether ``params`` has a key equal to ``name``, by ``str.__eq__``.

    Not ``name in params``: that looks the key up by its hash, and a ``str``
    subclass can lie about its hash, so a reserved member could slip past the
    refusal and be signed. Same comparison as :func:`strip_reserved`.
    """
    return any(isinstance(key, str) and str.__eq__(key, name) is True for key in params)


def _non_string_key(value: object) -> str | None:
    """The ``repr`` of an object key in ``value`` (searched through dicts, lists
    and tuples, at any depth) that is not a ``str``, or ``None`` when every key is
    a string. Iterative, so deep nesting cannot exhaust the recursion limit."""
    stack: list[object] = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, dict | list | tuple):
            if id(item) in seen:
                continue
            seen.add(id(item))
        if isinstance(item, dict):
            for key, member in item.items():
                if not isinstance(key, str):
                    return repr(key)
                stack.append(member)
        elif isinstance(item, list | tuple):
            stack.extend(item)
    return None


def issue_envelope(
    signing_key: str,
    *,
    agent_id: str,
    verb: str,
    resource: str,
    params: dict[str, Any],
    policy_id: str,
    outcome: str,
    prev_hash: str | None,
    issued_at: str,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
    evidence: EvidenceRef | None = None,
) -> Envelope:
    """Build and sign a complete envelope; the only way envelopes are minted.

    ``signing_key`` is the hex of a 32-byte Ed25519 private key. ``issued_at``
    is validated (RFC 3339 §5.6, :func:`is_rfc3339`) but never
    generated here. Raises ``ValueError`` on an unknown outcome, a bad key,
    a malformed ``prev_hash``, an unparseable timestamp, ``params`` with an
    object key that is not a string (at any depth: JSON keys are strings, and an
    int key would be signed in an order a JSON reader does not reproduce), or
    ``params`` that contains the reserved member ``"stellarminds.ai.hybrid_signatures"``
    (:data:`sm_aae.PQ_PARAMS_KEY`), with or without ``pq_signer``: that name holds
    only the container this function builds. ``params`` often describes what a
    requester asked for: an issuer that copies a requester's ``params`` passes
    them through :func:`sm_aae.strip_reserved` first, so that its decision, a
    denial included, is still issued and recorded.

    ``pq_signer`` makes the envelope a **hybrid** envelope (``SPEC.md`` §7): an
    ML-DSA signer (or several) from the ``pq`` extra signs the envelope as well,
    and the signatures are stored in
    ``action.params["stellarminds.ai.hybrid_signatures"]``. The Ed25519 signature
    is then computed exactly as for any envelope, over a body that includes that
    container, so the envelope still has eight fields and a verifier that does
    not know the container accepts it. ``params`` itself is not modified.
    ``include_pq_pub=False`` leaves the ML-DSA public key out of the container
    (it is 1,952 bytes for ML-DSA-65); a verifier then needs a key resolver.

    ``evidence`` (an :class:`sm_aae.EvidenceRef`) commits the envelope to the
    evidence behind its outcome (``SPEC.md`` §8): it is stored in
    ``action.params["stellarminds.ai.evidence"]`` and covered by every signature.
    ``params`` that already holds that member is refused, with or without
    ``evidence``, as for the post-quantum container.

    Without ``pq_signer`` the envelope is byte-for-byte what 0.1.0 produced for
    the same arguments; 0.1.0 also accepted ``params`` holding the reserved
    member, which is now refused.
    With it, two calls with the same arguments differ, because ML-DSA signing is
    randomized. Raises :class:`sm_aae.PQUnavailableError` if ``pq_signer`` is
    given and the ``pq`` extra is not installed.

    Example::

        env = issue_envelope(sk_hex, agent_id="a1", verb="read", resource="r",
                             params={}, policy_id="default", outcome="denied",
                             prev_hash=None, issued_at="2026-01-01T00:00:00+00:00")
    """
    if outcome not in OUTCOMES:
        msg = f"unknown outcome {outcome!r}; expected one of {sorted(OUTCOMES)}"
        raise ValueError(msg)
    if prev_hash is not None and not _is_hex(prev_hash, 64):
        msg = "prev_hash must be None or a 64-character hex SHA-256"
        raise ValueError(msg)
    if not is_rfc3339(issued_at):
        msg = f"issued_at is not a valid RFC 3339 timestamp: {issued_at!r}"
        raise ValueError(msg)
    if isinstance(params, dict) and type(params) is not dict:
        # A ``dict`` subclass can hide a key from its own ``__iter__`` or
        # ``keys`` while ``json.dumps`` still writes it, so checking the
        # caller's object and signing it could sign a reserved member the checks
        # never saw. Check and sign a plain copy read through ``dict.items``. A
        # plain ``dict`` is used as given, as in earlier releases.
        params = dict(dict.items(params))
    bad_key = _non_string_key(params)
    if bad_key is not None:
        # JSON object keys are strings. ``json.dumps`` would turn an int key into
        # one, but sort it numerically first (``{10: .., 9: ..}``), so the signed
        # bytes are not the §3.1 bytes of the envelope a JSON reader sees, and the
        # envelope stops verifying after a round trip. Mixed key types would raise
        # ``TypeError`` from the sort instead of this ``ValueError``.
        msg = f"params keys must be strings at every level, got {bad_key}"
        raise ValueError(msg)
    if isinstance(params, dict) and _has_key(params, PQ_PARAMS_KEY):
        # The member is reserved for the container this function builds. Caller
        # data under that name would be signed as if it were a container.
        msg = (
            f"params must not contain the reserved member {PQ_PARAMS_KEY!r}; "
            "post-quantum signatures are added with pq_signer"
        )
        raise ValueError(msg)
    if isinstance(params, dict) and _has_key(params, EVIDENCE_PARAMS_KEY):
        msg = (
            f"params must not contain the reserved member {EVIDENCE_PARAMS_KEY!r}; "
            "an evidence reference is added with evidence"
        )
        raise ValueError(msg)
    if pq_signer is not None and not isinstance(params, dict):
        raise ValueError("params must be an object to carry post-quantum signatures")
    if evidence is not None:
        if not isinstance(evidence, EvidenceRef):
            raise TypeError("evidence must be an sm_aae.EvidenceRef")
        if not isinstance(params, dict):
            raise ValueError("params must be an object to carry an evidence reference")
        params = {**params, EVIDENCE_PARAMS_KEY: evidence.to_dict()}
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signing_key))
    envelope: Envelope = {
        "agent_id": agent_id,
        "action": {"verb": verb, "resource": resource, "params": params},
        "policy_id": policy_id,
        "outcome": outcome,
        "prev_hash": prev_hash,
        "issued_at": issued_at,
        "pubkey": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
    }
    if pq_signer is not None:
        # Nested signing (SPEC §7.3): the ML-DSA signature goes first, over the
        # body without ``sig`` and without any entry's ``sig``; the Ed25519
        # signature below then covers the finished container.
        container = _pq.sign_container(
            pq_signer, _canonical_for(envelope), include_pub=include_pq_pub
        )
        envelope = _with_container(envelope, container)
    envelope["sig"] = key.sign(canonical_bytes(envelope)).hex()
    return envelope


def _well_formed(candidate: object) -> Envelope | None:
    """Structural validation: exactly eight fields, right types, closed enums."""
    if not isinstance(candidate, dict):
        return None
    env = cast("dict[str, Any]", candidate)
    if frozenset(env) != _FIELDS:
        return None
    action = env["action"]
    if not isinstance(action, dict) or frozenset(cast("dict[str, Any]", action)) != _ACTION_FIELDS:
        return None
    act = cast("dict[str, Any]", action)
    if (
        not all(isinstance(act[k], str) for k in ("verb", "resource"))
        or not isinstance(act["params"], dict)
        or not isinstance(env["agent_id"], str)
        or not env["agent_id"]
        or not isinstance(env["policy_id"], str)
        or not isinstance(env["outcome"], str)
        or env["outcome"] not in OUTCOMES
        or (env["prev_hash"] is not None and not _is_hex(env["prev_hash"], 64))
        or not is_rfc3339(env["issued_at"])
        or not _is_hex(env["pubkey"], 64)
        or not _is_hex(env["sig"], 128)
    ):
        return None
    return env


@dataclass(frozen=True)
class VerifyResult:
    """The verdict on an envelope, with the two signatures reported separately.

    ``ok`` / ``stage`` / ``detail`` are the verdict. ``stage`` is where
    verification stopped: ``structure``, ``signature`` (Ed25519),
    ``pq_signature`` (the post-quantum container, under the policy) or
    ``accepted``. The remaining fields say what was actually established and
    never change ``ok`` on their own: ``ok=True`` with
    ``pq_status="not-checked"`` means the envelope rests on its Ed25519 signature
    only. Truthiness is ``ok``.
    """

    ok: bool
    stage: str
    detail: str
    #: The Ed25519 signature: ``True`` verified, ``False`` did not, ``None`` not
    #: evaluated (verification stopped at ``structure``).
    classical_ok: bool | None = None
    #: The envelope carries the post-quantum container (``SPEC.md`` §7.2).
    pq_present: bool = False
    #: ``"verified"`` / ``"failed"`` / ``"not-checked"``. Not-checked is not verified.
    pq_status: str = _pq.PQ_NOT_CHECKED
    #: Why ``pq_status`` is what it is (``SPEC.md`` §7.6). Verified:
    #: ``verified``. Not checked: ``policy-classical``, ``no-container``,
    #: ``key-unavailable``, ``key-untrusted`` (the signature verifies, but only
    #: under the envelope's own ``pub``, and the policy needs a key the verifier
    #: trusts), ``backend-unavailable``. Failed: ``malformed-container``,
    #: ``unknown-alg``, ``kid-mismatch``, ``key-conflict`` (``pub`` is not the key
    #: the resolver returned), ``bad-signature``, ``binding-mismatch``,
    #: ``invalid-subject`` (a binding store was given and ``pubkey`` is not a key
    #: that can name a signer), ``resolver-error``, ``canonicalizer-error``.
    #: ``not-evaluated`` when the check did not run.
    pq_reason: str = _pq.PQ_NOT_EVALUATED
    #: One sentence about the post-quantum outcome, for a human.
    pq_detail: str = ""
    #: Where the ML-DSA key behind ``pq_status`` came from: ``"resolver"`` (the
    #: verifier's key resolver), ``"pinned"`` (the key pinned for the signer) or
    #: ``"inline"`` (only the envelope's own ``pub`` vouches for it). ``None``
    #: when no key was used.
    pq_key_source: str | None = None
    #: The binding store held a pin for the signer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well as ``pq-required``.
    pq_pin_required: bool = False

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for (``pq_key_source``
        ``"resolver"`` or ``"pinned"``), ``False`` failed, ``None`` otherwise.

        A signature that verifies only under the envelope's own ``pub`` is never
        ``True``, under any policy and even with ``pq_trust_inline_pub``: it is
        reported as ``pq_status="not-checked"`` / ``pq_reason="key-untrusted"``
        with ``pq_key_source="inline"``, because whoever can forge the Ed25519
        signature can produce one."""
        if self.pq_status == _pq.PQ_VERIFIED and self.pq_key_source in (
            _pq.PQ_KEY_RESOLVER,
            _pq.PQ_KEY_PINNED,
        ):
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None

    def __bool__(self) -> bool:
        """Truthiness is ``ok`` — the decision, not the post-quantum status."""
        return self.ok


def _check_pq_args(
    pq_policy: str,
    pq_key_resolver: PQKeyResolver | None,
    pq_binding_store: BindingStore | None,
    pq_trust_inline_pub: bool,
    pq_pin_new: bool,
) -> None:
    """Reject post-quantum arguments that are programming errors. They raise
    instead of returning a verdict: an unknown policy must not silently select a
    weaker one, and a switch that widens what is trusted or writes a pin must be
    an actual ``bool``, not something truthy. Trust on first use together with a
    resolver that is not marked issuer-aware is refused for the same reason: such
    a resolver cannot say that it holds keys for a signer."""
    _pq.check_policy(pq_policy)
    for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pq_pin_new and pq_binding_store is None:
        # It would otherwise look like enrolment that never happens.
        raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
    if pq_key_resolver is not None:
        shape = "pq_key_resolver must be callable: (issuer, alg, kid) -> public key bytes or None"
        if not callable(pq_key_resolver):
            raise TypeError(shape)
        try:
            inspect.signature(pq_key_resolver).bind("issuer", "alg", "kid")
        except TypeError as exc:
            # A resolver written for (alg, kid) cannot say whose key it returns.
            raise TypeError(f"{shape}; this one cannot be called that way: {exc}") from exc
        except ValueError:
            pass  # no introspectable signature (some builtins): it is called as documented
        _pq.require_issuer_aware(pq_trust_inline_pub, pq_key_resolver)
    if pq_binding_store is not None and not (
        callable(getattr(pq_binding_store, "get", None))
        and callable(getattr(pq_binding_store, "pin", None))
    ):
        raise TypeError(
            "pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)"
        )


def verify_envelope_detailed(
    candidate: object,
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """Verify an envelope and report the Ed25519 and post-quantum outcomes separately.

    The structure (exactly eight fields) and the Ed25519 signature are checked
    as always and must hold under every policy; a failure is reported at stage
    ``structure`` or ``signature``. What a post-quantum container (``SPEC.md``
    §7) adds is decided by ``pq_policy``:

    * ``"classical"``: the container is ignored, and so are the resolver and the
      binding store.
    * ``"auto"`` (default): a container that can be checked (the ``pq`` extra is
      installed and a key is available) must verify. A wrong signature, a ``kid``
      that does not match the key, a malformed container or an unknown ``alg``
      rejects the envelope at stage ``pq_signature``. A container that cannot be
      checked leaves the envelope accepted on its Ed25519 signature, with
      ``pq_status == "not-checked"``. A signature that verifies only under the
      envelope's own ``pub`` does not reject the envelope either, and is
      reported as ``not-checked`` / ``key-untrusted`` with
      ``pq_key_source == "inline"``, with or without a resolver: it is never
      reported as verified.
    * ``"pq-required"``: a container must be present, no entry may fail, and at
      least one entry must verify **under a key the verifier trusts**: one that
      ``pq_key_resolver`` returned, or the one pinned for the signer in
      ``pq_binding_store``. A signature that verifies only under the envelope's
      own ``pub`` does not count (``not-checked`` / ``key-untrusted``): whoever
      can forge the Ed25519 signature can put any key in ``pub``. A missing
      container, a missing key and a missing ``pq`` extra all reject at stage
      ``pq_signature``. With neither a resolver nor a pin, every envelope is
      rejected.

    **Keys.** ``pq_key_resolver(issuer, alg, kid)`` is asked for every entry,
    with or without ``pub``. ``issuer`` is :func:`sm_aae.pq_subject` of this
    envelope's ``pubkey``: a key is trusted only for the signer it was registered
    for, and a key registered for another signer is never used here. A key it
    returns is the one that is used; an entry whose ``pub`` is a different key
    fails (``key-conflict``). Otherwise the key is the entry's ``pub``, or the key
    recorded in the signer's pin. A resolver that raises or returns something
    other than key bytes or ``None`` rejects the envelope (``resolver-error``).
    A resolver that cannot be called with three arguments is refused up front
    (``TypeError``).

    **Binding store.** ``pq_binding_store`` holds one pinned ML-DSA key per
    signer. It is read, never written, unless ``pq_pin_new`` is set. It is
    looked up under :func:`sm_aae.pq_subject` of the envelope's ``pubkey``: the
    Ed25519 key that verified ``sig``, as a ``did:key``. It names the key, not
    ``agent_id``. If the signer has a pin, the pin is a commitment under
    ``"auto"`` as well as ``"pq-required"``: a signature from the pinned key
    must verify. An envelope with no container, or one that cannot be checked,
    is rejected (``pq_pin_required`` is true), and a verified signature from any
    other key is rejected with ``binding-mismatch``. A store without a pin for
    the signer changes nothing. It is not consulted under ``"classical"``.

    ``pq_trust_inline_pub=True`` lets a key from ``pub`` alone satisfy
    ``"pq-required"``. That is trust on first use: it shows that *some* ML-DSA key
    signed the envelope, not that the key is the signer's, and adds nothing
    against a forged Ed25519 signature. It applies only to a signer the verifier
    has no record of: for a signer ``pq_key_resolver`` holds keys for (it raises
    :class:`sm_aae.PQKeyNotEnrolledError` for any other ``kid``, as
    :func:`sm_aae.pq_issuer_key_resolver` does), or one with a pin, a different
    key in ``pub`` is ``key-untrusted`` or ``binding-mismatch`` whatever the switch
    says: rejected under ``"pq-required"``, never pinned. Together with a resolver
    it is accepted only when the resolver is marked issuer-aware
    (``__sm_pq_issuer_aware__ = True``, which :func:`sm_aae.pq_issuer_key_resolver`
    sets); otherwise the call raises ``ValueError``. ``pq_pin_new=True`` pins the signer's key
    when it has no pin yet, the envelope is accepted and every entry verified
    (the strongest suite present), as the last act of the verification. It pins
    only a key the verifier vouches for (``pq_key_resolver`` or an existing pin);
    a key that only the envelope's own ``pub`` vouches for is pinned only when
    ``pq_trust_inline_pub`` is also set. Otherwise whoever holds the Ed25519 key
    could pin an ML-DSA key of their own and lock the real signer out. It needs
    ``pq_binding_store``.

    Never raises for a bad envelope. An unknown ``pq_policy``, a non-``bool``
    switch, a resolver or store of the wrong shape, ``pq_pin_new`` without a
    store and ``pq_trust_inline_pub=True`` with a resolver that is not marked
    issuer-aware are programming errors and raise. An exception raised by the binding
    store itself propagates.

    Example::

        result = verify_envelope_detailed(env, pq_policy="pq-required",
                                          pq_key_resolver=my_keys.key_for)  # (issuer, alg, kid)
        assert result.ok and result.pq_status == "verified"
    """
    _check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    env = _well_formed(candidate)
    if env is None:
        return VerifyResult(
            False,
            "structure",
            "not a well-formed envelope",
            pq_present=_pq.find_container(candidate)[0],
        )
    present, container = _pq.find_container(env)
    problem = ed25519_key_problem(bytes.fromhex(str(env["pubkey"])))
    if problem is not None:
        # A key nobody holds a private key for, or a second spelling of a key:
        # refused before its signature is looked at (SPEC.md §3.2).
        return VerifyResult(
            False,
            "signature",
            f"pubkey cannot name a signer: {problem}",
            classical_ok=False,
            pq_present=present,
        )
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(env["pubkey"])))
        pub.verify(bytes.fromhex(str(env["sig"])), canonical_bytes(env))
    except (InvalidSignature, ValueError, TypeError, RecursionError):
        # TypeError / RecursionError: ``params`` holds something that is not JSON
        # (a set, mixed key types) or is nested too deeply to serialize.
        #
        # The post-quantum check is not run on an envelope whose Ed25519
        # signature failed: it is rejected either way, and nothing may be pinned
        # from it.
        return VerifyResult(
            False,
            "signature",
            "Ed25519 signature does not verify",
            classical_ok=False,
            pq_present=present,
        )
    checked = _pq.check(
        present,
        container,
        _canonical_for(env),
        policy=pq_policy,
        resolver=pq_key_resolver,
        binding_store=pq_binding_store,
        # The Ed25519 signature just verified under the key this did:key names.
        subject=_pq.pq_subject(str(env["pubkey"])),
        trust_inline_pub=pq_trust_inline_pub,
        pin_new=pq_pin_new,
    )
    return VerifyResult(
        checked.accepted,
        "accepted" if checked.accepted else "pq_signature",
        "envelope verifies" if checked.accepted else checked.detail,
        classical_ok=True,
        pq_present=checked.present,
        pq_status=checked.status,
        pq_reason=checked.reason,
        pq_detail=checked.detail,
        pq_key_source=checked.key_source,
        pq_pin_required=checked.pin_required,
    )


def verify_envelope(
    candidate: object,
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> bool:
    """Return whether *candidate* is a well-formed envelope with a valid signature.

    Recomputes the canonical bytes and verifies ``sig`` under the embedded
    ``pubkey``. Any mutation of any field — or any structural defect — yields
    ``False``; hostile input never raises.

    For an envelope that carries post-quantum signatures (``SPEC.md`` §7) the
    ``pq_*`` arguments decide what is required of them; they are those of
    :func:`verify_envelope_detailed`, and this function returns that result's
    ``ok``. With the default ``pq_policy="auto"`` an envelope without a container
    is judged exactly as before. ``True`` does not say that a post-quantum
    signature was verified: use :func:`verify_envelope_detailed` to learn that,
    or pass ``pq_policy="pq-required"`` to require it.

    Example::

        assert verify_envelope(env)
    """
    return verify_envelope_detailed(
        candidate,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    ).ok


def order_chain(
    envelopes: list[Envelope],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> list[Envelope] | None:
    """Order one agent's envelopes into its unique causal chain, or ``None``.

    Accepts envelopes in any order; returns them genesis-first, or ``None``
    unless they form exactly one intact chain. Rejected: any invalid envelope,
    more than one agent represented (a ``prev_hash`` reaching into another
    agent's chain is a foreign-chain splice), envelopes signed by more than one
    key (every ``pubkey`` must be the same key, under every policy, including
    ``"classical"``), zero or multiple genesis envelopes, a ``prev_hash`` naming
    no present envelope (a gap, including a deleted interior link), two
    envelopes sharing a predecessor (a fork), or duplicates. An empty list is
    the empty chain.

    Every envelope is verified with :func:`verify_envelope` under the ``pq_*``
    arguments given here, so under ``pq_policy="pq-required"`` a chain is intact
    only if each of its envelopes carries a post-quantum signature that verifies
    under a key the verifier trusts. Hybrid and plain envelopes chain together:
    ``prev_hash`` covers the full signed envelope either way.

    **A pin applies from the signer's first hybrid envelope onward.** When
    ``pq_binding_store`` holds a pin for the chain's signer, every envelope from
    the first one that carries a post-quantum container, in chain order, to the
    end is held to the pin (``SPEC.md`` §7.7). The plain envelopes before it,
    issued before the signer had an ML-DSA key, are judged as if there were no
    pin: the hybrid envelope that follows them commits to them through
    ``prev_hash``, under its post-quantum signature. A chain with no hybrid
    envelope at all is held to the pin throughout, so for a pinned signer it is
    rejected under ``"auto"``. Enrolling a signer therefore does not make the
    history it signed before its first hybrid envelope fail as a chain. A plain
    envelope of a pinned signer verified on its own with
    :func:`verify_envelope` is still rejected: verify history as a chain.

    ``pq_pin_new=True`` enrols the signer from the chain (it needs
    ``pq_binding_store``). The verdict does not depend on it: the chain is first
    judged against the store as it stands. Only when it is accepted are pins
    staged, by verifying the envelopes from the first hybrid one onward, in
    chain order, with pinning on; then every envelope of the chain is verified
    again under the staged pins, and the pins are written only if all of them
    are accepted. A chain the pins would make fail (a plain envelope after a
    hybrid one, or a key rotated within the chain) writes nothing and keeps its
    verdict. The same rules as for one envelope decide which key may be pinned:
    only one the resolver or an existing pin vouches for, unless
    ``pq_trust_inline_pub``. If another verifier pins a different key for the
    signer while the chain is verified, the chain is rejected.

    Example::

        ordered = order_chain([env_b, env_a])
        assert ordered is not None and ordered[0]["prev_hash"] is None
    """
    _check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    if not envelopes:
        return []
    # Structure and Ed25519 signature of each envelope first. The post-quantum
    # check comes once the chain is built, because a pin applies by position.
    for candidate in envelopes:
        if not verify_envelope(candidate, pq_policy="classical"):
            return None
    chain = _link(envelopes)
    if chain is None:
        return None
    keys = _ChainKeys(pq_policy, pq_key_resolver, pq_trust_inline_pub)
    if not _held_to_pins(chain, keys, pq_binding_store):
        return None
    if not pq_pin_new or pq_binding_store is None:
        return chain
    return _pin_from_chain(chain, keys, pq_binding_store)


@dataclass(frozen=True)
class _ChainKeys:
    """The post-quantum arguments of one :func:`order_chain` call, other than
    the binding store, which depends on the envelope's position."""

    policy: str
    resolver: PQKeyResolver | None
    trust_inline_pub: bool

    def verify(
        self, envelope: object, store: BindingStore | None, *, pin_new: bool = False
    ) -> bool:
        return verify_envelope(
            envelope,
            pq_policy=self.policy,
            pq_key_resolver=self.resolver,
            pq_binding_store=store,
            pq_trust_inline_pub=self.trust_inline_pub,
            pq_pin_new=pin_new,
        )


def _first_hybrid(chain: list[Envelope]) -> int:
    """Index of the first envelope, in chain order, that carries the container;
    ``0`` when none does (then a pin applies to every envelope)."""
    for index, env in enumerate(chain):
        if _pq.find_container(env)[0]:
            return index
    return 0


def _held_to_pins(chain: list[Envelope], keys: _ChainKeys, store: BindingStore | None) -> bool:
    """Verify every envelope of ``chain`` (genesis-first) under the policy, with
    ``store`` applied from the first hybrid envelope onward, and without it
    before."""
    start = _first_hybrid(chain)
    return all(keys.verify(env, store if i >= start else None) for i, env in enumerate(chain))


def _pin_from_chain(
    chain: list[Envelope], keys: _ChainKeys, store: BindingStore
) -> list[Envelope] | None:
    """Stage the pins an accepted ``chain`` would write, check that every member
    is still accepted under them, then write them. See :func:`order_chain`."""
    staged = _pq.StagedPins(store)
    for env in chain[_first_hybrid(chain) :]:
        if not keys.verify(env, cast("BindingStore", staged), pin_new=True):
            return _without_pins(chain, keys, store, staged)
    if not staged.pending:
        return chain
    # Every member, those before the one that staged a pin included, must be
    # accepted under the staged pins; otherwise writing them would make this
    # same chain fail the next time.
    if not _held_to_pins(chain, keys, cast("BindingStore", staged)):
        return _without_pins(chain, keys, store, staged)
    return chain if staged.commit() is None else None


def _without_pins(
    chain: list[Envelope], keys: _ChainKeys, store: BindingStore, staged: _pq.StagedPins
) -> list[Envelope] | None:
    """Drop the staged pins and decide ``chain`` as without ``pq_pin_new``.

    The chain was accepted against the store moments ago. If it is rejected now,
    another verifier pinned a different key for the signer in between: the chain
    is rejected. If it is still accepted, the staged pins were only inconsistent
    with the chain itself, and nothing is pinned.
    """
    staged.discard()
    return chain if _held_to_pins(chain, keys, store) else None


def _link(envelopes: list[Envelope]) -> list[Envelope] | None:
    """The unique genesis-first chain of verified ``envelopes``, or ``None``."""
    if len({str(e["agent_id"]) for e in envelopes}) != 1:
        return None
    # One signer: every member must be signed by the same Ed25519 key, compared
    # as key bytes (the hex may differ in case). ``agent_id`` is a label the
    # issuer writes, so matching it is not enough.
    if len({bytes.fromhex(str(e["pubkey"])) for e in envelopes}) != 1:
        return None
    by_hash: dict[str, Envelope] = {}
    for env in envelopes:
        digest = envelope_hash(env)
        if digest in by_hash:
            return None  # duplicate envelope
        by_hash[digest] = env
    genesis = [e for e in envelopes if e["prev_hash"] is None]
    if len(genesis) != 1:
        return None
    successor: dict[str, Envelope] = {}
    for env in envelopes:
        prev = env["prev_hash"]
        if prev is None:
            continue
        if prev not in by_hash:
            return None  # gap: predecessor missing (deleted or never present)
        if prev in successor:
            return None  # fork: two envelopes claim the same predecessor
        successor[str(prev)] = env
    chain = [genesis[0]]
    while (nxt := successor.get(envelope_hash(chain[-1]))) is not None:
        chain.append(nxt)
    return chain if len(chain) == len(envelopes) else None
