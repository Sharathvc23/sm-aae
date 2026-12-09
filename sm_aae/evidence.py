# SPDX-License-Identifier: MIT
"""Evidence references: an envelope that commits to the evidence behind its outcome.

An envelope records what was decided. Evidence says why: a document produced by
whatever made the decision (a compliance evaluation, for example). An envelope
commits to such a document by carrying, in the reserved member
``action.params["stellarminds.ai.evidence"]``, an object of exactly four strings
(``SPEC.md`` §8):

- ``type`` — what the document is, for example ``"locp-verdict/1"``;
- ``digest`` — ``"sha256:"`` and the lower-case hex SHA-256 of the document's
  canonical JSON (:func:`evidence_digest`);
- ``audience`` — the party the decision was made for;
- ``nonce`` — that party's challenge, so the envelope answers one request.

The member is inside ``params``, so the envelope's signatures cover it and the
envelope keeps its eight fields: a verifier that does not know the member still
verifies the envelope (it just does not check the evidence). sm-aae does not
interpret the document; :func:`verify_evidence` checks only that the envelope
verifies, commits to exactly this document, and answers this audience and nonce.
"""

from __future__ import annotations

import builtins
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, cast

#: The reserved ``action.params`` member that carries an evidence reference.
EVIDENCE_PARAMS_KEY = "stellarminds.ai.evidence"

_EVIDENCE_FIELDS = frozenset({"type", "digest", "audience", "nonce"})
_TYPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9./-]{0,63}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_AUDIENCE_MAX = 256
_NONCE_MIN, _NONCE_MAX = 16, 256


def _text_problem(name: str, value: object, low: int, high: int) -> str | None:
    # ``type(...) is str``: a subclass can override ``encode`` or ``__eq__``.
    if type(value) is not str:
        return f"{name} must be a string"
    if not low <= len(value) <= high:
        return f"{name} must be {low} to {high} characters"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        return f"{name} must not contain control characters or lone surrogates"
    return None


@dataclass(frozen=True)
class EvidenceRef:
    """An envelope's reference to the evidence behind its outcome.

    Build one with :meth:`for_document`, or from a parsed member with
    :func:`evidence_ref`. Construction checks every field and raises
    ``ValueError`` on a bad one.
    """

    type: str
    digest: str
    audience: str
    nonce: str

    def __post_init__(self) -> None:
        problem = _ref_problem(self.to_dict())
        if problem is not None:
            raise ValueError(problem)

    @classmethod
    def for_document(
        cls, document: Mapping[str, Any], *, type: str, audience: str, nonce: str
    ) -> EvidenceRef:
        """The reference that commits to ``document`` (its :func:`evidence_digest`)."""
        return cls(type=type, digest=evidence_digest(document), audience=audience, nonce=nonce)

    def to_dict(self) -> dict[str, str]:
        """The member as it is stored in ``action.params``."""
        return {
            "type": self.type,
            "digest": self.digest,
            "audience": self.audience,
            "nonce": self.nonce,
        }


def _ref_problem(member: object) -> str | None:
    if type(member) is not dict or not all(type(key) is str for key in member):
        return "the evidence member must be an object"
    if frozenset(member) != _EVIDENCE_FIELDS:
        return f"the evidence member must have exactly the members {sorted(_EVIDENCE_FIELDS)}"
    kind = member["type"]
    if type(kind) is not str or not _TYPE.fullmatch(kind):
        return (
            "type must be 1 to 64 characters of letters, digits, '.', '-' and '/', "
            "starting with a letter or digit"
        )
    digest = member["digest"]
    if type(digest) is not str or not _DIGEST.fullmatch(digest):
        return "digest must be 'sha256:' and 64 lower-case hex digits"
    return _text_problem("audience", member["audience"], 1, _AUDIENCE_MAX) or _text_problem(
        "nonce", member["nonce"], _NONCE_MIN, _NONCE_MAX
    )


def _same_text(actual: str, expected: object) -> bool:
    """Constant-time equality of two exact strings, code point by code point
    (no Unicode normalization); ``False`` when either is not one. Never raises:
    ``surrogatepass`` encodes a lone surrogate instead of failing."""
    if type(expected) is not str or type(actual) is not str:
        return False
    return hmac.compare_digest(
        actual.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass")
    )


def canonical_document(document: Mapping[str, Any]) -> bytes:
    """The canonical bytes of an evidence document: sorted-key compact JSON,
    ASCII-escaped, as for the envelope itself (``SPEC.md`` §3.1).

    The document must be built of the plain JSON types only, exactly: ``dict``
    with ``str`` keys, ``list``, ``str``, ``int``, ``float``, ``bool`` and
    ``None``. A subclass can serialize one value and answer another when read,
    so the document hashed would not be the document used.

    Raises ``TypeError`` for any other type or a non-string key, and
    ``ValueError`` for NaN, an infinity, a cycle, a lone surrogate, nesting too
    deep to serialize, or an integer too long to write.
    """
    _check_types(document)
    try:
        text = json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except RecursionError as exc:
        raise ValueError("the evidence document is nested too deeply") from exc
    return text.encode("utf-8")


_SCALARS = (str, int, float, bool, type(None))


def _check_types(value: object) -> None:
    """Refuse anything but the plain JSON types. Iterative, so a deep document
    cannot exhaust the recursion limit, and once per container, so a cycle ends
    here and is reported by ``json.dumps``."""
    stack: list[object] = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if type(item) is dict:
            if id(item) in seen:
                continue  # checked already; json.dumps reports a true cycle
            seen.add(id(item))
            for key, member in item.items():
                if type(key) is not str:
                    raise TypeError(f"evidence document keys must be strings, got {key!r}")
                _check_text(key)
                stack.append(member)
        elif type(item) is list:
            if id(item) in seen:
                continue
            seen.add(id(item))
            stack.extend(item)
        elif type(item) is str:
            _check_text(item)
        elif type(item) not in _SCALARS:
            name = type(item).__name__
            raise TypeError(f"evidence documents hold only plain JSON types, got {name}")


def _check_text(text: str) -> None:
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        raise ValueError("the evidence document contains a lone surrogate")


def load_document(data: str | bytes) -> dict[str, Any]:
    """Parse an evidence document received as JSON text, refusing duplicate
    member names at any depth (``SPEC.md`` §8.2).

    ``json.loads`` keeps the last of two duplicates and another reader may keep
    the first, so a document with duplicates could be hashed by one verifier and
    read differently by another. Bytes may be UTF-8, UTF-16 or UTF-32, as
    ``json.loads`` detects them.

    Raises ``ValueError`` for duplicates, for text that is not JSON (``NaN`` and
    the infinities included), for nesting too deep to parse, and for a top
    level that is not an object; ``TypeError`` when ``data`` is not text or
    bytes.
    """
    if type(data) is not str and type(data) is not bytes:
        raise TypeError("an evidence document is parsed from str or bytes")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate member name {key!r}")
            result[key] = value
        return result

    def constant(name: str) -> Any:
        raise ValueError(f"{name} is not JSON")

    try:
        document = json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    except RecursionError as exc:
        raise ValueError("the evidence document is nested too deeply") from exc
    if type(document) is not dict:
        raise ValueError("an evidence document is a JSON object")
    return document


def evidence_digest(document: Mapping[str, Any]) -> str:
    """``"sha256:"`` and the hex SHA-256 of :func:`canonical_document`."""
    return "sha256:" + hashlib.sha256(canonical_document(document)).hexdigest()


def evidence_problem(envelope: object) -> str | None:
    """Why ``envelope`` has no usable evidence reference; ``None`` when it has one.

    Never raises.
    """
    if not isinstance(envelope, dict):
        return "not an envelope"
    action = envelope.get("action")
    params = action.get("params") if isinstance(action, dict) else None
    if not isinstance(params, dict) or EVIDENCE_PARAMS_KEY not in params:
        return "the envelope carries no evidence reference"
    return _ref_problem(params[EVIDENCE_PARAMS_KEY])


def evidence_ref(envelope: object) -> EvidenceRef | None:
    """The envelope's evidence reference, or ``None`` when it has none or it is
    malformed (:func:`evidence_problem` says which). Does not verify the envelope.
    Never raises."""
    if evidence_problem(envelope) is not None:
        return None
    member = envelope["action"]["params"][EVIDENCE_PARAMS_KEY]  # type: ignore[index]
    return EvidenceRef(**member)


@dataclass(frozen=True)
class EvidenceCheck:
    """The result of :func:`verify_evidence`: ``ok`` and, when not, the reasons."""

    ok: bool
    reasons: tuple[str, ...] = field(default=())
    ref: EvidenceRef | None = None


def verify_evidence(
    envelope: object,
    document: object,
    *,
    audience: str,
    nonce: str,
    type: str | None = None,
    **verify_kwargs: Any,
) -> EvidenceCheck:
    """Check that ``envelope`` verifies and commits to ``document`` for this request.

    Passes only when all hold:

    1. the envelope verifies (:func:`sm_aae.verify_envelope_detailed`, with
       ``verify_kwargs`` passed through, for example ``pq_policy``);
    2. it carries a well-formed evidence reference;
    3. the reference's ``type`` is ``type``, when ``type`` is given;
    4. its ``digest`` is the :func:`evidence_digest` of ``document``;
    5. its ``audience`` and ``nonce`` are exactly ``audience`` and ``nonce``,
       the values the relying party expects (compared in constant time).

    It does not interpret ``document``: checking what the document says is the
    job of whatever produced it. Never raises for bad input; an unknown
    ``pq_policy`` raises ``ValueError`` as in :func:`sm_aae.verify_envelope_detailed`.
    """
    from sm_aae.envelope import verify_envelope_detailed

    reasons: list[str] = []
    result = verify_envelope_detailed(envelope, **verify_kwargs)
    if not result.ok:
        reasons.append(f"the envelope does not verify ({result.stage})")
    problem = evidence_problem(envelope)
    if problem is not None:
        reasons.append(problem)
        return EvidenceCheck(False, tuple(reasons))
    ref = evidence_ref(envelope)
    assert ref is not None
    if type is not None and not _same_text(ref.type, type):
        reasons.append(f"evidence type is {ref.type!r}, expected {type!r}")
    if builtins.type(document) is not dict:  # ``type`` is the parameter here
        reasons.append("the evidence document must be a JSON object (a plain dict)")
    else:
        try:
            digest = evidence_digest(cast("dict[str, Any]", document))
        except (TypeError, ValueError) as exc:
            reasons.append(f"the evidence document is not JSON: {exc}")
        else:
            if not hmac.compare_digest(digest, ref.digest):
                reasons.append("the evidence document does not match the envelope's digest")
    if not _same_text(ref.audience, audience):
        reasons.append("the envelope was issued for another audience")
    if not _same_text(ref.nonce, nonce):
        reasons.append("the envelope answers another nonce")
    return EvidenceCheck(not reasons, tuple(reasons), ref)


__all__ = [
    "EVIDENCE_PARAMS_KEY",
    "EvidenceCheck",
    "EvidenceRef",
    "canonical_document",
    "evidence_digest",
    "evidence_problem",
    "evidence_ref",
    "load_document",
    "verify_evidence",
]
