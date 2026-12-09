# SPDX-License-Identifier: MIT
"""sm-aae — the Attested Action Envelope: sign, verify, and chain agent authorizations.

An Attested Action Envelope (AAE) is the atomic, signed record that an agent's
action was evaluated against a policy *before* it ran, and what the verdict was.
A denial is a first-class signed artifact, not a silent absence, and each of an
agent's envelopes points at its predecessor by hash — so an agent's authorization
history is tamper-evident and gap-detectable on its own.

Where receipts record what an agent *did*, an AAE records what an agent *may do*.

Public API::

    from sm_aae import issue_envelope, verify_envelope, envelope_hash, order_chain

    env = issue_envelope(sk_hex, agent_id="a1", verb="read", resource="doc/1",
                         params={}, policy_id="rule:0", outcome="authorized",
                         prev_hash=None, issued_at="2026-07-04T00:00:00+00:00")
    assert verify_envelope(env)

Envelopes are signed with Ed25519. With the ``pq`` extra (``pip install
'sm-aae[pq]'``) an envelope can also carry an ML-DSA (FIPS 204) signature:
``issue_envelope(..., pq_signer=...)`` adds it, and ``verify_envelope(...,
pq_policy=...)`` says what a verifier requires of it;
``verify_envelope_detailed`` reports the two signatures separately. A hybrid
envelope still has exactly eight fields and still verifies under a verifier that
knows nothing of the container. ``pq_policy="pq-required"`` needs an ML-DSA key
the verifier trusts (``pq_key_resolver`` or a pin in ``pq_binding_store``); the
key an envelope carries itself is not one. See ``SPEC.md`` §7.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _dist_version

from sm_aae.envelope import (
    OUTCOMES,
    Envelope,
    VerifyResult,
    canonical_bytes,
    ed25519_key_problem,
    envelope_hash,
    is_rfc3339,
    issue_envelope,
    order_chain,
    pq_signing_input,
    strip_reserved,
    verify_envelope,
    verify_envelope_detailed,
)
from sm_aae.evidence import (
    EVIDENCE_PARAMS_KEY,
    EvidenceCheck,
    EvidenceRef,
    canonical_document,
    evidence_digest,
    evidence_problem,
    evidence_ref,
    load_document,
    verify_evidence,
)
from sm_aae.pq import (
    PQ_ISSUER_AWARE_MARKER,
    PQ_KEY_SOURCES,
    PQ_PARAMS_KEY,
    PQ_POLICIES,
    PQ_PROFILE,
    PQ_STATUSES,
    PQKeyIssuerError,
    PQKeyNotEnrolledError,
    PQKeyResolver,
    PQUnavailableError,
    is_issuer_aware,
    pq_available,
    pq_issuer_key_resolver,
    pq_subject,
)

# Derived from installed distribution metadata, never hand-maintained. A literal
# here is a second copy of pyproject's ``version`` with nothing comparing them —
# the shape that shipped sm-provision 0.1.0 reporting "0.0.1" and sm-authority
# 0.1.0 reporting the same wrong value from the same template. Correct today is
# not the test; it drifts at the next bump.
try:  # pragma: no cover - trivial branch, both sides asserted in tests
    __version__ = _dist_version("sm-aae")
except _PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"

__all__ = [
    "EVIDENCE_PARAMS_KEY",
    "OUTCOMES",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_KEY_SOURCES",
    "PQ_PARAMS_KEY",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "PQ_STATUSES",
    "Envelope",
    "EvidenceCheck",
    "EvidenceRef",
    "PQKeyIssuerError",
    "PQKeyNotEnrolledError",
    "PQKeyResolver",
    "PQUnavailableError",
    "VerifyResult",
    "__version__",
    "canonical_bytes",
    "canonical_document",
    "ed25519_key_problem",
    "envelope_hash",
    "evidence_digest",
    "evidence_problem",
    "evidence_ref",
    "is_issuer_aware",
    "is_rfc3339",
    "issue_envelope",
    "load_document",
    "order_chain",
    "pq_available",
    "pq_issuer_key_resolver",
    "pq_signing_input",
    "pq_subject",
    "strip_reserved",
    "verify_envelope",
    "verify_envelope_detailed",
    "verify_evidence",
]
