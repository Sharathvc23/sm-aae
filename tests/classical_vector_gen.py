# SPDX-License-Identifier: MIT
"""Writes ``vectors/aae/0.1/envelopes.json``: plain (Ed25519-only) envelopes.

Run it with the release whose output is to be recorded installed, from the repo
root::

    python tests/classical_vector_gen.py

The committed file was written by the published ``sm-aae`` 0.1.0 wheel in an
environment of its own. Plain envelopes are deterministic (sorted-key compact
JSON, Ed25519 per RFC 8032, caller-supplied time), so every later release must
reproduce each envelope byte for byte from its ``inputs``;
``tests/test_pq_vectors.py`` checks that. The script uses only the 0.1.0 API.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import sm_aae
from sm_aae import canonical_bytes, envelope_hash, issue_envelope

OUTPUT = Path(__file__).resolve().parents[1] / "vectors" / "aae" / "0.1" / "envelopes.json"

# Fixed 32-byte Ed25519 seeds, hex. Test material: never use these keys.
KEY_A = b"aae-vector-issuer-seed-32bytes!!".hex()
KEY_B = b"aae-vector-second-seed-32bytes!!".hex()

CASES: list[dict[str, Any]] = [
    {
        "id": "plain-01-genesis-authorized",
        "key": KEY_A,
        "chain": "a",
        "inputs": {
            "agent_id": "agent-1",
            "verb": "read",
            "resource": "doc/1",
            "params": {},
            "policy_id": "rule:read-allow",
            "outcome": "authorized",
            "issued_at": "2026-07-04T00:00:00+00:00",
        },
    },
    {
        "id": "plain-02-denied-successor",
        "key": KEY_A,
        "chain": "a",
        "inputs": {
            "agent_id": "agent-1",
            "verb": "spend",
            "resource": "treasury",
            "params": {"amount": 100, "currency": "EUR"},
            "policy_id": "rule:deny",
            "outcome": "denied",
            "issued_at": "2026-07-04T00:01:00+00:00",
        },
    },
    {
        "id": "plain-03-conditional-nested-params",
        "key": KEY_A,
        "chain": "a",
        "inputs": {
            "agent_id": "agent-1",
            "verb": "send",
            "resource": "mail/outbox",
            "params": {
                "to": ["ops@example.org", "audit@example.org"],
                "subject": "Café ☕ receipt",
                "limits": {"max_bytes": 1048576, "attachments": False, "expires": None},
                "z": 0,
                "a": -1,
            },
            "policy_id": "rule:mail/review-required",
            "outcome": "conditional",
            "issued_at": "2026-07-04T00:02:00Z",
        },
    },
    {
        "id": "plain-04-other-agent-other-key",
        "key": KEY_B,
        "chain": "b",
        "inputs": {
            "agent_id": "did:example:agent-2",
            "verb": "delete",
            "resource": "doc/1",
            "params": {"reason": "retention"},
            "policy_id": "",
            "outcome": "denied",
            "issued_at": "2026-12-01T09:30:00.250000-08:00",
        },
    },
]


def main() -> int:
    tips: dict[str, str | None] = {}
    cases = []
    for case in CASES:
        prev_hash = tips.get(case["chain"])
        envelope = issue_envelope(case["key"], prev_hash=prev_hash, **case["inputs"])
        tips[case["chain"]] = envelope_hash(envelope)
        cases.append(
            {
                "id": case["id"],
                "private_key": case["key"],
                "inputs": {**case["inputs"], "prev_hash": prev_hash},
                "envelope": envelope,
                "canonical_sha256": hashlib.sha256(canonical_bytes(envelope)).hexdigest(),
                "envelope_hash": envelope_hash(envelope),
            }
        )
    document = {
        "description": (
            "Plain (Ed25519-only) envelopes. Deterministic: an implementation must "
            "reproduce each 'envelope' byte for byte from its 'inputs' and "
            "'private_key' (hex of a 32-byte Ed25519 seed; test material, never use "
            "these keys). 'canonical_sha256' is the SHA-256 of the signing input "
            "(SPEC.md 3.1); 'envelope_hash' is SPEC.md 3.3. Cases 01 to 03 form one "
            "chain, in order."
        ),
        "produced_by": f"sm-aae {sm_aae.__version__}",
        "cases": cases,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases to {OUTPUT} with sm-aae {sm_aae.__version__}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
