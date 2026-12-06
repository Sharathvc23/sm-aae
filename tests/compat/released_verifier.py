# SPDX-License-Identifier: MIT
"""Run the stored vectors through a RELEASED sm-aae.

The claim of SPEC.md §7 is that an envelope carrying post-quantum signatures is
still an ordinary envelope to every verifier released before the extension
existed, and that the plain corpus means what it always meant. This script checks
that claim against the real wheel. It is not a pytest module: it is run by an
interpreter that has an old release installed and nothing of this checkout::

    python -m venv /tmp/old && /tmp/old/bin/pip install sm-aae==0.1.0
    /tmp/old/bin/python tests/compat/released_verifier.py 0.1.0

It uses only what that release exports. Every vector in
``vectors/aae/0.1-pq-signatures/`` states ``expected_outcome``, the verdict of a
verifier that does not implement the extension; every envelope of
``vectors/aae/0.1/envelopes.json`` must verify; a chain vector must order as
``expected_chain_0_1_0`` says where it has that member (a set whose verdict
changed after 0.1.0), and as ``expected_chain["classical"]`` says otherwise.

Exit status: 0 when every verdict matches, 1 otherwise, 2 when the interpreter is
not running the release it was asked to check.
"""

from __future__ import annotations

import json
import sys
from importlib.metadata import version as dist_version
from pathlib import Path

import sm_aae
from sm_aae import order_chain, verify_envelope

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAIN = ROOT / "vectors" / "aae" / "0.1" / "envelopes.json"
HYBRID = sorted((ROOT / "vectors" / "aae" / "0.1-pq-signatures").glob("*.json"))


def _check(name: str, ok: bool, detail: str) -> bool:
    print(f"{'ok      ' if ok else 'MISMATCH'}  {name}{'' if ok else ': ' + detail}")
    return ok


def main(argv: list[str]) -> int:
    version = dist_version("sm-aae")
    package = Path(sm_aae.__file__).resolve()
    if ROOT in package.parents:
        print(f"FAIL: imported the checkout ({package}), not a released wheel", file=sys.stderr)
        return 2
    if argv and argv[0] != version:
        print(f"FAIL: expected release {argv[0]}, running {version}", file=sys.stderr)
        return 2
    if not HYBRID or not PLAIN.exists():
        print("FAIL: no vectors found", file=sys.stderr)
        return 2
    results: list[bool] = []
    for case in json.loads(PLAIN.read_text(encoding="utf-8"))["cases"]:
        got = verify_envelope(case["envelope"])
        results.append(_check(f"0.1/{case['id']}", got is True, f"verify_envelope -> {got}"))
    for path in HYBRID:
        doc = json.loads(path.read_text(encoding="utf-8"))
        want = doc["expected_outcome"] == "verify_pass"
        got = verify_envelope(doc["envelope"])
        results.append(_check(path.name, got is want, f"verify_envelope -> {got}, want {want}"))
        if "chain" in doc:
            chain = doc["chain"]
            order = doc.get("expected_chain_0_1_0", doc["expected_chain"]["classical"])
            expected = None if order is None else [chain[i] for i in order]
            ordered = order_chain(list(chain))
            results.append(_check(f"{path.name} chain", ordered == expected, "order differs"))
    failures = results.count(False)
    print(f"sm-aae {version}: {len(results) - failures}/{len(results)} verdicts as stated")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
