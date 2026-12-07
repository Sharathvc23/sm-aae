# SPDX-License-Identifier: MIT
"""Reference checks for the envelope's cryptography, encoding, hash chain and time.

Vector sources (all redistributable):
- RFC 8032 §7.1, tests 1-3: Ed25519 keys and signatures.
- The eight points of small order on edwards25519 and the non-reduced spellings
  y + p, computed independently of this package.
- SPEC.md §3.1 serialization rules, with RFC 8785 outputs where the two agree.
- RFC 3339 §5.6 ``date-time``.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
from typing import Any

import pytest

from sm_aae import (
    canonical_bytes,
    ed25519_key_problem,
    envelope_hash,
    is_rfc3339,
    issue_envelope,
    order_chain,
    verify_envelope,
    verify_envelope_detailed,
)

TS = "2026-07-04T00:00:00+00:00"

RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    ),
]

SMALL_ORDER = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]
NON_REDUCED = [
    "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]
NEUTRAL = (1).to_bytes(32, "little").hex()
CONSTANT_SIG = NEUTRAL + "00" * 32  # R = neutral point, S = 0


def _sk(i: int = 0) -> str:
    return (bytes([i + 1]) * 32).hex()


def _issue(sk: str, *, agent: str = "agent-1", prev: str | None = None, **kw: Any) -> dict:
    args: dict[str, Any] = {
        "agent_id": agent,
        "verb": "read",
        "resource": "doc/1",
        "params": {},
        "policy_id": "rule:0",
        "outcome": "authorized",
        "prev_hash": prev,
        "issued_at": TS,
    }
    args.update(kw)
    return issue_envelope(sk, **args)


def _forge(env: dict, pubkey: str) -> dict:
    forged = copy.deepcopy(env)
    forged["pubkey"] = pubkey
    forged["sig"] = CONSTANT_SIG
    return forged


# --- Ed25519 ---------------------------------------------------------------------------


@pytest.mark.parametrize(("sk", "pk"), RFC8032)
def test_rfc8032_keys(sk: str, pk: str) -> None:
    env = _issue(sk)
    assert env["pubkey"] == pk
    assert ed25519_key_problem(bytes.fromhex(pk)) is None
    assert verify_envelope(env)


@pytest.mark.parametrize("pk", SMALL_ORDER)
def test_small_order_keys(pk: str) -> None:
    assert ed25519_key_problem(bytes.fromhex(pk)) == "small-order"


@pytest.mark.parametrize("pk", NON_REDUCED)
def test_non_reduced_keys(pk: str) -> None:
    assert ed25519_key_problem(bytes.fromhex(pk)) == "non-canonical"


@pytest.mark.parametrize("value", [b"", bytes(31), bytes(33), "00" * 32, None])
def test_key_problem_never_raises(value: Any) -> None:
    assert ed25519_key_problem(value) == "length"


def test_constant_signature_under_the_neutral_key_verifies_nothing() -> None:
    """Before this check one signature made with no private key verified every envelope."""
    for i in range(25):
        forged = _forge(_issue(_sk(), params={"amount": i}), NEUTRAL)
        result = verify_envelope_detailed(forged)
        assert result.ok is False
        assert result.stage == "signature"
        assert result.detail == "pubkey cannot name a signer: small-order"


@pytest.mark.parametrize("pk", SMALL_ORDER + NON_REDUCED)
def test_every_weak_key_is_refused(pk: str) -> None:
    assert verify_envelope(_forge(_issue(_sk()), pk)) is False


def test_a_forged_chain_under_the_neutral_key_is_refused() -> None:
    genesis = _forge(_issue(_sk(), agent="victim"), NEUTRAL)
    tip = _forge(_issue(_sk(), agent="victim", outcome="denied"), NEUTRAL)
    tip["prev_hash"] = envelope_hash(genesis)
    assert order_chain([genesis, tip]) is None


def test_non_canonical_s_is_refused() -> None:
    env = _issue(_sk())
    sig = bytes.fromhex(env["sig"])
    order = 2**252 + 27742317777372353535851937790883648493
    s_plus_l = (int.from_bytes(sig[32:], "little") + order).to_bytes(32, "little")
    env["sig"] = (sig[:32] + s_plus_l).hex()
    assert verify_envelope(env) is False


# --- Canonical bytes (SPEC.md §3.1) and the envelope hash -------------------------------


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        # Equal to RFC 8785: ASCII U+0020..U+007E, safe integers, literals.
        ({"b": 1, "a": [True, None, -1]}, '{"a":[true,null,-1],"b":1}'),
        ({"s": '\b\f\n\r\t"\\/'}, '{"s":"\\b\\f\\n\\r\\t\\"\\\\/"}'),
        ({"s": "\x00\x1f"}, '{"s":"\\u0000\\u001f"}'),
        ({"n": 2**53 - 1}, '{"n":9007199254740991}'),
        # Where SPEC.md §3.1 differs from RFC 8785.
        ({"s": "\x7f"}, '{"s":"\\u007f"}'),
        ({"s": "café"}, '{"s":"caf\\u00e9"}'),
        ({"\U0001f600": 1, "￿": 2}, '{"\\uffff":2,"\\ud83d\\ude00":1}'),
        ({"n": 2**64}, '{"n":18446744073709551616}'),
        ({"x": 1.0, "y": 1e-7, "z": 1e16}, '{"x":1.0,"y":1e-07,"z":1e+16}'),
    ],
)
def test_params_serialization(params: dict, expected: str) -> None:
    env = _issue(_sk(), params=params)
    body = canonical_bytes(env).decode("ascii")
    assert f'"params":{expected}' in body


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_nan_and_infinity_are_not_json(value: float) -> None:
    with pytest.raises(ValueError):
        _issue(_sk(), params={"x": value})
    env = _issue(_sk(), params={"x": 0})
    env["action"]["params"]["x"] = value
    assert verify_envelope(env) is False
    with pytest.raises(ValueError):
        envelope_hash(env)


def test_envelope_hash_is_sha256_of_the_full_serialization() -> None:
    env = _issue(_sk(), params={"k": "v"})
    keys = sorted(env)
    parts = []
    for key in keys:
        value = env[key]
        if key == "action":
            value = '{"params":{"k":"v"},"resource":"doc/1","verb":"read"}'
        elif value is None:
            value = "null"
        else:
            value = f'"{value}"'
        parts.append(f'"{key}":{value}')
    text = "{" + ",".join(parts) + "}"
    assert envelope_hash(env) == hashlib.sha256(text.encode()).hexdigest()


# --- Chains against a brute-force oracle -------------------------------------------------


def _brute_force(envs: list[dict]) -> list[dict] | None:
    """Every genesis-first ordering in which each prev_hash names its predecessor."""
    if not envs:
        return []
    if not all(verify_envelope(e, pq_policy="classical") for e in envs):
        return None
    if len({e["agent_id"] for e in envs}) != 1 or len({e["pubkey"].lower() for e in envs}) != 1:
        return None
    hashes = [envelope_hash(e) for e in envs]
    if len(set(hashes)) != len(hashes):
        return None
    found = [
        [envs[j] for j in perm]
        for perm in itertools.permutations(range(len(envs)))
        if envs[perm[0]]["prev_hash"] is None
        and all(envs[perm[k]]["prev_hash"] == hashes[perm[k - 1]] for k in range(1, len(perm)))
    ]
    return found[0] if len(found) == 1 else None


def test_order_chain_matches_a_brute_force_oracle() -> None:
    sk = _sk()
    base: list[dict] = []
    prev = None
    for i in range(4):
        env = _issue(sk, prev=prev, params={"i": i})
        base.append(env)
        prev = envelope_hash(env)
    extras = {
        "fork": _issue(sk, prev=envelope_hash(base[1]), params={"fork": 1}),
        "second-genesis": _issue(sk, params={"g": 2}),
        "foreign": _issue(sk, agent="agent-2", prev=envelope_hash(base[-1])),
        "other-key": _issue(_sk(9), prev=envelope_hash(base[-1])),
        "respelled": {**base[0], "sig": base[0]["sig"].upper()},
        "duplicate": copy.deepcopy(base[2]),
    }
    checked = 0
    for size in range(len(base) + 1):
        for subset in itertools.combinations(base, size):
            for extra in [None, *extras]:
                pool = list(subset) + ([extras[extra]] if extra else [])
                for order in (pool, pool[::-1]):
                    assert order_chain(list(order)) == _brute_force(list(order)), (size, extra)
                    checked += 1
    assert checked > 200


# --- issued_at (RFC 3339 §5.6) ------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "2026-07-04T00:00:00Z",
        "2026-07-04T00:00:00+00:00",
        "2026-07-04T00:00:00-00:00",
        "2026-12-01T09:30:00.250000-08:00",
        "2026-07-04T00:00:00.123456789Z",
        "2026-07-04t00:00:00z",
        "2024-02-29T23:59:59+14:00",
        "2026-07-04T00:00:00+23:59",
        "2026-07-04T00:00:00-23:59",
        "2026-07-04T00:00:00+05:59",
    ],
)
def test_rfc3339_timestamps_are_accepted(value: str) -> None:
    assert is_rfc3339(value)
    assert verify_envelope(_issue(_sk(), issued_at=value))


@pytest.mark.parametrize(
    "value",
    [
        "2026-07-04",
        "2026-W27-6",
        "20260704T000000Z",
        "2026-07-04 00:00:00Z",
        "2026-07-04T00Z",
        "2026-07-04T00:00Z",
        "2026-07-04T00:00:00",
        "2026-07-04T00:00:00+0530",
        "2026-07-04T00:00:00+05",
        "2026-07-04T00:00:00 +00:00",
        "2026-07-04T00:00:00+05:30:15",
        "2026-07-04T00:00:00.Z",
        "2026-07-04T00:00:00,5Z",
        "2026-02-29T00:00:00Z",
        "2026-07-04T24:00:00Z",
        "2026-07-04T00:00:00+24:00",
        # Offset minutes 60-99 and hours above 23 (RFC 3339 time-numoffset);
        # ``datetime.fromisoformat`` accepts the minutes as a timedelta.
        "2026-07-04T05:06:07+05:60",
        "2026-07-04T05:06:07+05:83",
        "2026-07-04T05:06:07-05:99",
        "2026-07-04T05:06:07+00:60",
        "2026-07-04T05:06:07+25:00",
        "2026-07-04T05:06:07-30:00",
        "2026-07-04T05:06:07+99:99",
        "2016-12-31T23:59:60Z",
        chr(0xFF12) + "026-07-04T00:00:00Z",  # a non-ASCII digit
        "",
        None,
        20260704,
    ],
)
def test_other_timestamps_are_refused(value: Any) -> None:
    assert is_rfc3339(value) is False
    with pytest.raises(ValueError, match="RFC 3339"):
        _issue(_sk(), issued_at=value)
    env = _issue(_sk())
    env["issued_at"] = value
    result = verify_envelope_detailed(env)
    assert result.ok is False
    assert result.stage == "structure"


# --- Gaps found by the mutation check ------------------------------------------------------


@pytest.mark.parametrize("y", [2**255 - 20, 2**255 - 21, 2**255 - 22, 2**255 - 25])
def test_reduced_keys_just_below_p_are_not_refused_as_non_canonical(y: int) -> None:
    # p - 1 is small order; the next values down are ordinary reduced encodings.
    expected = "small-order" if y == 2**255 - 20 else None
    assert ed25519_key_problem(y.to_bytes(32, "little")) == expected


def test_an_empty_agent_id_is_not_an_envelope() -> None:
    env = _issue(_sk(), agent="")
    assert verify_envelope_detailed(env).stage == "structure"


# --- Integers and floats (SPEC.md §3.1) -----------------------------------------------------


@pytest.mark.parametrize(
    ("value", "token"),
    [
        (1.0, "1.0"),
        (-0.0, "-0.0"),
        (100.0, "100.0"),
        (1e16, "1e+16"),
        (1e-07, "1e-07"),
        (5e-324, "5e-324"),
    ],
)
def test_a_float_stays_a_float_through_json(value: float, token: str) -> None:
    env = _issue(_sk(), params={"x": value})
    assert f'"x":{token}'.encode() in canonical_bytes(env)
    again = json.loads(json.dumps(env))
    assert type(again["action"]["params"]["x"]) is float
    assert verify_envelope(again)


@pytest.mark.parametrize(("value", "other"), [(1.0, 1), (1, 1.0), (-0.0, 0)])
def test_integer_and_float_spellings_are_different_bytes(value: float, other: float) -> None:
    # A verifier that reads ``1.0`` as the integer 1 (or the reverse) computes
    # other bytes, so the signature fails: SPEC.md §3.1 makes it keep the kinds.
    env = _issue(_sk(), params={"x": value})
    assert verify_envelope(env)
    changed = copy.deepcopy(env)
    changed["action"]["params"]["x"] = other
    assert canonical_bytes(changed) != canonical_bytes(env)
    assert verify_envelope(changed) is False


@pytest.mark.parametrize("text", ["-0", "1E2", "1e2", "0.10", "12345678901234567890123"])
def test_json_spellings_map_to_one_canonical_token(text: str) -> None:
    value = json.loads(text)
    expected = {"-0": "0", "1E2": "100.0", "1e2": "100.0", "0.10": "0.1"}.get(text, text)
    env = _issue(_sk(), params={"x": value})
    assert f'"x":{expected}'.encode() in canonical_bytes(env)
    assert verify_envelope(json.loads(json.dumps(env)))


def test_a_bool_is_not_an_integer() -> None:
    env = _issue(_sk(), params={"t": True, "f": False})
    assert b'"f":false' in canonical_bytes(env) and b'"t":true' in canonical_bytes(env)


# --- params keys must be strings ------------------------------------------------------------


@pytest.mark.parametrize(
    "params",
    [
        {10: "a", 9: "b"},
        {1: "a"},
        {"outer": {2: "a", 10: "b"}},
        {"list": [{"ok": 1}, {3: "x"}]},
        {"tuple": ({None: 1},)},
        {1.5: "a"},
        {True: "a"},
        {"a": 1, 2: "mixed"},
        {("k",): 1},
    ],
)
def test_params_with_a_non_string_key_are_refused(params: dict) -> None:
    with pytest.raises(ValueError, match="keys must be strings"):
        _issue(_sk(), params=params)


def test_why_non_string_keys_are_refused() -> None:
    # json.dumps sorts int keys numerically, then writes them as strings, so the
    # signed order is not the code-point order a JSON reader reproduces.
    body = {10: "a", 9: "b"}
    signed = json.dumps(body, sort_keys=True, separators=(",", ":"))
    reread = json.dumps(json.loads(signed), sort_keys=True, separators=(",", ":"))
    assert signed == '{"9":"b","10":"a"}'
    assert reread == '{"10":"a","9":"b"}'


def test_string_keys_at_every_depth_are_accepted() -> None:
    params = {"a": {"b": [{"c": {"d": 1}}, ({"e": None},)]}, "": 0, "\u00e9": "x"}
    env = _issue(_sk(), params=params)
    assert verify_envelope(json.loads(json.dumps(env)))


def test_deeply_nested_params_are_checked_without_recursion() -> None:
    params: dict = {"leaf": 1}
    for _ in range(5000):
        params = {"n": params}
    inner = params
    for _ in range(4999):
        inner = inner["n"]
    inner["n"] = {7: "bad"}
    with pytest.raises(ValueError, match="keys must be strings"):
        _issue(_sk(), params=params)
