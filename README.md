# AAE — Attested Action Envelope

**A signed, per-agent-chained record of a pre-action authorization verdict.**

Reputation and receipts record what an agent *did* — after the fact. An Attested
Action Envelope records what an agent *may do*: a small signed object, issued
**before** an action runs, stating who asked to do what, which policy decided,
and what the verdict was. A refusal is a first-class signed artifact — "we said
no, here, then" is provable later, not merely an absence of evidence — and each
of an agent's envelopes points at its predecessor by hash, so its authorization
history is tamper-evident and gap-detectable on its own.

sm-aae is the minimal, dependency-light library that **defines and
cryptographically verifies** that envelope. It is intentionally domain-neutral:
it applies anywhere agents act under a policy and a verifiable audit record of
*what was permitted, and what was refused* matters — enterprise workflows under
internal policy, regulated data handling, SLA-bound automation, cross-team
coordination.

## The envelope — eight fields

| Field | Meaning |
|---|---|
| `agent_id` | The acting agent's identity (whatever string your identity layer yields). |
| `action` | `{verb, resource, params}` — what the agent asked to do. |
| `policy_id` | The policy entry that produced the verdict. |
| `outcome` | `"authorized"` \| `"denied"` \| `"conditional"` — refusals are first-class. |
| `prev_hash` | Hex SHA-256 of this agent's previous envelope, or `null` for the first. |
| `issued_at` | RFC 3339 `date-time` (caller-supplied; `SPEC.md` §3.4). |
| `sig` | Hex Ed25519 signature over the canonical envelope minus `sig`. |
| `pubkey` | Hex of the issuer's raw 32-byte Ed25519 public key. |

Canonicalization is sorted-key, compact-separator JSON over the envelope without
`sig`, with every character outside printable ASCII escaped as `\uXXXX`
(`SPEC.md` §3.1 gives the exact rules and where they differ from RFC 8785).
A `pubkey` that is a small-order or non-reduced Ed25519 key is refused.
Everything is deterministic: identical inputs produce byte-identical
envelopes, and hostile input never raises out of the verifiers.

An envelope can also carry a post-quantum signature next to the Ed25519 one. It
is optional and adds no field: see
[Post-quantum signatures](#post-quantum-signatures-optional).

## Install

```bash
pip install sm-aae
```

Runtime dependency: one cryptography library, declared in `pyproject.toml`.
The optional `pq` extra (`pip install 'sm-aae[pq]'`) adds post-quantum signatures.

## Use

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sm_aae import issue_envelope, verify_envelope, envelope_hash, order_chain

sk = Ed25519PrivateKey.generate().private_bytes_raw().hex()

granted = issue_envelope(
    sk, agent_id="agent-1", verb="read", resource="doc/1", params={},
    policy_id="rule:read-allow", outcome="authorized",
    prev_hash=None, issued_at="2026-07-04T00:00:00+00:00",
)
refused = issue_envelope(
    sk, agent_id="agent-1", verb="spend", resource="treasury", params={},
    policy_id="rule:deny", outcome="denied",
    prev_hash=envelope_hash(granted), issued_at="2026-07-04T00:01:00+00:00",
)

assert verify_envelope(granted) and verify_envelope(refused)
assert order_chain([refused, granted]) == [granted, refused]  # recovers the causal order
```

`order_chain` returns the agent's envelopes genesis-first, or `None` if they
don't form exactly one intact chain — it rejects gaps (a deleted interior link),
forks, duplicates, and a `prev_hash` that reaches into another agent's chain.

## Post-quantum signatures (optional)

Envelopes are audit records: they are kept for years, and an Ed25519 signature
would not survive a large quantum computer. An envelope can carry a second
signature, ML-DSA (FIPS 204), next to the Ed25519 one. Nothing is replaced: the
envelope still has exactly eight fields, `sig` and `pubkey` are what they always
were, and an envelope with the extra signature still verifies under every
existing verifier, the released 0.1.0 included. The full rules are in
[`SPEC.md`](SPEC.md) §7.

It needs the optional `pq` extra, which installs `sm-signing` with ML-DSA support (a cryptography release with ML-DSA, 48 or later):

```bash
pip install 'sm-aae[pq]'
```

```python
from sm_signing import SigAlg, generate_secret, load_signer
from sm_aae import issue_envelope, verify_envelope, verify_envelope_detailed

# An ML-DSA-65 key. The secret is a 32-byte seed; store it like any signing key.
pq = load_signer(SigAlg.ML_DSA_65, generate_secret(SigAlg.ML_DSA_65))

env = issue_envelope(
    sk, agent_id="agent-1", verb="spend", resource="treasury", params={"amount": 100},
    policy_id="rule:spend-limit", outcome="authorized",
    prev_hash=None, issued_at="2026-12-05T10:00:00+00:00",
    pq_signer=pq,
)
env["action"]["params"]["stellarminds.ai.hybrid_signatures"]
# {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:…", "sig": "…", "pub": "z…"}]}

res = verify_envelope_detailed(env)          # pq_policy="auto" is the default
res.ok, res.classical_ok, res.pq_status      # True, True, "not-checked"
res.pq_reason, res.pq_key_source             # "key-untrusted", "inline": only the envelope
res.pq_verified                              # None       vouches for the key, so it is not trusted

verify_envelope(env, pq_policy="classical")  # ignore it: what a 0.1.0 verifier does

# Require it. The verifier must already trust the signer's ML-DSA key, for THAT
# signer: here, a resolver over the keys it holds per signer (the did:key of the
# envelope's Ed25519 pubkey). The key an envelope carries in "pub" is not enough.
from sm_aae import pq_subject

trusted = {pq_subject(env["pubkey"]): pq.public_key_bytes()}
res = verify_envelope_detailed(env, pq_policy="pq-required",
                               pq_key_resolver=lambda issuer, alg, kid: trusted.get(issuer))
res.ok, res.pq_status, res.pq_key_source     # True, "verified", "resolver"

verify_envelope(env, pq_policy="pq-required")   # False: the key is only in "pub"
```

The three policies:

| `pq_policy` | What it requires |
|---|---|
| `"classical"` | The Ed25519 signature. The post-quantum signature is ignored. |
| `"auto"` (default) | The Ed25519 signature. If a post-quantum signature is present and can be checked, it must verify: a wrong signature, a `kid` that does not match its key, a malformed container or an unknown algorithm rejects the envelope. If it cannot be checked (the `pq` extra is not installed, or the verifier has no key), the envelope is accepted on its Ed25519 signature and the result says `pq_status == "not-checked"`. A signature that verifies only under the envelope's own `pub` is accepted the same way and reported as `"not-checked"` / `"key-untrusted"`, never as verified. |
| `"pq-required"` | Both, and the post-quantum signature must verify under **a key the verifier trusts**: one returned by `pq_key_resolver`, or the one pinned for the signer in `pq_binding_store`. A missing signature, a missing key and a missing `pq` extra all reject. |

`verify_envelope` returns the decision as a `bool`, as before.
`verify_envelope_detailed` takes the same arguments and reports the two
signatures separately: `classical_ok`, `pq_present`, `pq_status` (`"verified"`,
`"failed"` or `"not-checked"`), `pq_reason`, `pq_key_source` (`"resolver"`,
`"pinned"`, `"inline"` or `None`), `pq_pin_required`, and `pq_verified` (`True` /
`False` / `None`). `ok=True` with `pq_status="not-checked"` means the envelope
rests on its Ed25519 signature only. **A key that only the envelope carries is
never reported as verified**, under any policy, with or without a resolver, and
with `pq_trust_inline_pub=True` too: it is `pq_status="not-checked"`,
`pq_reason="key-untrusted"`, `pq_key_source="inline"`, and `pq_verified` is
`None`. `pq_status == "verified"` and `pq_verified is True` always mean a key the
verifier holds (resolver) or pinned. A post-quantum rejection has
`stage == "pq_signature"`. `order_chain` takes the same `pq_*` arguments and
applies them to every envelope of the chain, with one rule for pins: a pin
applies from the signer's first hybrid envelope onward, so a signer's plain
history before it still forms a chain once the signer is enrolled. A plain
envelope of a pinned signer verified on its own is rejected under `auto`; verify
history with `order_chain`. `order_chain(..., pq_pin_new=True)` enrols the signer
from its chain and writes the pin only if every envelope of the chain is
accepted under it.

What to know before turning it on:

- **Where it lives.** The signatures are one reserved member of `action.params`,
  `stellarminds.ai.hybrid_signatures`. That is the only place the 0.1.0 verifier
  tolerates an unknown member: it rejects a ninth field. The reserved member is
  not an action parameter. Code that compares or interprets `params` must skip
  it (`sm_aae.PQ_PARAMS_KEY` is the name). `issue_envelope` refuses `params`
  that already contain it, with or without `pq_signer` (`ValueError`, which 0.1.0
  did not raise). If your `params` come from a requester, pass them through
  `strip_reserved` and issue your decision with the result, so a requester that
  sends the member cannot stop its own denial from being recorded:

  ```python
  clean, removed = strip_reserved(request_params)   # removed: the requester sent it
  env = issue_envelope(sk, agent_id=agent, verb=verb, resource=resource,
                       params=clean, policy_id="rule:7", outcome="denied",
                       prev_hash=prev, issued_at=now)
  ```

  An envelope 0.1.0
  issued with that member in `params` is judged as a hybrid envelope; under
  `pq_policy="classical"` it verifies as before.
- **`auto` is a migration policy, not a defence.** Someone who can forge the
  Ed25519 signature can remove the post-quantum signature and re-sign, or replace
  it with one made by a key of their own. `auto` accepts both. `pq-required`
  with a trusted key, or a pin, does not.
- **Trusted keys, per signer.** `pq_key_resolver(issuer, alg, kid)` returns the
  raw ML-DSA public key the verifier trusts **for that signer** (`issuer` is
  `sm_aae.pq_subject(env["pubkey"])`), or `None`. A key trusted for one signer
  never verifies another signer's envelope. A resolver that holds one key per
  signer (like the example above) rejects a genuine envelope signed with two or
  more of that signer's ML-DSA keys; if your signers issue with several keys,
  build the resolver with `pq_issuer_key_resolver({did_key: [multibase key,
  ...]})`, which looks keys up by `(issuer, kid)`, raises
  `PQKeyNotEnrolledError` for any other `kid` of a signer it holds keys for, and
  raises `PQKeyIssuerError` for a key it holds for another signer. The resolver
  is asked for every signature and wins over the envelope's own `pub`; when it
  returns `None`, the envelope's own `pub` is not trusted in its place
  (`key-untrusted`). `pq_binding_store` holds one pinned ML-DSA key per signer, looked up under `sm_aae.pq_subject(env["pubkey"])` (the
  `did:key` of the Ed25519 key, not `agent_id`). For a pinned signer, `auto` is
  as strict as `pq-required`. Verification never writes a pin unless
  `pq_pin_new=True`, and then only for a key the resolver or an existing pin
  vouches for; `pq_trust_inline_pub=True` lets a key from `pub` alone satisfy
  `pq-required` and be pinned (trust on first use). Both are off by default.
  Trust on first use applies only to a signer you have no record of: for a
  signer your resolver holds keys for, or one with a pin, a different key in
  `pub` is refused under `pq-required`, untrusted under `auto` and never pinned.
  Together with a resolver it is accepted only when the resolver is marked
  issuer-aware (`__sm_pq_issuer_aware__ = True`): `pq_issuer_key_resolver` marks
  its resolver, a hand-written one that raises `PQKeyNotEnrolledError` may set
  the attribute, and any other resolver makes the call raise `ValueError`. The
  low-level `sm_aae.pq.check` applies the same guard, and treats any truthy
  switch as asking for trust on first use. The marker is a promise about
  behaviour. `functools.partial`, a lambda and a bound method that wrap a marked
  resolver drop the marker, so the call then raises. `functools.wraps` /
  `update_wrapper` and `functools.lru_cache` copy it, so such a wrapper must keep
  the contract: never swallow `PQKeyNotEnrolledError`, and never return `None`
  for a signer the resolver holds keys for. Asked about an unknown `kid` of an
  enrolled signer, the helper's resolver raises `PQKeyNotEnrolledError`: under
  `auto` the envelope is then accepted on its Ed25519 signature as
  `not-checked` / `key-untrusted`; under `pq-required` it is rejected.
- **Do not enrol signers by trust on first use if they may have issued envelopes
  with 0.1.0.** 0.1.0 signed whatever `params` held, so in an envelope it issued
  from a requester's `params`, the requester may have placed a container signed
  with its own ML-DSA key. No envelope says which version issued it. With
  `pq_trust_inline_pub=True` and no resolver, enrolling such a signer from its
  envelopes can pin the requester's key. Enrol through `pq_key_resolver` or a
  verified key-binding object instead.
- **A binding is only as good as the record of it made before Ed25519 is
  broken.** Pin or log the ML-DSA keys of your signers early.
- **Size.** One ML-DSA-65 signature adds about 7.3 KB to an envelope, or about
  4.6 KB with `include_pq_pub=False` (the verifier then needs the key from its
  resolver or a pin). Carry hybrid envelopes in a message body, not in an HTTP
  header.
- **Not byte-reproducible.** ML-DSA signing is randomized, so issuing the same
  hybrid envelope twice gives two different envelopes. Issue once; chain to what
  was issued. Envelopes without `pq_signer` are byte-for-byte what 0.1.0
  produced.

## Evidence references (optional)

An envelope can commit to the document behind its outcome, and to the request it
answers (SPEC §8). The document travels beside the envelope:

```python
from sm_aae import EvidenceRef, issue_envelope, verify_evidence

document = {"rule": "release-window", "outcome": "COMPLIANT"}
ref = EvidenceRef.for_document(
    document, type="example/1", audience="deployer", nonce="n-0123456789abcdef"
)
env = issue_envelope(
    sk,
    agent_id="agent-1",
    verb="deploy",
    resource="service-a",
    params={"version": "1.2.0"},
    policy_id="rule:release-window",
    outcome="authorized",
    prev_hash=None,
    issued_at="2026-12-09T10:00:00Z",
    evidence=ref,
)

check = verify_evidence(env, document, audience="deployer", nonce="n-0123456789abcdef")
assert check.ok, check.reasons
```

`verify_evidence` checks the envelope, the reference, the digest, and that the
audience and nonce are the ones the relying party expects. It does not read the
document: whether the document supports the outcome is checked by the rules for
its `type`. A verifier that does not know the extension still verifies the
envelope.

## Public API

| Function | Purpose |
|---|---|
| `issue_envelope(signing_key, *, …, pq_signer=None, include_pq_pub=True)` | Build and sign a complete envelope. |
| `verify_envelope(candidate, *, pq_policy="auto", …) -> bool` | Structural + signature check; never raises. |
| `verify_envelope_detailed(candidate, *, pq_policy="auto", …) -> VerifyResult` | The same check, reporting the Ed25519 and post-quantum outcomes separately. |
| `strip_reserved(params) -> (dict, bool)` | `params` without the reserved members, and whether one was there; issue a requester's decision with the result. |
| `EvidenceRef.for_document(document, *, type, audience, nonce)` | A reference that commits an envelope to `document` for one request; pass it to `issue_envelope(..., evidence=)`. |
| `verify_evidence(envelope, document, *, audience, nonce, type=None, …) -> EvidenceCheck` | Whether the envelope verifies and commits to this document for this audience and nonce; never raises on bad input. |
| `evidence_ref(envelope)` / `evidence_problem(envelope)` | The envelope's reference, or why it has none. |
| `load_document(text) -> dict` | Parse a received evidence document with `sm-signing`'s strict reader, refusing what JSON readers disagree on. |
| `evidence_digest(document) -> str` | `sha256:` and the hex SHA-256 of the document's RFC 8785 (JCS) bytes, the same in every language. |
| `envelope_hash(envelope) -> str` | SHA-256 of the signed envelope (what `prev_hash` points at). |
| `canonical_bytes(envelope) -> bytes` | The exact bytes the Ed25519 signature covers. |
| `order_chain(envelopes, *, pq_policy="auto", …) -> list \| None` | The agent's unique causal chain, or `None`. |
| `pq_signing_input(envelope) -> bytes` | The exact bytes an ML-DSA key signs for a hybrid envelope. |
| `pq_subject(pubkey) -> str` | The name a signer's ML-DSA key is pinned under. |
| `pq_available() -> bool` | Whether the `pq` extra is installed. |
| `ed25519_key_problem(public_key) -> str \| None` | Why a key cannot name a signer (small order, non-reduced, wrong length). |
| `is_rfc3339(value) -> bool` | Whether a timestamp is the RFC 3339 `date-time` `issued_at` must be. |

## Where it fits

`sm-aae` is the per-action authorization primitive in a small family of agent
evidence tools:

- [**sm-arp**](https://github.com/Sharathvc23/sm-arp) — receipts: *what an agent did*.
- [**sm-parc**](https://github.com/Sharathvc23/sm-parc) — portable reputation over those receipts.
- **sm-aae** (this) — *what an agent may do*, and the refusals.

It complements static agent facts (claims about *who an agent is*) with a
dynamic, signed record of *a decision taken about an agent's action at a moment
in time*. See [`SPEC.md`](SPEC.md) for the normative wire format,
[`WHITEPAPER.md`](WHITEPAPER.md) for the argument, and
[`THREATMODEL.md`](THREATMODEL.md) for what it does and does not defend.

## Development

```bash
pip install -e ".[dev,pq]"
ruff check . && ruff format --check . && mypy sm_aae && coverage run -m pytest && coverage report
```

Without the `pq` extra the post-quantum tests are skipped and everything else
runs. CI sets `SM_AAE_REQUIRE_PQ=1`, which turns a missing extra into a failure
instead of a skip. Stored test vectors are in `vectors/` ([`SPEC.md`](SPEC.md)
§5, §7.11).

## License

MIT. See [LICENSE](LICENSE).

---

Built at [labs.stellarminds.ai](https://labs.stellarminds.ai).

*First published: 2026-07-04 | Last modified: 2026-12-06*
