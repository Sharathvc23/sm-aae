# AAE — Attested Action Envelope — Working Draft

**Version:** v0.3 · **Status:** working draft, documents the format the reference
implementation (`sm-aae`) produces and verifies. Offered for review; not a
normative standard.

v0.2 added one optional extension, post-quantum signatures (§7), and v0.3 adds
another, evidence references (§8). The envelope format of v0.1 is unchanged:
every v0.1 envelope is a v0.3 envelope, and an envelope that uses either
extension is still a valid v0.1 envelope (§6).

> The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY are to be
> interpreted as in [RFC 2119] when in all capitals.

## 1. Scope and non-goals

### 1.1 Scope

An **Attested Action Envelope (AAE)** is the atomic, signed, machine-verifiable
record that an autonomous agent's action was evaluated against a policy at a
point in time, together with the verdict. It binds: **who** asked (`agent_id`),
**what** (`action`), **which policy decided** (`policy_id`), **the verdict**
(`outcome`), **how it links** to the agent's prior envelope (`prev_hash`),
**when** (`issued_at`), and **by whose key** (`sig` + `pubkey`).

A refusal is in scope and first-class: a `denied` verdict yields a fully signed
envelope, so "this request was refused, under this policy, at this point in the
agent's history" is provable from the envelope and its chain — not inferred from
an absence.

### 1.2 Non-goals

This specification does **not** define: how policies are written or evaluated
(the caller supplies `policy_id` and `outcome`); identity issuance or key
distribution; transport; storage or indexing; or rendering.

### 1.3 Audiences

Implementers of the envelope library; auditors verifying an agent's authorization
history; systems that gate agent actions and want a signed record of every
decision including refusals.

## 2. Relationship to other specifications

An AAE is the *per-action* complement to *per-agent* claims. Static agent facts
describe who an agent is and what it is capable of; an AAE records a **decision
taken about a specific action** at a moment in time. In the agent-evidence family
it sits alongside receipts (which record what an agent *did*, after the fact) as
the record of what an agent *may do*, decided before the fact.

## 3. The envelope (normative)

An envelope is a JSON object with **exactly** these eight members:

| Member | Type | Requirement |
|---|---|---|
| `agent_id` | string, non-empty | REQUIRED |
| `action` | object `{verb: string, resource: string, params: object}` | REQUIRED; exactly these three members |
| `policy_id` | string | REQUIRED |
| `outcome` | string, one of `authorized` \| `denied` \| `conditional` | REQUIRED |
| `prev_hash` | string (64-char lowercase hex SHA-256) or `null` | REQUIRED; `null` only for an agent's first envelope |
| `issued_at` | string, RFC 3339 `date-time` (§3.4) | REQUIRED; supplied by the issuer, validated by parsing |
| `sig` | string (128-char hex Ed25519 signature) | REQUIRED |
| `pubkey` | string (64-char hex, raw 32-byte Ed25519 public key) | REQUIRED |

A document with any additional member, any missing member, a malformed `action`,
or an `outcome` outside the closed set is **not** an envelope and MUST fail
verification.

`params` is the one open object of the envelope: its members are chosen by the
issuer. Two member names in it are reserved: `stellarminds.ai.hybrid_signatures`
(§7) and `stellarminds.ai.evidence` (§8). An issuer MUST NOT use either name for
anything else, and MUST refuse caller-supplied `params` that contain one, whether
or not the issuer is adding that extension: the only value it may sign under
such a name is one it built itself (§7.3, §8.2). `params` often describes what a requester
asked for, so an issuer that copies a requester's `params` removes those members
first and then issues its decision as usual. A requester that sends a reserved member
MUST NOT be able to stop its own denial from being recorded: removing the member
and issuing the denial is the expected outcome, not refusing to issue anything
(the reference library provides `strip_reserved`, §7.12).

### 3.1 Canonicalization

The signing input is the JSON serialization of the envelope **with the `sig`
member removed**, using: keys sorted lexicographically at every level; the
compact separators `","` and `":"` (no insignificant whitespace); UTF-8
encoding. `params` values MUST be JSON-serializable. Implementations MUST produce
byte-identical canonical bytes for equal envelopes.

So that an independent implementation produces the same bytes, the serialization
is exactly the following (it is what the reference implementation has produced
since 0.1.0):

- **Member order.** Object members are sorted by key, comparing keys as sequences
  of Unicode code points. (RFC 8785 compares UTF-16 code units instead; the two
  orders differ only when a key contains a character above U+FFFF.)
- **Strings.** `"` and `\` are written `\"` and `\\`; backspace, form feed, line
  feed, carriage return and tab are written `\b`, `\f`, `\n`, `\r`, `\t`; every
  other character outside U+0020 to U+007E (the remaining control characters,
  U+007F and every non-ASCII character) is written as `\u` and four lower-case hex
  digits, a character above U+FFFF as its UTF-16 surrogate pair. `/` is not
  escaped. The canonical bytes are therefore always ASCII. (RFC 8785 writes U+007F
  and non-ASCII characters as raw UTF-8.)
- **Numbers.** Whether a number is an integer is decided by how it is written in
  JSON, not by its value. A number written with neither a fraction (`.`) nor an
  exponent (`e` or `E`) is an **integer**; a number written with either is a
  **float**, even when its value is whole (`1.0`, `1e2`). An integer is written in
  decimal, with `-` for a negative value and no leading zeros, at any magnitude
  (so `-0` is written `0`). A float is read as the nearest IEEE 754 double and
  written as Python's `repr` of that double (for example `1.0`, `1e-07`,
  `1e+16`), which is not the RFC 8785 form; that form always contains `.` or `e`,
  so a float stays a float when the canonical bytes are read again. A verifier
  MUST keep the distinction when it parses an envelope: a JSON reader that turns
  `1.0` into the integer `1`, or `1` into the double `1.0`, computes different
  bytes and the signature fails. In the reference implementation the two kinds
  are Python's `int` (not `bool`) and `float`, which is what Python's `json`
  module produces from the two spellings. NaN and the infinities are not JSON: an
  issuer MUST refuse them and a verifier MUST reject an envelope that contains
  them.
- **Object keys** are strings. An issuer MUST refuse `params` that contain an
  object, at any depth, with a key that is not a string.
- `true`, `false` and `null` as written.

For `params` that contain only strings in U+0020 to U+007E, integers of magnitude
at most 2^53 − 1, booleans, null, and objects and arrays of these, the canonical
bytes are identical to RFC 8785. An issuer that wants its envelopes verified by
tools built on RFC 8785 keeps `params` within that set. An issuer SHOULD NOT put
floats in `params`: many JSON readers do not keep the integer and float
distinction above, and the envelope then fails to verify with them.

### 3.2 Signature

`sig` is the Ed25519 signature ([RFC 8032]) over the canonical bytes (§3.1),
hex-encoded. `pubkey` is the raw 32-byte Ed25519 public key, hex-encoded. A
verifier MUST recompute the canonical bytes and verify `sig` under `pubkey`; any
mismatch MUST yield failure, and hostile input MUST NOT raise.

An envelope MAY carry post-quantum signatures in addition (§7). They do not
replace `sig`, and they change nothing in this section: `sig` is computed and
verified in the same way whether or not they are present.

A verifier MUST reject an envelope whose `pubkey` is one of the 14 encodings of
an edwards25519 point of small order (order 1, 2, 4 or 8) or whose y-coordinate is
not reduced (y ≥ 2^255 − 19), before it checks `sig`. Under a small-order key one
signature made without any private key verifies every envelope; a non-reduced key
is a second spelling of another key.

### 3.3 Envelope hash and the chain

The **envelope hash** is the lowercase-hex SHA-256 ([FIPS 180-4]) of the JSON
serialization of the **full** envelope (including `sig`) under the §3.1 key
ordering and separators. A successor envelope's `prev_hash` MUST equal the
envelope hash of the agent's immediately preceding envelope. Because the hash
covers `sig`, the chain commits to the signed artifacts themselves.

### 3.4 `issued_at`

`issued_at` MUST be an RFC 3339 §5.6 `date-time`: `YYYY-MM-DD`, `T`, `hh:mm:ss`,
an optional fraction of any number of digits, then `Z` or `+hh:mm` / `-hh:mm`
(`T` and `Z` may be lower case). The date, time and offset MUST be valid; an
offset's hour is 00 to 23 and its minute 00 to 59, so `+05:60` and `+24:00` are
refused. A leap
second (`:60`) is refused, because it cannot be checked without a table of leap
seconds. Other ISO 8601 forms (a date alone, week or ordinal dates, the basic
format, a space for `T`, an offset without a colon, a missing offset) are not
RFC 3339 and are rejected by issuers and verifiers alike.

## 4. Verification (normative)

A verifier of a single envelope MUST perform §3 structural validation and §3.2
signature verification. A verifier that implements §7 then applies its policy to
the envelope's post-quantum signatures (§7.4).

A verifier of an agent's **chain** — an unordered set of that agent's envelopes —
MUST return the unique genesis-first ordering, or reject the set, as follows. The
set is rejected if: any envelope fails single-envelope verification; more than one
distinct `agent_id` appears (a `prev_hash` referencing another agent's envelope is
a foreign-chain splice); more than one distinct `pubkey` appears (every envelope of
a chain MUST be signed by the same Ed25519 key, compared as the raw key bytes, so
upper- and lower-case hex name one key; a matching `agent_id` does not make
envelopes signed by different keys one chain); there is not exactly one envelope
with `prev_hash = null`;
any non-null `prev_hash` names no envelope in the set (a gap, including a deleted
interior link); two envelopes share a `prev_hash` (a fork); any two envelopes are
duplicates; or the reconstructed chain does not include every envelope in the set.
A chain verifier that implements §7 applies one policy, with the same keys, to
every envelope of the set.

## 5. Conformance

An implementation conforms if, for every envelope it accepts, an independent
implementation of §3–§4 accepts it, and vice versa. The reference implementation
is [`sm-aae`](https://github.com/Sharathvc23/sm-aae).

§7 is optional and is not part of this criterion. An implementation of §7
conforms to §3–§4 under its policy `classical`, which ignores the extension. Under
its other policies it rejects some envelopes that §3–§4 accept: those whose
post-quantum signatures are present and wrong, or absent where the verifier
requires them. `vectors/aae/0.1/` holds plain envelopes that every implementation
reproduces byte for byte; the vectors of §7 are separate (§7.11).

## 6. Versioning

This document is v0.3. Additive changes that keep every v0.1 envelope valid are
minor revisions. A change to the field set, the canonicalization, or the
signature scheme is a new major version.

An envelope carries no version member, and v0.2 adds none. v0.2 changes nothing
in §3: the eight members, the canonicalization, the Ed25519 signature and the
envelope hash are those of v0.1. It adds one rule to §4: the envelopes of a chain
are signed by one Ed25519 key, so a set that v0.1 ordered although its envelopes
carry different `pubkey` values is rejected. What v0.2 adds is §7,
which reserves one member name inside `params`. A v0.1 envelope that already used that exact name for
something else is the only v0.1 envelope a v0.2 verifier treats differently: it
is still accepted under the policy `classical`, and rejected under the other two
as a malformed container.

v0.3 changes nothing in §3 or §4. It reserves a second member name inside
`params` (§8). A verifier that does not know §8 still verifies an envelope that
uses it: the member is ordinary `params` to it, covered by the signatures like
any other. A v0.2 envelope that already used that exact name is not treated
differently by §4; it fails only the evidence check of §8.3, which a v0.2
envelope was never asked to pass.

## 7. Post-quantum signatures (optional)

### 7.1 Purpose and compatibility

An envelope is an audit record. It is kept for a long time, and its signature
has to be checked years after it was made. An attacker with a large enough
quantum computer could forge Ed25519 signatures. This section lets an issuer add
a post-quantum signature, ML-DSA ([FIPS 204]), next to the Ed25519 signature, and
lets a verifier say what it requires of that signature.

- `sig` and `pubkey` are not removed, replaced or changed.
- The signer is still named by its Ed25519 key.
- An envelope that verifies today keeps verifying, with one exception: a v0.1
  envelope whose `params` already used the reserved member name is judged as a
  hybrid envelope (§6).

Hashing is out of scope. SHA-256 is used exactly as in §3.

**Where the signatures go.** A v0.1 verifier rejects an envelope with a ninth
member, and an `action` with a fourth member (§3). The only object it leaves
open is `action.params`. The signatures are therefore carried there, under the
reserved member name `stellarminds.ai.hybrid_signatures`. An envelope that
carries them (a **hybrid envelope**):

- has exactly the eight members of §3, and an `action` of exactly three;
- has a `sig` computed exactly as in §3.1–§3.2, over bytes that include the
  reserved member, so the Ed25519 signature covers the post-quantum signatures;
- has an envelope hash and chain links computed exactly as in §3.3.

A verifier that does not implement this section accepts a hybrid envelope on its
Ed25519 signature, as it accepts any other envelope. No verifier has to be
upgraded before an issuer starts issuing hybrid envelopes. Two things follow
from this placement and are stated here plainly:

- **The reserved member is not an action parameter.** A consumer that
  interprets, displays or compares `params`, for example to check that an
  envelope authorizes the request in front of it, MUST disregard that member.
  A consumer written for v0.1 that compares `params` for exact equality sees one
  more member in a hybrid envelope and has to be updated before the issuers it
  relies on turn the extension on.
- **A verifier that does not implement this section checks nothing about the
  post-quantum signature.** It gives the assurance of v0.1 and no more.

### 7.2 The container

The value of the reserved member is the **container**:

```json
"action": {
  "verb": "spend",
  "resource": "treasury",
  "params": {
    "amount": 100,
    "stellarminds.ai.hybrid_signatures": {
      "v": 1,
      "signatures": [
        {
          "alg": "ml-dsa-65",
          "kid": "sha256:<64 lowercase hex>",
          "sig": "<base64>",
          "pub": "<multibase>"
        }
      ]
    }
  }
}
```

| Member | Type | Requirement |
|---|---|---|
| `v` | integer | MUST be `1`. |
| `signatures` | array | MUST be a non-empty array of entries. Two entries MUST NOT name the same key. |
| `alg` | string | REQUIRED. One of `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (the ML-DSA parameter sets of [FIPS 204]). `ml-dsa-65` is the default and RECOMMENDED. Any other value, `ed25519` included, is an unknown `alg`. |
| `kid` | string | REQUIRED. `sha256:` followed by the lowercase hex SHA-256 of the raw public key bytes. |
| `sig` | string | REQUIRED. Standard base64 with padding ([RFC 4648] §4) of the raw ML-DSA signature. |
| `pub` | string | OPTIONAL. The public key: multibase (base58btc, leading `z`) of `varint(multicodec) ‖ raw public key`, with multicodec `0x1210` for `ml-dsa-44`, `0x1211` for `ml-dsa-65` and `0x1212` for `ml-dsa-87`. When it is absent the verifier needs the key from elsewhere (§7.4). When it is present it is a convenience, not a credential: a key that only `pub` vouches for does not satisfy `pq-required` (§7.4). |

Whatever value sits under the reserved member is the container. A value that is
not a well-formed version 1 container, `null` included, is a malformed
container. A verifier MUST ignore container and entry members it does not know;
they are still covered by both signatures. A container is bounded (§7.8).

The other members of `params` are unaffected.

### 7.3 Signing

Signing is nested. The post-quantum signature is made first, and the Ed25519
signature is made over the result.

1. Build the envelope with the container in place. Each entry holds `alg`, `kid`
   and, if used, `pub`, and has no `sig`. The envelope has no top-level `sig`.
2. Compute `C`, the canonical bytes of §3.1, for that envelope. This is the same
   procedure the Ed25519 signature uses.
3. The **post-quantum signing input** is the 20 ASCII bytes
   `sm-signing/hybrid/v1` (the identifier of the hybrid profile this section
   follows), then one `0x00` byte, then `C`.
4. Each entry's key signs that input with ML-DSA ([FIPS 204], pure ML-DSA, empty
   context string). The base64 of the signature becomes the entry's `sig`.
5. Compute the top-level `sig` exactly as §3.2 says. Its input is the canonical
   bytes of the envelope as it now stands, the entries' `sig` values included.

Consequences:

- The ML-DSA signature covers every member the Ed25519 signature covers:
  `agent_id`, `action`, `policy_id`, `outcome`, `prev_hash`, `issued_at`,
  `pubkey`, and the entry's own `alg`, `kid` and `pub`. It does not cover the
  entries' `sig` values or the top-level `sig`.
- The Ed25519 signature covers the container, so removing or altering a
  post-quantum signature breaks the Ed25519 signature.
- ML-DSA signing is randomized by default. Signing the same content twice gives
  two different `sig` values, hence two different envelopes with two different
  envelope hashes. The determinism of §3 holds for envelopes without the
  extension only. An envelope is issued once; a successor's `prev_hash` names
  the bytes that were issued.

### 7.4 Verification

A verifier that implements this section verifies the structure and the Ed25519
signature first, as §3 requires. They MUST hold under every policy below. Then,
for each entry:

1. Find the public key, in this order:
   1. **The verifier's key resolver**: a lookup by `(issuer, alg, kid)` into the
      keys the verifier already trusts **for that signer**, for example from its
      own configuration or from key bindings it verified and recorded (§7.7).
      `issuer` is the subject of §7.7: the `did:key` of the envelope's `pubkey`.
      A key is trusted only for the signer it was registered for: a key held for
      one signer MUST NOT verify an envelope of another. A verifier that has a
      resolver MUST consult it for every entry, whether or not the entry carries
      `pub`. A key the resolver returns is the key that is used. If the entry
      also carries `pub` and `pub` is a different key, the entry fails (reason
      `key-conflict`): `pub` MUST NOT override the resolver.
   2. Otherwise **the entry's own `pub`**; but when the verifier has a resolver
      and it returns no key for this signer's `kid`, an entry that verifies under
      its own `pub` is *not checked*, reason `key-untrusted`, under `auto` as
      under `pq-required`: an unknown key is not an in-envelope key. Only the
      opt-in of §7.4 counts it.
   3. Otherwise, if the entry names the key pinned for the signer (§7.7) and the
      pin recorded the key itself, **the pinned key**.

   If none of these gives a key, the entry cannot be checked.
2. The SHA-256 of the key MUST equal `kid`, whichever source the key came from.
3. Rebuild the signing input of §7.3 from the received envelope: remove the
   top-level `sig`, remove `sig` from every entry, compute `C`, and prefix it.
4. Verify the entry's `sig` over that input with the key.

The verifier records the **key source** of each entry:

- `resolver`: the verifier's resolver returned the key;
- `pinned`: the key is the one pinned for the signer (§7.7) and did not come
  from the resolver;
- `inline`: only the envelope's own `pub` vouches for the key.

A key whose source is `resolver` or `pinned` is a **trusted key**. A key whose
source is `inline` is not. Everything in an envelope, `pub` included, was written
by whoever made the Ed25519 signature, so an in-envelope key says nothing that
the Ed25519 signature does not already say.

The outcome for the envelope is one of three states:

- **verified**: no entry failed, and at least one entry verified under a
  **trusted key** (source `resolver` or `pinned`);
- **failed**: the container is malformed (§7.2) or outside the limits of §7.8,
  an entry names an unknown `alg`, a key does not match its `kid`, `pub`
  contradicts the resolver, the resolver itself failed (§7.8), a signature does
  not verify, or the verified key is not the one pinned for the signer;
- **not checked**: none of the above failed, and no entry verified under a
  trusted key: the key or the ML-DSA implementation was not available, or the
  signature verified only under an in-envelope key (reason `key-untrusted`, key
  source `inline`). The latter holds under every policy, with or without a
  resolver, and with or without the opt-in below: a signature that verified only
  under an in-envelope key is never reported as *verified*.

A verifier that implements this section MUST make the checks that need no
cryptography (the shape and the limits of the container, `alg`, `kid` against
the key, the length of the signature) even when it has no usable ML-DSA
implementation. Only step 4 is then *not checked*.

What the verifier requires is its **policy**. The policy is chosen by the
verifier, never by the envelope. An unknown policy name is an error, not a
default.

| Policy | Rule |
|---|---|
| `classical` | The container is ignored. This is verification without the extension. The key resolver and the binding store are not consulted. |
| `auto` (default) | If a container is present and can be checked, it MUST verify: a *failed* outcome rejects the envelope. If the outcome is *not checked*, or there is no container, the envelope is accepted on its Ed25519 signature, and the verifier MUST report that the post-quantum signature was not verified. A signature that verifies only under the envelope's own `pub` does not reject the envelope here, and it is reported as *not checked*, reason `key-untrusted`, key source `inline`: it is not trusted, whether or not the verifier has a resolver. For a signer that has a pin, `auto` applies the rule of `pq-required` (§7.7). |
| `pq-required` | The outcome MUST be *verified*, and under a **trusted key**: one the verifier's resolver returned, or the one pinned for the signer. A missing container, a missing key and a missing ML-DSA implementation all reject the envelope. Fail closed. |

**The trusted-key rule of `pq-required`.** A signature that verifies only under
the envelope's own `pub` does not satisfy `pq-required`. Its entry is *not
checked*, with reason `key-untrusted`, and unless another entry verifies under a
trusted key the envelope is rejected. `pq-required` exists to resist an attacker
who can forge the Ed25519 signature. That attacker can replace the container
with one made by an ML-DSA key of their own and put that key in `pub`; the
result is consistent in every respect a verifier can check from the envelope
alone. Only a key the verifier got from somewhere else tells the two apart.

- A wrong signature under an in-envelope key still fails the envelope, so
  `pq-required` is never more lenient than `auto`.
- Without a resolver and without a pin, `pq-required` rejects every envelope.
- A verifier MAY offer an opt-in that makes an in-envelope key count under
  `pq-required`. That is trust on first use: it establishes that the holder of
  *some* ML-DSA key signed the envelope, not that the key is the signer's, and it
  adds nothing against an attacker who can forge the Ed25519 signature. The
  opt-in MUST be off by default. It changes the decision, never the report: the
  outcome MUST still be reported as *not checked*, reason `key-untrusted`, key
  source `inline`, and never as *verified*.
- **Trust on first use never overrides an enrolled signer.** The opt-in applies
  only to a signer the verifier has no record of: its resolver holds no key for
  that signer and its store holds no pin. If the resolver holds a key for the
  signer, an in-envelope key that differs from every key it holds is treated
  exactly as without the opt-in: *not checked*, reason `key-untrusted`, accepted
  on Ed25519 under `auto` (unless the signer is pinned), rejected under
  `pq-required`, and never pinned. If the signer is pinned, a different key is a
  `binding-mismatch`. A resolver says "I hold keys for this signer, but not this
  `kid`" by raising `PQKeyNotEnrolledError` (§7.10); one that answers only "no
  key" cannot tell an enrolled signer from an unknown one. The reference
  library therefore accepts the opt-in together with a resolver only when the
  resolver is marked issuer-aware (§7.12); otherwise the call is an error.

`auto` is the migration policy. For a signer without a pin it never rejects an
envelope that is valid without the extension and does not use the reserved
member, and it rejects every envelope whose post-quantum signature is present,
checkable and wrong. §7.10 states what it does not give.

**Who can place a container.** The container is inside the bytes the Ed25519
signature covers, so changing it needs the Ed25519 key, with one exception. An
issuer that did not refuse the reserved member in caller-supplied `params` (§3),
which includes every issuer built on the reference library before v0.2, signs
whatever value the caller put there. For an envelope from such an issuer,
whoever controlled `params` could have placed a container, well-formed or not,
without holding any key. A verifier does not trust such a container's key unless
its resolver or a pin vouches for it, or it has opted in to trust on first use
(§7.7).

**Chains.** A chain verifier (§4) applies one policy, with the same resolver and
binding store, to every envelope of the set, except that a pin applies from the
signer's first hybrid envelope onward (§7.7). A chain is signed by one Ed25519 key
under every policy (§4), so a resolver and a pin are consulted for one signer
throughout. Under `pq-required` a set that
contains an envelope without a post-quantum signature verified under a trusted
key is rejected. Hybrid and plain envelopes chain together: `prev_hash` is the
hash of the full signed envelope either way, so a link covers the container of
the envelope it points at.

### 7.5 A verifier that knows the policies but not the checks

A verifier may accept a policy argument without implementing §7.4. The reference
library without its optional `pq` dependency is one. Such a verifier does not
examine the container at all. It:

- MUST accept, under `auto`, what it accepts without the extension, and report
  the outcome *not checked* with reason `backend-unavailable`;
- MUST reject under `pq-required`;
- MUST NOT report *verified*;
- if it is given a binding store, MUST still honour a pin as a commitment
  (§7.7): it cannot establish that the pinned key signed, so it rejects an
  envelope from a pinned signer under `auto` as well. A missing implementation
  must not undo a pin.

### 7.6 Reporting

The result of verification MUST state, separately from the accept/reject
decision:

- whether the Ed25519 signature verified;
- whether the envelope carries a container;
- the post-quantum outcome: `verified`, `failed` or `not-checked`;
- the key source behind that outcome (§7.4): `resolver`, `pinned` or `inline`,
  or none when no key was used. `inline` means nobody but the envelope vouched
  for the key;
- whether a pin for the signer made a verified signature from the pinned key a
  requirement (§7.7);
- the reason, one of:

| Reason | Outcome | Meaning |
|---|---|---|
| `verified` | verified | A post-quantum signature verified under a trusted key (§7.4). |
| `policy-classical` | not-checked | Policy `classical`: the container was ignored. |
| `no-container` | not-checked | The envelope carries no container. |
| `key-unavailable` | not-checked | No key: the resolver had none, the entry has no `pub`, and no pin recorded one. |
| `key-untrusted` | not-checked | The signature verifies, but only under the envelope's own `pub`, which neither the resolver nor a pin vouches for (§7.4). Under every policy, and with the opt-in of §7.4 as well. |
| `backend-unavailable` | not-checked | No ML-DSA implementation is available. |
| `malformed-container` | failed | The container is not a well-formed version 1 container, or is outside the limits of §7.8. |
| `unknown-alg` | failed | An entry names an algorithm outside §7.2. |
| `kid-mismatch` | failed | `kid` is not the SHA-256 of the key supplied for it. |
| `key-conflict` | failed | The entry's `pub` is not the key the resolver returned for its `kid`. |
| `bad-signature` | failed | The signature does not verify over the signing input. |
| `binding-mismatch` | failed | The verified key is not the one pinned for the signer. |
| `invalid-subject` | failed | A binding store is used and `pubkey` cannot name a signer (§7.7). |
| `resolver-error` | failed | The key resolver failed, or returned something that is neither a key nor "no key" (§7.8). |
| `canonicalizer-error` | failed | The canonical bytes of the envelope could not be produced for the post-quantum check (§7.8). |

`not-checked` MUST NOT be reported, stored or displayed as `verified`. An
envelope accepted with `not-checked` rests on its Ed25519 signature only. That
includes an envelope whose post-quantum signature verified only under an
in-envelope key (key source `inline`): whoever can forge the Ed25519 signature
can produce one, so it is reported as `not-checked` / `key-untrusted`, never as
`verified`, under any policy.

A rejection caused by the container is reported at its own stage,
`pq_signature`, distinct from the `signature` stage of the Ed25519 check.

### 7.7 Key binding

The signer of an envelope is named by its Ed25519 key, `pubkey`. The ML-DSA key
is a second key of that signer. Three things tie it to the first.

**The envelope itself.** In every hybrid envelope the Ed25519 signature covers
`kid` (and `pub`), and the ML-DSA signature covers `pubkey`. Each key signs a
statement that names the other.

**A key-binding object.** The hybrid profile defines a standalone object, of
type `sm-signing/key-binding/v1`, that states the binding once: the Ed25519 key
as a `did:key`, the ML-DSA key, and a signature by each in the nested order of
§7.3. Both signatures MUST verify. Its serialization is defined by the profile,
not here. An issuer publishes it next to its envelopes, and a verifier checks it
before trusting the key it names.

**A binding store.** A verifier MAY keep a binding store: for each signer, one
pinned ML-DSA key (`alg`, `kid`, and the key itself when it was known) and when
the store first recorded it.

*The subject of a pin* is the Ed25519 key that verified the envelope's `sig`,
written as a `did:key`: the string `did:key:z` followed by the base58btc
encoding of the two bytes `0xed 0x01` and the 32 raw key bytes. It is derived
from the key bytes, so two spellings of `pubkey` (upper- and lower-case hex) are
one subject. A pin is tied to the key, not to `agent_id`: this specification
does not bind an `agent_id` to a key (see [`THREATMODEL.md`](THREATMODEL.md)),
and an envelope under another Ed25519 key is another signer, with no pin. When a
store is used, an Ed25519 key of small order is rejected as a subject (reason
`invalid-subject`): one constant signature verifies every message under such a
key, so it names nobody.

*A pin is a commitment.* When the store holds a pin for the envelope's signer,
then under `auto` as well as under `pq-required`:

- a signature from the pinned key MUST verify. An envelope with no container,
  one whose container was removed, and one whose entry cannot be checked (no key,
  no ML-DSA implementation) are all rejected, with the reason that applies
  (`no-container`, `key-unavailable`, `backend-unavailable`), and the verifier
  reports that a pin required the signature;
- an envelope whose only verified signatures are from other keys is rejected
  with reason `binding-mismatch`, whatever vouches for those keys;
- the pinned key is a trusted key (§7.4), and a pin that recorded the key itself
  is a source of the key for an entry without `pub`.

A store that holds no pin for the signer changes nothing. The store is not
consulted under `classical`.

*In a chain, a pin applies from the signer's first hybrid envelope onward.* A
signer that turns on post-quantum signatures partway through its history has
plain envelopes before its first hybrid one, and a pin would make each of them
fail on its own. A chain verifier (§4) that has a pin for the chain's signer
therefore applies it as follows, after the chain has been built from the set:

- every envelope from the first one that carries the reserved member, in
  genesis-first order, to the last, is held to the pin as above;
- the envelopes before it are judged as if the store held no pin for the
  signer. They are fixed by the hybrid envelope that follows them: its
  `prev_hash` names its predecessor, which names its own, and so on, and that
  hybrid envelope's `prev_hash` is covered by its verified post-quantum
  signature. None of them can be replaced without the pinned ML-DSA key;
- a chain in which no envelope carries the reserved member is held to the pin
  throughout, so a pinned signer's chain is always anchored by at least one
  envelope verified under the pinned key.

The position is decided by the chain, never by `issued_at`. A single envelope has
no position: a plain envelope of a pinned signer verified on its own is rejected
under `auto`, as above. Verify such history as a chain.

*Verification does not pin.* Checking an envelope reads the store and MUST NOT
write to it. A pin is created only by an explicit act:

- recording the key of a key-binding object after both of its signatures
  verified, or an entry made by the verifier's administrator; or
- an explicit request to pin from an envelope, which is trust on first use. If
  the signer has no pin, the envelope is accepted and **every** entry verified,
  the key of the strongest parameter set present is pinned (the first such entry
  on a tie). The choice is the verifier's: the order of the entries, which is
  the signer's, MUST NOT decide it. Under `pq-required` such a request pins only
  a key the resolver vouches for, unless the opt-in of §7.4 is also set.

**Never pin an in-envelope key.** Under any policy, a request to pin writes a pin
only for a key the verifier vouches for: one its resolver returned, or one
already pinned. A key that only the envelope's own `pub` vouches for is pinned
only when the opt-in of §7.4 is also set; that is trust on first use. Otherwise
whoever can forge the Ed25519 signature could pin an ML-DSA key of their own and
lock the real signer out. The envelope is still accepted or rejected as without
the request; the report says that no pin was written.

**Pin last.** A pin is written only after every check of the verification has
accepted the envelope. If another verification pinned a different key for the
signer in the meantime, the envelope is rejected (`binding-mismatch`).

**Pinning from a chain.** A request to pin made to a chain verifier does not
change the verdict on the chain, which is reached first against the store as it
stands. If the chain is accepted, the verifier stages the pins it would write by
verifying the envelopes from the first hybrid one onward, in genesis-first order,
under the rules above. It then verifies every envelope of the chain again, under
the chain rules, as if the staged pins were written, and writes them only if all
of them are accepted. A chain the staged pins would make fail (a plain envelope
after a hybrid one, a change of ML-DSA key within the chain) writes nothing and
keeps its verdict. If another verifier pins a different key for the signer while
the chain is verified, the chain is rejected. Enrolling a signer from its chain
in this way never makes that chain fail the next time it is verified.

A key that was not verified is never pinned, and nothing is pinned from an
envelope that is not accepted. One key per signer. Replacing a pinned key
(rotation) is an administrative act outside this specification. Pinning MUST be
atomic: of several concurrent attempts to pin different keys for one signer that
has no pin, exactly one succeeds.

**Limitation.** Once Ed25519 is breakable, a binding is only as good as the
record of it made **before** that point. An attacker who can forge Ed25519
signatures can produce a hybrid envelope, or a key-binding object, that ties an
ML-DSA key of its own to any Ed25519 key. Nothing inside the object
distinguishes it from a genuine one. What distinguishes them is a record that
predates the break: a pin in the verifier's store, or an entry in a log the
verifier trusts. Bindings SHOULD therefore be pinned or logged early, while
Ed25519 still holds. `issued_at`, or any other timestamp inside a signed object,
MUST NOT be used as that record. The same holds for the first pin: pinning a key
for a signer the verifier has no record of takes the first key it is shown,
which is why pinning is an explicit act and not a side effect of verification.
Trust on first use from an envelope whose issuer did not refuse the reserved
member (§7.4, "Who can place a container") can pin a key chosen by whoever
supplied that envelope's `params`. Nothing in an envelope says which version
issued it, so a verifier cannot pick those envelopes out. Trust on first use
from envelopes (the opt-in of §7.4 with no resolver) is therefore **unsafe for
any signer that may have issued envelopes with v0.1 from caller-supplied
`params`**. Enrol such a signer through the resolver or a verified key-binding
object, never from its envelopes.

### 7.8 Limits and hostile input

Everything in a container is controlled by whoever sends the envelope. A
verifier MUST bound it before decoding anything. Each limit is checked on the
value as received; a value over its limit is rejected without being decoded, as
a *failed* outcome with reason `malformed-container`. The limits are sized from
the largest legitimate value, that of `ml-dsa-87` (public key 2,592 bytes,
signature 4,627 bytes).

| What | Limit | Largest legitimate value |
|---|---|---|
| entries in `signatures` | 8 | — |
| `pub`, characters | 4,096 | 3,544 (`ml-dsa-87`) |
| `sig`, characters | 8,192 | 6,172 (`ml-dsa-87`) |
| `kid`, characters | exactly 71 | 71 |
| nesting of objects and arrays inside the container, the container being level 1 | 32 | 3 |
| objects and arrays in the container, in total | 1,024 | 3 to 10 |

The nesting limits apply to the members a verifier does not know (§7.2), which
it must still carry into `C`. An issuer MUST NOT produce a container outside
these limits.

Verification MUST return a verdict, and MUST NOT fail with an error, for
anything the sender of an envelope controls: any shape, type, size or depth of
container or entry. The same holds for the verifier's own key resolver, because
it runs on the sender's data: if the resolver fails, or returns something that
is neither a key nor "no key", the entry fails with reason `resolver-error`.
That rejects under `auto` as well as `pq-required`. A lookup that failed is not
a lookup that found nothing, and reading it as "no key" would turn a fault into
an accepted, unchecked envelope. Likewise, if the canonical bytes for the
post-quantum check cannot be produced, the outcome is *failed* with reason
`canonicalizer-error`.

What may still be an error is a mistake in how the verifier was called (an
unknown policy name), and a binding store that cannot be read: that says the
store is unavailable, which is not a property of the envelope, and the
verification has no verdict to give.

### 7.9 Size and transport

ML-DSA keys and signatures are large. The figures below are the bytes one
container with one entry adds to the compact JSON of an envelope.

| `alg` | Public key | Signature | Added with `pub` | Added without `pub` |
|---|---|---|---|---|
| `ml-dsa-44` | 1,312 bytes | 2,420 bytes | about 5.2 KB | about 3.4 KB |
| `ml-dsa-65` | 1,952 bytes | 3,309 bytes | about 7.3 KB | about 4.6 KB |
| `ml-dsa-87` | 2,592 bytes | 4,627 bytes | about 9.9 KB | about 6.3 KB |

A small `ml-dsa-65` hybrid envelope is about 7.7 KB of JSON with `pub` and about
5.0 KB without it. The same envelope without the extension is about 0.4 KB.

This specification defines no transport (§1.2), but envelopes are sometimes
carried in HTTP header fields. Servers and intermediaries commonly limit the
whole header section to 8 KiB or less.

- A hybrid envelope SHOULD be carried in a message body, not in a header field.
- A hybrid envelope that includes `pub` SHOULD NOT be carried in a header field.
  It exceeds common limits on its own (about 10.2 KB once base64url-encoded).
- If a hybrid envelope has to be carried in a header field, the issuer SHOULD
  omit `pub`. The verifier then needs the key from its resolver or from a pin
  that recorded it (§7.4). Even so, an `ml-dsa-65` envelope is about 6.6 KB once
  base64url-encoded, so the deployment has to confirm its limits end to end.
  Carrying the envelope hash in the header and the envelope in the body avoids
  the problem.
- An ML-DSA public key SHOULD NOT be used as an identity in a header field. The
  signer stays named by its Ed25519 key.

### 7.10 Security considerations

**What `auto` does and does not give.** Under `auto`, an attacker who can forge
the Ed25519 signature has two moves. They can remove the container and re-sign:
the result is an ordinary envelope, accepted with "no container". Or they can
replace the container with one made by an ML-DSA key of their own: the result is
accepted, with the post-quantum signature reported as *not checked*
(`key-untrusted`, key source `inline`), never as *verified*. `auto` therefore does not
protect against an Ed25519 forger. It detects a post-quantum signature that is
present and wrong, and it lets hybrid and plain envelopes coexist during
migration. Two things do protect against that attacker:

- `pq-required`, because it accepts only a trusted key (§7.4). It needs a
  resolver or a pin to accept anything at all.
- A pin (§7.7), which closes both moves for the pinned signer under `auto` as
  well.

Both rest on a record the verifier made before the forgery became possible
(§7.7, Limitation).

**A trusted key is trusted for one signer.** The resolver is asked
`(issuer, alg, kid)` and sees who signed. A verifier whose resolver holds the
keys of several signers MUST NOT accept, under any policy, an envelope under one
signer's Ed25519 key as verified by another signer's ML-DSA key. A resolver
that holds keys for the signer and is asked about another `kid` MUST NOT answer
"no key" as if it had never heard of the signer: it raises
`PQKeyNotEnrolledError` (the entry is then *not checked*, `key-untrusted`, and the
opt-in of §7.4 does not apply to this signer), or returns the signer's key, in
which case the entry fails (`kid-mismatch`). A resolver that returns one key per
signer for any `kid` rejects a genuine envelope whose signer signed it with two
or more ML-DSA keys (§7.2 allows several entries), because the entry of the key
it does not know fails. A verifier whose signers issue with several keys needs a
resolver that holds all of them for that signer and looks them up by
`(issuer, kid)`, raising `PQKeyNotEnrolledError` for any other `kid` of that
signer; `pq_issuer_key_resolver` builds one. A pin ties one ML-DSA key to one
Ed25519 key in the same way.

**Fail closed.** An entry the verifier cannot evaluate is not a verified
signature. An unknown `alg`, a malformed or oversized container, a `pub` that
contradicts the resolver and a resolver that fails are failures under `auto` and
`pq-required`; they are never skipped. Under `pq-required`, anything short of a
signature verified under a trusted key rejects. For a signer with a pin the same
holds under `auto`, including when the verifier has no ML-DSA implementation at
all (§7.5).

**Downgrade by the verifier.** A verifier that silently falls back from
`pq-required` to `auto`, or from `auto` to `classical`, defeats the extension.
Implementations MUST treat an unknown policy name as an error and MUST NOT
change policy based on anything in the envelope. The same goes for the two
switches that widen what a verifier accepts or records, the opt-in for
in-envelope keys (§7.4) and the request to pin (§7.7): each is off unless the
verifier's own configuration turns it on.

**What the extension does not change.** The boundaries of
[`THREATMODEL.md`](THREATMODEL.md) apply unchanged. A post-quantum signature
says who signed the envelope. It does not make the verdict the right one, the
timestamp true, or an `agent_id` the property of a key.

### 7.11 Vectors

The vectors of this section are in `vectors/aae/0.1-pq-signatures/`, apart from
the plain corpus in `vectors/aae/0.1/`. ML-DSA signing is randomized, so they
are stored and cannot be regenerated byte for byte. Each file is a JSON object:

| Member | Meaning |
|---|---|
| `profile` | `"pq-signatures"`. |
| `envelope` | The envelope under test. |
| `expected_outcome` | The verdict of a verifier that does **not** implement this section (equivalently, of the policy `classical`): `verify_pass` or `signature_fail`. |
| `expected_pq` | The verdict of a verifier that implements this section and has a working ML-DSA implementation, in the vector's **base configuration** (below). One entry per policy, `auto` and `pq-required`, each holding `outcome` and, where the Ed25519 signature verified, `pq_status`, `pq_reason` and, where a key was used, `pq_key_source` (§7.6). `outcome` adds `pq_signature_fail`: a rejection at the `pq_signature` stage. |
| `pq_public_keys` | Optional. `{ "<signer did:key>": ["<multibase public key>", …] }`: the keys the verifier trusts, each for one signer, as its key resolver holds them. The signer is the `did:key` of an envelope's `pubkey` (§7.7). |
| `pq_variants` | Optional. `{ "<name>": { … } }`: the same envelope judged by a verifier that is configured differently. Each variant states its whole configuration (`pq_public_keys`, `pq_pinned_keys`, `pq_trust_inline_pub`) and its own `expected_pq`. |
| `pq_signing_input_sha256` | Optional. Hex SHA-256 of the ML-DSA signing input (§7.3), for debugging canonicalization separately from ML-DSA. |
| `private_keys` | `issuer`: the Ed25519 seed; `pq_issuer`: the ML-DSA-65 seed that signed; `other_issuer`, where present, the Ed25519 seed of a second signer named in `pq_public_keys`. All 32 bytes, hex. Test material. |
| `chain`, `expected_chain` | In the chain vectors: a set of envelopes and, per policy, its genesis-first order as indexes into `chain`, or `null` where the set is rejected, in the vector's base configuration. |
| `expected_chain_0_1_0` | Optional, in a chain vector whose verdict under `classical` differs from that of v0.1: the order the v0.1 verifier gives. It records the change of §6; a v0.2 verifier does not reach it. |

A configuration is made of three things, each absent unless stated:
`pq_public_keys` (a key resolver over exactly these keys), `pq_pinned_keys`
(a binding store that holds exactly these pins,
`{ "<subject>": { "alg", "kid", "pub" } }`, before the envelope is verified) and
`pq_trust_inline_pub` (`true`: the opt-in of §7.4). The base configuration of a
vector is its top-level `pq_public_keys` if it has that member, and nothing
else. A vector that carries its key in `pub` and has no `pq_public_keys` is
therefore verified by a verifier with no key of its own: such a verifier MUST
report `pq_status` `not-checked`, `pq_reason` `key-untrusted` and
`pq_key_source` `inline`, accepting it under `auto` and rejecting it under
`pq-required`.

Every verifier, with or without this section, MUST reach `expected_outcome` on
every vector under the policy `classical`. This is the compatibility statement
of §7.1 in testable form.

### 7.12 Reference implementation

In the reference library the extension needs the optional `pq` dependency
(`pip install 'sm-aae[pq]'`, which installs `sm-signing[pq]`: `sm-signing`, a core
dependency since 0.4, together with a cryptography release that has ML-DSA).

- `issue_envelope(..., pq_signer=signer, include_pq_pub=True)` issues a hybrid
  envelope.
- `verify_envelope(candidate, pq_policy="auto", pq_key_resolver=None,
  pq_binding_store=None, pq_trust_inline_pub=False, pq_pin_new=False)` applies
  §7.4 and §7.7 and returns the decision. `verify_envelope_detailed` takes the
  same arguments and returns the report of §7.6. `order_chain` takes them too
  and applies the chain rules of §7.7; its `pq_pin_new` stages pins and writes
  them only if every member of the chain is accepted under them.
  - `pq_key_resolver(issuer, alg, kid)` returns the raw public key bytes of a key
    the verifier trusts for `issuer` (`pq_subject(pubkey)` of the envelope being
    checked), or `None`. It raises `PQKeyNotEnrolledError` for a `kid` that is
    none of the keys it holds for `issuer`, and `PQKeyIssuerError` for a key it
    holds for another signer (the envelope is then rejected, `resolver-error`).
    `pq_issuer_key_resolver({did_key: [multibase key, ...]})` builds one that does
    all of this. A resolver that cannot be called with three arguments is refused
    with `TypeError`.
  - `pq_binding_store` is the store of §7.7. It is looked up under
    `pq_subject(pubkey)`.
  - `pq_trust_inline_pub=True` is the opt-in of §7.4. Together with a resolver
    it is accepted only when the resolver is marked issuer-aware: its attribute
    `__sm_pq_issuer_aware__` is `True` (`PQ_ISSUER_AWARE_MARKER`, tested by
    `is_issuer_aware`). `pq_issuer_key_resolver` marks the resolver it builds; a
    resolver written by hand that raises `PQKeyNotEnrolledError` as required may
    set the attribute itself. Any other combination raises `ValueError` when the
    function is called, under every policy, before anything is examined. With no
    resolver the opt-in is pure trust on first use.
    The low-level check (`sm_aae.pq.check`) applies the same guard and treats
    any truthy value of the switch as the opt-in. The marker is a promise about
    behaviour that travels with the function object: `functools.partial`, a
    lambda and a bound method that wrap a marked resolver do not carry it, so the
    call raises; `functools.wraps`, `update_wrapper` and `lru_cache` copy it, so a
    wrapper built that way must keep the contract (never swallow
    `PQKeyNotEnrolledError`, never return `None` for a signer it holds keys for)
    or must not keep the marker. For an unknown `kid` of an enrolled signer the
    reference resolver raises `PQKeyNotEnrolledError`, so under `auto` the
    envelope is accepted on its Ed25519 signature as `not-checked` /
    `key-untrusted`, and under `pq-required` it is rejected.
  - `pq_pin_new=True` is the explicit request to pin of §7.7. It needs a store,
    and pins only a key the resolver or an existing pin vouches for unless
    `pq_trust_inline_pub=True` is also set.
- The report carries `ok`, `stage`, `detail`, `classical_ok`, `pq_present`,
  `pq_status`, `pq_reason`, `pq_detail`, `pq_key_source` (`"resolver"`,
  `"pinned"`, `"inline"` or `None`), `pq_pin_required` and `pq_verified`.
  `pq_verified` is `True` only for `pq_status == "verified"` with key source
  `"resolver"` or `"pinned"`, `False` for `"failed"`, and `None` otherwise. A
  post-quantum rejection has `stage == "pq_signature"`.
- `strip_reserved(params)` returns `(clean, removed)`: a copy of `params`
  without the reserved member of §3, and whether it was there. An issuer that
  copies a requester's `params` issues its decision, a denial included, with
  `clean`.
- `pq_signing_input(envelope)` returns the signing input of §7.3.

Without the `pq` dependency the library behaves as §7.5 describes, and issuing a
hybrid envelope raises an error that names the dependency. An exception raised
by the binding store itself is not turned into a verdict (§7.8).

## 8. Evidence references (optional)

### 8.1 Purpose

An envelope records what was decided. It does not say why. The reason is a
document produced by whatever made the decision, for example a compliance
evaluation. This section lets an envelope commit to such a document, and to the
request it answers, without changing the eight members and without defining the
document. Different deciders produce different documents; the reference says
which kind with `type`, and the format of each kind is defined elsewhere.

### 8.2 The reference

The reference is the value of the reserved member
`action.params["stellarminds.ai.evidence"]`: an object with exactly these four
members, all strings.

| Member | Rule |
|---|---|
| `type` | 1 to 64 characters of ASCII letters, digits, `.`, `-` and `/`, starting with a letter or digit. Names the kind of document, for example `locp-verdict/1`. |
| `digest` | `sha256:` followed by the 64 lower-case hex digits of the SHA-256 of the document's canonical bytes. |
| `audience` | 1 to 256 characters, no control characters. The party the decision was made for. |
| `nonce` | 16 to 256 characters, no control characters. A challenge chosen by that party, so the envelope answers one request. |

The document is a JSON object. Since v0.4 its canonical bytes are the **JSON
Canonicalization Scheme, RFC 8785 (JCS)**, as `sm-signing` writes it (its SPEC §9):
members sorted by the UTF-16 code units of their names, no insignificant whitespace,
strings and numbers written as ECMAScript writes them, encoded as UTF-8. JCS gives the
same bytes in every language. (v0.3 used the form of §3.1, Python's `json` with ASCII
escaping, which other languages do not reproduce; a v0.3 digest of a document that holds
non-ASCII text, U+007F, a non-integer number, an integral float such as `1.0` or an
integer outside ±(2^53−1) differs from the v0.4 digest. The envelope itself, §3.1, is unchanged.) In addition:

- every string, and every object key, is a sequence of Unicode scalar values:
  a lone surrogate (`\ud800` to `\udfff` unpaired) is refused;
- no object has two members with the same name. JSON readers disagree on which
  of two duplicates they keep, so two verifiers could hash or read different
  values from the same bytes. A verifier MUST refuse a document or a reference
  with duplicate member names;
- an integer that a double cannot hold, written so that readers would read
  different numbers (`9007199254740993`), is refused, by the reader and when
  hashing (`sm-signing` SPEC §8.3, §9.2).

A verifier SHOULD parse a received document with a reader that refuses what readers
disagree on; the reference library's `load_document` uses `sm-signing`'s strict reader,
which does.

The four strings of the reference follow the same rule on surrogates.

An issuer adds the reference itself, before signing, from a document it holds.
It MUST NOT sign a reference taken from caller-supplied `params` (§3). With
post-quantum signatures (§7) the reference is part of `params` and so is covered
by both signatures.

The document is not carried in the envelope. It travels beside it, so an
envelope stays small and the document can be withheld from parties that see
only the envelope.

### 8.3 Verification

A relying party that asked for a decision knows its own identity and the nonce
it sent. Given an envelope and a document, it accepts the evidence only when all
of these hold:

1. the envelope verifies (§4, and §7 under the policy the party uses);
2. the envelope carries the reference, and the reference is well formed (§8.2);
3. `type` is the kind of document the party expects, when it expects one;
4. `digest` is the SHA-256 of the document's canonical bytes;
5. `audience` and `nonce` equal the values the party expects. The party uses
   its own values, never ones read from the envelope. Strings are equal when
   they hold the same code points; no Unicode normalization is applied.

Passing these checks shows that the holder of the signing key issued this
outcome, for this request, on the basis of this document. It does not show that
the document is correct. Whether the document supports the outcome is checked
by the rules for its `type`.

### 8.4 Security considerations

- **Replay.** Without step 5 an envelope issued to one party, or for one request,
  could be shown to another. A party that does not send a fresh nonce gets no
  protection against replay to itself.
- **Substitution.** The digest binds the document. Any change to it, including
  the order of members in an array, changes the digest; key order and spacing do
  not.
- **Confidentiality.** The digest of a short or guessable document can be
  confirmed by guessing. A document that holds private values should commit to
  them with salts rather than include them in the clear.
- **Comparison.** Implementations should compare the digest, audience and nonce
  in constant time.

## 9. References

- [RFC 2119] Key words for use in RFCs.
- [RFC 3339] Date and Time on the Internet: Timestamps.
- [RFC 4648] The Base16, Base32, and Base64 Data Encodings.
- [RFC 8032] Edwards-Curve Digital Signature Algorithm (EdDSA).
- [FIPS 180-4] Secure Hash Standard (SHA-256).
- [FIPS 204] Module-Lattice-Based Digital Signature Standard (ML-DSA).
- [NIST IR 8547] Transition to Post-Quantum Cryptography Standards.

---

Built at [labs.stellarminds.ai](https://labs.stellarminds.ai).
