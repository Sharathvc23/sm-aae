# Threat model

What an Attested Action Envelope defends, and — just as important — what it does
not. sm-aae is a record format and its verifier; it makes narrow, checkable
guarantees and states its boundaries plainly.

## What it defends

**Field tampering.** The signature covers the canonical bytes of every field
except `sig` itself. Altering `agent_id`, `action` (any of `verb`/`resource`/
`params`), `policy_id`, `outcome`, `prev_hash`, `issued_at`, or swapping `pubkey`
invalidates the signature. `verify_envelope` returns `False`; it never raises on
hostile input.

**Structural forgery.** A document with extra fields, missing fields, a malformed
`action`, a non-hex or wrong-length `sig`/`pubkey`, an out-of-set `outcome`, or an
unparseable `issued_at` is not an envelope and fails verification.

**History tampering within an agent's chain.** `order_chain` reconstructs an
agent's unique causal order and rejects the set on:
- a **gap** — a `prev_hash` naming an envelope not present, i.e. a deleted or
  withheld interior decision;
- a **fork** — two envelopes claiming the same predecessor;
- a **foreign-chain splice** — a `prev_hash` reaching into another agent's chain
  (more than one `agent_id` in the set);
- **more than one signing key** — every envelope of a chain must carry the same
  `pubkey`, under every policy. `agent_id` is a label the issuer writes, so a
  matching `agent_id` does not make envelopes signed by different keys one chain;
- **duplicates**, or **zero/multiple genesis** envelopes.

Because `prev_hash` commits to the predecessor's full signed bytes, swapping a
signature anywhere breaks every later link.

## What it does NOT defend — stated boundaries

**Binding an agent to a key is out of scope.** Chain integrity is by *hash
commitment* and by one signing key per chain: `order_chain` rejects a set whose
envelopes carry different `pubkey` values. It does not say which key an agent
*should* have. An envelope self-verifies against its own embedded `pubkey`, so a
whole chain under some other key is a well-formed chain of that other signer.
Deciding that a chain labelled with an `agent_id` must be signed by a particular
key requires an external "expected key for this agent" check — an identity
layer's responsibility, deliberately not this library's. A consequence of the
one-key rule: an agent that rotates its Ed25519 key starts a new chain.

**Replay of a valid envelope.** An envelope is a record of a decision that was
made; presenting it again is not forgery. Consumers that derive side effects from
envelopes MUST track which they have already acted on. Out-of-sequence replay
*within a chain* is caught by `order_chain` (it manifests as a fork or duplicate);
standalone replay across contexts is the consumer's concern.

**Policy correctness.** sm-aae signs whatever `outcome` and `policy_id` the caller
supplies. It does not evaluate policy and cannot attest that the verdict was the
*right* one — only that it was decided, by the holder of `pubkey`, at `issued_at`,
and recorded immutably.

**Timestamp truth.** `issued_at` is validated as well-formed RFC 3339 but is
caller-asserted. sm-aae does not provide a trusted clock.

**Key custody and revocation.** Generation, storage, rotation, and revocation of
the signing key are out of scope.

## Post-quantum signatures (optional)

An envelope may carry an ML-DSA (FIPS 204) signature next to its Ed25519
signature ([`SPEC.md`](SPEC.md) §7). The threat it answers is a forged Ed25519
signature on a record that is still being relied on after Ed25519 can be broken.

**What it defends, and when.** The post-quantum signature covers every field the
Ed25519 signature covers, `pubkey` included, and the Ed25519 signature covers
the post-quantum signature. A verifier that **requires** a post-quantum
signature under a key it already trusts (`pq_policy="pq-required"` with a key
resolver, or a pinned key for the signer) rejects:
- an envelope whose content was changed and re-signed with a forged Ed25519
  signature;
- an envelope whose post-quantum signature was removed, or replaced by one made
  with another ML-DSA key;
- an envelope moved under another Ed25519 key;
- an envelope of one signer carrying a valid signature by another signer's
  ML-DSA key: the resolver is asked `(issuer, alg, kid)` and trusts a key for
  one signer only, under `auto` as well as `pq-required`.

A request to pin (`pq_pin_new`) never pins a key that only the envelope itself
carries, unless the verifier also opted in to trust on first use
(`pq_trust_inline_pub`): otherwise a forger's first envelope would enrol the
forger's key and lock the real signer out.

Trust on first use applies only to a signer the verifier has no record of. For a
signer its resolver holds keys for, or one with a pin, a key that only the
envelope carries is never trusted, accepted under `pq-required` or pinned, even
with `pq_trust_inline_pub=True`. Together with a resolver the opt-in is accepted
only when the resolver is marked issuer-aware, so that it can say "I hold keys
for this signer, but not this one" (`PQKeyNotEnrolledError`); a resolver that can
only answer "no key" is refused with an error.

In a chain, a pin applies from the signer's first hybrid envelope onward. The
plain envelopes before it are protected by that hybrid envelope, whose
`prev_hash` its post-quantum signature covers, not by a signature of their own:
a forger cannot replace them, but a set of plain envelopes alone, with no hybrid
envelope after them, gets no such protection and is held to the pin (rejected).

**What it does NOT defend.**
- **`auto` against an Ed25519 forger.** The default policy checks a post-quantum
  signature when one is present and can be checked. Someone who can forge the
  Ed25519 signature can remove it and re-sign, or replace it with one made by a
  key of their own; `auto` accepts both, and reports the first as "no container"
  and the second as not checked (`key-untrusted`, key source `inline`), never as
  verified. `auto` exists so that hybrid
  and plain envelopes can coexist while verifiers and signers migrate.
- **A verifier that does not implement it.** The released 0.1.0 verifier, and
  this library under `pq_policy="classical"`, accept a hybrid envelope on its
  Ed25519 signature and check nothing else.
- **A binding made after the break.** Which ML-DSA key belongs to which Ed25519
  key is known from the verifier's own record: its resolver, or a pin. Once
  Ed25519 is breakable, a forger can produce a perfectly consistent envelope
  that ties its own ML-DSA key to anyone's Ed25519 key. Only a record made
  before that point tells the two apart. Pin or log early. A timestamp inside a
  signed object is not such a record.
- **A container in an envelope issued by 0.1.0.** From 0.2.0, `issue_envelope`
  refuses caller-supplied `params` that contain the reserved member, so the only
  container an issuer signs is one it built. 0.1.0 signed whatever `params` held,
  so in an envelope it issued, whoever supplied `params` may have placed the
  container. Such a key is never reported as verified, and is never trusted or
  pinned unless the verifier's resolver vouches for it or the verifier opted in
  to trust on first use. No envelope says which version issued it, so a verifier
  cannot pick those envelopes out: trust on first use from envelopes
  (`pq_trust_inline_pub=True` with no resolver) is **unsafe for any signer that
  may have issued envelopes with 0.1.0 from caller-supplied `params`**. Enrol
  such signers through the resolver or a verified key-binding object.
- **`agent_id`.** A pin ties an ML-DSA key to an Ed25519 key. Neither is tied to
  an `agent_id` by this library; that boundary (above) is unchanged.

**Fail closed.** A post-quantum signature that is present and wrong, an unknown
algorithm, a malformed or oversized container, and a key lookup that fails are
rejections under `auto` and `pq-required`, never skips. Without the `pq` extra a
container cannot be checked: `auto` reports it as not checked, `pq-required`
rejects, and a pinned signer's envelopes are rejected under `auto` as well.
Verification never records a key unless explicitly asked to.

## Determinism note

Equal inputs produce byte-identical envelopes (sorted-key compact JSON,
deterministic Ed25519, caller-supplied time). This is a correctness property, not
a security one, but it is what lets two independent implementations agree
byte-for-byte and lets a chain be reproduced exactly.

It holds for envelopes without a post-quantum signature. ML-DSA signing is
randomized, so issuing the same hybrid envelope twice gives two different
envelopes; a hybrid envelope is issued once and verified, not reproduced.

---

Built at [labs.stellarminds.ai](https://labs.stellarminds.ai).
