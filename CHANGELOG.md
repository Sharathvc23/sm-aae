# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [0.4.0] — Unreleased

### Changed (breaking for evidence digests)

- **Evidence digests cover RFC 8785 (JCS) bytes** (SPEC §8.2), written by
  `sm-signing` 0.4's `canonicalize`: UTF-8, members sorted by UTF-16 code
  units, ECMAScript strings and numbers. v0.3 hashed Python's `json` with ASCII
  escaping, which other languages do not reproduce. A v0.3 digest of a document
  holding non-ASCII text, U+007F, a non-integer number, an integral float
  such as `1.0` or an integer outside ±(2^53−1) (JCS writes `2**60` as
  `1152921504606847000` and `10**21` as `1e+21`) differs from the v0.4 digest; documents of ASCII strings,
  booleans, `null` and safe integers keep theirs. The envelope's own bytes
  (SPEC §3.1) and its signatures are unchanged.
- **`load_document` uses `sm-signing`'s strict reader.** Besides duplicate
  names and non-finite numbers, it now refuses integers that readers would read
  as different numbers, invalid UTF-8 (UTF-16 input included: RFC 8259 asks for
  UTF-8), a byte-order mark and nesting past 128 levels.
- `sm-signing>=0.4.0` is now a core dependency. Its core is pure standard
  library, and it is imported only when an evidence function runs, so plain
  envelope use still never loads it. The `pq` extra now asks for `sm-signing[pq]>=0.4.0`.
- **`pq_available()` checks for ML-DSA.** Since `sm-signing` is always
  installed, it now also requires a cryptography release with the ML-DSA
  module, which is what the `pq` extra adds. Without it, `pq_available()` is
  `False`, a hybrid signature is reported `not-checked`, and `pq-required`
  rejects.
- **Hour 24 is refused on every Python version.** From Python 3.14
  `datetime.fromisoformat` reads `24:00:00` as the next midnight, so an
  `issued_at` that RFC 3339 excludes was accepted there.
- **`EvidenceCheck` is truthy only when `ok` is true**, like `VerifyResult`.
  `if verify_evidence(...):` accepted a failed check before.

## [0.3.0] — 2026-12-09

### Added

- **Evidence references (SPEC §8).** An envelope can commit to the document
  behind its outcome, and to the request it answers, through a second reserved
  member of `params`, `stellarminds.ai.evidence`: `{type, digest, audience,
  nonce}`. New: `EVIDENCE_PARAMS_KEY`, `EvidenceRef`, `EvidenceCheck`,
  `issue_envelope(..., evidence=)`, `verify_evidence`, `evidence_ref`,
  `evidence_problem`, `evidence_digest`, `canonical_document` and
  `load_document` (parses a received document, refusing duplicate member
  names, `NaN` and the infinities).
- `verify_evidence` passes only when the envelope verifies, the reference is
  well formed, the document's digest matches, and the audience and nonce equal
  the values the caller expects. It reports every failure, and never raises on
  bad input: lone surrogates, cycles, very deep nesting, very long integers,
  `str` and `dict` subclasses and look-alike keys are all reported, not raised
  or accepted. An evidence document must be built of the plain JSON types.

### Changed

- `issue_envelope` refuses caller `params` that contain the new reserved member,
  with or without `evidence`, as it already does for the post-quantum container.
  Both checks now compare keys with `str.__eq__`, as `strip_reserved` does: a
  `str` subclass that lies about its hash could slip a reserved member past the
  old `name in params` test and have it signed. A `dict` subclass for `params`
  is checked and signed as a plain copy, since it could hide a key from its own
  iteration while `json.dumps` still writes it. These also fix the check for the
  post-quantum container. A plain `dict` is used as given, as before.
- `strip_reserved` removes both reserved members.
- `SPEC.md` is v0.3: §8 is new, and References is now §9. §3 and §4 are
  unchanged, and the vectors are unchanged. An envelope that uses the extension
  verifies under 0.2.x.

## [0.2.1] — 2026-12-08

### Fixed

- **A container whose `v` is written `1.0` is malformed again.** SPEC §3.1 decides
  integer or float by how a number is written, so `1.0` is not the integer `1`.
  The check had been left to the hybrid profile library, which from its release
  0.3.2 reads `1.0` as `1`. Under the `auto` policy such a container was then
  reported as not checked instead of malformed. The classical signature was
  still required either way. The check is now made here, before the container is
  handed on.

## [0.2.0] — 2026-12-07

Optional post-quantum signatures. The envelope format is unchanged, and without
the new arguments issuing is byte-for-byte what 0.1.0 produced. Every envelope
that verified under 0.1.0 still verifies under the default policy, with these
exceptions: an envelope whose `params` already used the reserved member name
(see Changed), and, from the independent verification (see the first Fixed
section), an envelope under a small-order or non-reduced Ed25519 key, one whose
`issued_at` is not RFC 3339, and one that contains NaN or an infinity. Two other changes are deliberate: `issue_envelope` refuses that
member in `params`, and `order_chain` requires a chain to be signed by one key
(see Changed and Fixed).

### Fixed (independent verification)

- **Weak Ed25519 keys are refused.** `verify_envelope` / `verify_envelope_detailed`
  (and so `order_chain`) reject an envelope whose `pubkey` is one of the 14
  encodings of a point of small order, or is not reduced (y ≥ 2^255 − 19), at
  stage `signature`, before `sig` is checked (`SPEC.md` §3.2). Under the
  neutral-point key one constant signature, made with no private key, verified
  every envelope, so anyone could produce a valid envelope, or a whole chain, for
  any `agent_id`. New helper `ed25519_key_problem(public_key)`.
- **`issued_at` is checked as RFC 3339** (`SPEC.md` §3.4), at issue and at
  verification, by the new `is_rfc3339`. `datetime.fromisoformat` alone accepted
  ISO 8601 forms RFC 3339 excludes (a bare date, week dates, the basic format, a
  space for `T`, `+0530`, no offset at all) and its answer depended on the Python
  version (`2026-01-01T00:00:00.Z` was accepted on 3.11 and 3.12 and refused on
  3.13). An envelope issued by 0.1.0 with such a timestamp no longer verifies;
  every timestamp written by `datetime.isoformat()` with a time zone is unaffected,
  and lower-case `t` / `z`, which RFC 3339 allows, are now accepted. The offset
  is range-checked too: hours 00-23 and minutes 00-59, so `+05:60` (which
  `datetime.fromisoformat` reads as 6 hours) is refused at issue and at
  verification.
- **NaN and the infinities are refused.** They are not JSON, but were signed and
  verified as the bare words `NaN` / `Infinity`. `canonical_bytes` and
  `envelope_hash` now raise `ValueError` for them; `issue_envelope` refuses such
  `params` and the verifiers reject such an envelope.
- **`SPEC.md` §3.1 now states the serialization exactly** (code-point key order,
  `\u` escapes for U+007F and every non-ASCII character, Python float `repr`), and
  where it differs from RFC 8785. The bytes are those of 0.1.0; no vector changes.
  It also defines which numbers are integers: the JSON spelling decides (a number
  written with `.` or an exponent is a float, `1.0` included), and a verifier
  must keep that distinction when it parses an envelope.
- **`issue_envelope` refuses `params` with a key that is not a string**, at any
  depth, with `ValueError`. `json.dumps` sorted int keys numerically before
  writing them as strings, so `{10: …, 9: …}` was signed in an order a JSON
  reader does not reproduce: the envelope verified in-process and failed after a
  JSON round trip. Mixed key types raised `TypeError`. This existed in 0.1.0.

### Added

- **Post-quantum signatures on envelopes** (`SPEC.md` §7). An envelope can carry
  an ML-DSA (FIPS 204) signature next to its Ed25519 signature. `sig` and
  `pubkey` are unchanged and the envelope still has exactly eight fields.
- **Where it lives.** The released 0.1.0 verifier rejects a ninth top-level
  member and a fourth `action` member; `action.params` is the only object it
  leaves open. The signatures are therefore stored in
  `action.params["stellarminds.ai.hybrid_signatures"] = {"v": 1, "signatures":
  [{"alg", "kid", "sig", "pub"?}]}`. The Ed25519 signature covers that member,
  and the 0.1.0 verifier accepts such an envelope as it accepts any other. The
  member name is now reserved in `params`; it is not an action parameter, and
  code that compares or interprets `params` must skip it
  (`sm_aae.PQ_PARAMS_KEY`).
- **`issue_envelope(..., pq_signer=None, include_pq_pub=True)`.** `pq_signer`
  is an ML-DSA signer (or several) from the new `pq` extra. Signing is nested:
  ML-DSA signs `b"sm-signing/hybrid/v1\x00"` followed by the envelope's normal
  canonical bytes without any `sig`; the Ed25519 signature is then computed as
  always, over the finished container. `include_pq_pub=False` leaves the
  1,952-byte public key out. The caller's `params` is not modified. A hybrid
  envelope is not byte-reproducible, because ML-DSA signing is randomized.
- **`verify_envelope(candidate, *, pq_policy="auto", pq_key_resolver=None,
  pq_binding_store=None, pq_trust_inline_pub=False, pq_pin_new=False)`**, still
  returning a `bool`, and the same keyword arguments on `order_chain`. The
  Ed25519 signature must verify under every policy. Then:
  - `"classical"` ignores the container, the resolver and the store;
  - `"auto"` (default) requires a container that can be checked to verify, and
    accepts one that cannot be checked on the Ed25519 signature;
  - `"pq-required"` requires a signature verified under a key the verifier
    trusts: one from `pq_key_resolver`, or the one pinned for the signer in
    `pq_binding_store`. The envelope's own `pub` is not such a key unless
    `pq_trust_inline_pub=True`. Missing container, key or `pq` extra: rejected.
  The resolver is called as `(issuer, alg, kid)`, where `issuer` is
  `pq_subject(pubkey)`: a key is trusted for one signer only, and a key held for
  another signer never verifies this one's envelope. A resolver that cannot be
  called that way raises `TypeError`. The resolver is asked for every signature
  and wins over `pub`; when it returns nothing, `pub` is not used instead
  (`key-untrusted`, under `auto` as under `pq-required`). A pin makes `auto` as
  strict as `pq-required` for that signer. Nothing is pinned unless
  `pq_pin_new=True`, and then only after the envelope is accepted and only a key
  the resolver or an existing pin vouches for (an in-envelope key needs
  `pq_trust_inline_pub=True` too). An unknown `pq_policy` raises.
- **Pins and chains.** In `order_chain`, a pin for the chain's signer applies
  from its first hybrid envelope onward; the plain envelopes before it are
  judged as if there were no pin, and a chain with no hybrid envelope is held to
  the pin throughout. Enrolling a signer does not make the history it signed
  before turning on ML-DSA fail as a chain. `order_chain(..., pq_pin_new=True)`
  enrols the signer from the chain: it stages the pins, verifies every member
  again under them, and writes them only if all are accepted (`SPEC.md` §7.7).
- **`verify_envelope_detailed(...) -> VerifyResult`**: the same check, reporting
  `ok`, `stage` (`structure`, `signature`, `pq_signature`, `accepted`),
  `classical_ok`, `pq_present`, `pq_status` (`verified` / `failed` /
  `not-checked`), `pq_reason`, `pq_detail`, `pq_key_source` (`resolver` /
  `pinned` / `inline`), `pq_pin_required` and `pq_verified`. A signature that
  verifies only under the envelope's own `pub` is never reported as verified:
  under every policy, with or without a resolver, and with
  `pq_trust_inline_pub=True` too, it is `not-checked` / `key-untrusted` with key
  source `inline`, and `pq_verified` is `None`. `pq_verified` is `True` only for
  a key from the resolver or a pin. The accept/reject decision is not affected.
  Two stored vectors state this (`pq-01` base and `trust-inline-pub`, `pq-11`
  base); their envelopes are unchanged.
- **`strip_reserved(params) -> (clean, removed)`**: `params` without the reserved
  member, and whether it was there. An issuer that passes a requester's `params`
  issues its decision, a denial included, with `clean`, so a requester cannot stop
  its own denial from being recorded by sending the member.
- **Trust on first use never overrides an enrolled signer, and needs an
  issuer-aware resolver** (`SPEC.md` §7.4, §7.10, §7.12).
  `pq_trust_inline_pub=True` applies only to a signer with no key in the resolver
  and no pin. A resolver says it holds keys for a signer by raising
  `PQKeyNotEnrolledError` for any other `kid`; an in-envelope key for such a
  signer is then `key-untrusted`, rejected under `pq-required` and never pinned,
  whatever the switch says. `pq_issuer_key_resolver({did_key: [multibase key,
  ...]})` builds a resolver that follows this contract (and raises
  `PQKeyIssuerError` for a key held for another signer). Because a resolver that
  merely answers `None` cannot say "enrolled", `pq_trust_inline_pub=True`
  together with a resolver is accepted only when the resolver is marked
  issuer-aware (`__sm_pq_issuer_aware__ = True`; `PQ_ISSUER_AWARE_MARKER`,
  `is_issuer_aware`); `pq_issuer_key_resolver` marks its resolver, and any other
  combination raises `ValueError`. With no resolver the switch is pure trust on
  first use. No stored vector or vector configuration changes for this.
  The low-level `sm_aae.pq.check` carries the same guard (`pq.require_issuer_aware`,
  which the verifier also calls), and any truthy `trust_inline_pub` counts as the
  opt-in there.
- `pq_signing_input(envelope)`, `pq_subject(pubkey)` (the `did:key` a signer's
  key is pinned under), `pq_available()`, `PQUnavailableError`,
  `pq_issuer_key_resolver`, `PQKeyNotEnrolledError`, `PQKeyIssuerError`,
  `is_issuer_aware`, and the constants `PQ_PARAMS_KEY`, `PQ_PROFILE`,
  `PQ_POLICIES`, `PQ_STATUSES`, `PQ_KEY_SOURCES`, `PQ_ISSUER_AWARE_MARKER`.
- **Optional extra `pq`** (`pip install 'sm-aae[pq]'`), which installs
  `sm-signing[pq]>=0.3.1`. It is imported lazily. Without it the library imports
  and behaves as before: a container is reported `not-checked` /
  `backend-unavailable` under `auto`, rejected under `pq-required`, and issuing
  with `pq_signer` raises `PQUnavailableError`.
- **Stored vectors.** `vectors/aae/0.1/envelopes.json`: plain envelopes written
  by the published 0.1.0 wheel, which this release reproduces byte for byte.
  `vectors/aae/0.1-pq-signatures/`: twelve vectors for §7, each stating the verdict
  of a verifier without the extension and, per policy and verifier
  configuration, of one with it. The 0.1.0 verifier's source is kept in the test
  suite and run against every hybrid envelope the tests issue.
- CI installs the `pq` extra and sets `SM_AAE_REQUIRE_PQ=1`, so the
  post-quantum tests fail instead of being skipped if the extra is missing. A
  second job runs the suite without the extra, and a third runs every stored
  vector through the published 0.1.0 wheel (`tests/compat/released_verifier.py`).

### Changed

- `SPEC.md` is v0.2: §7 is new, and References is now §8. §3 is unchanged; §4
  adds the rule that a chain is signed by one key (see Fixed).
- `issue_envelope` refuses `params` that contain the reserved member
  `stellarminds.ai.hybrid_signatures`, with or without `pq_signer`
  (`ValueError`). 0.1.0 signed whatever `params` held. The only value an
  envelope carries under that name is now a container the issuer built itself.
  **This is a new exception for existing callers**: code that passed a
  requester's `params` straight through, which 0.1.0 always issued, now gets a
  `ValueError` when the requester sends the member. Pass such `params` through
  `strip_reserved` and issue with the result, so the decision is still recorded.
- Under the default policy `auto`, an envelope whose `params` has the reserved
  member is judged by §7: a value there that is not a valid container rejects
  the envelope, where 0.1.0 accepted any value. This is the one envelope that
  verified under 0.1.0 and does not under the default policy now.
  `pq_policy="classical"` gives the 0.1.0 verdict for every envelope. An
  envelope issued by 0.1.0 may carry a container its issuer did not make
  (`SPEC.md` §7.4), and no envelope says which version issued it. Trust on first
  use from envelopes (`pq_trust_inline_pub=True` with no resolver) is therefore
  unsafe for any signer that may have issued envelopes with 0.1.0 from
  caller-supplied `params`: enrol such signers through the resolver or a
  verified key-binding object.

### Fixed

- `order_chain` requires every envelope of a chain to be signed by the same
  Ed25519 key (`pubkey`, compared as key bytes), as well as to carry the same
  `agent_id`, under every policy including `"classical"` (`SPEC.md` §4). A set
  whose envelopes carry different keys is rejected; 0.1.0 ordered it.
- `verify_envelope` and `order_chain` no longer raise on two kinds of hostile
  input; they return `False` / `None` as documented. An `outcome` that is a JSON
  array or object raised `TypeError`, and `action.params` holding a value that
  cannot be serialized as JSON (or nested too deeply to serialize) raised
  `TypeError` / `RecursionError`. No input that verified before is affected.

## [0.1.0] — 2026-07-04

Initial release.

### Added

- The eight-field Attested Action Envelope: `agent_id`, `action`, `policy_id`,
  `outcome`, `prev_hash`, `issued_at`, `sig`, `pubkey`.
- `issue_envelope` — build and sign a complete envelope; the only mint path.
- `verify_envelope` — structural + Ed25519 signature verification; never raises
  on hostile input.
- `envelope_hash` / `canonical_bytes` — the chain pointer and the exact signed
  bytes.
- `order_chain` — reconstruct an agent's unique causal chain; rejects gaps,
  forks, foreign-chain splices, duplicates, and multiple/zero genesis.
- First-class `denied` verdicts (a refusal is a signed receipt, not an absence).
- `SPEC.md` (normative wire format), `WHITEPAPER.md`, `THREATMODEL.md`.
- Example-based tests, a property-based test battery, 100% line coverage.
