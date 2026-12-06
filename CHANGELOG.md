# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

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
- Example-based tests, a Hypothesis property battery, 100% line coverage.
