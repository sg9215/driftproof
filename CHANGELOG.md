# Changelog

## [1.0.0] - 2026-12-19

Initial release.

- Charter command: freezes the output contract from a corpus (JSONL/
  NDJSON, JSON array, or single JSON document) - per-path presence,
  type census, enum literals with censoring, string format
  detection (date-time, date, uuid, uri, email, number-string,
  boolean-string), numeric windows and precision, array length
  windows, duplicate-key detection, corpus sha256.
- Audit command: cross-examination of a new corpus against the
  charter across 18 finding codes DP-001..DP-018: field dropped/
  added, presence drop, type change, shape change, null-rate spike,
  enum value added/dropped, cardinality collapse, format change,
  precision change, value-range shift, array-length shift,
  malformed docs, fail-closed budgets, injection-content,
  credential-content, invalid charter.
- Enum-ness by repeat rate (occurrences >= 2x distinct): unique-valued
  timestamp/id/email fields never produce enum noise.
- Diff command: clause-by-clause comparison of two charters.
- Untrusted-data discipline: injection-shaped text flagged as data
  (DP-016), credential-shaped values masked in every surface and
  never stored in charters (DP-017), duplicate keys treated as
  malformed, fail-closed budgets (DP-015), structural charter
  validation (DP-018).
- Deterministic Markdown + JSON reports; stable exit-code contract
  0/1/2/3; atomic writes; read-only inputs; output paths that alias
  inputs refused.
- 130 tests; CI matrix 3.10-3.13 with byte-replay, determinism,
  taxonomy, read-only, masking and fail-closed proofs.
