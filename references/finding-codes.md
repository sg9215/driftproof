# Finding codes — the DP-001..DP-018 taxonomy

Every driftproof finding cites a code, a severity, a JSON path, and
evidence lines from BOTH sides (charter and corpus). Verdicts:
**CLEAN** (no findings), **DRIFT** (findings, documents parse),
**REFUSE** (fail-closed: budget exceeded, charter invalid, or
malformed documents are the majority).

Exit codes are a contract: 0 CLEAN, 1 DRIFT, 2 REFUSE, 3 usage error.

## Presence and shape

| Code | Title | Severity | Fires when |
|------|-------|----------|------------|
| DP-001 | field-dropped | high | charter presence >= 0.95, new presence <= 0.05 - a field that was effectively required vanished |
| DP-002 | presence-drop | medium | presence dropped by >= 0.25 (documents containing the path became materially rarer) |
| DP-003 | field-added | medium (high at >= 0.95 presence) | a path never seen in the charter appears in >= 0.05 of new documents |
| DP-012 | shape-changed | high | the structural kind at a path changed: scalar <-> object <-> array |

## Types, nulls and formats

| Code | Title | Severity | Fires when |
|------|-------|----------|------------|
| DP-004 | type-changed | high | the dominant scalar type changed (e.g. string timestamps became epoch numbers) |
| DP-005 | null-rate-spike | high / medium | nulls >= 0.25 where the charter was <= 0.02 clean (high), or null rate grew by >= 0.30 (medium) |
| DP-008 | format-changed | high | the dominant string format changed (date-time -> date, uuid -> plain, plain -> uri, ...) |

## Enums and values

| Code | Title | Severity | Fires when |
|------|-------|----------|------------|
| DP-006 | enum-value-added | high | a literal never seen in the charter appears at an enum-like path |
| DP-007 | enum-value-dropped | medium | a charter literal >= 0.05 of occurrences is absent from the new corpus |
| DP-013 | cardinality-collapse | medium | an enum-like path with >= 3 charter values emits a single repeated value (degenerate output) |
| DP-009 | precision-changed | medium | numeric precision changed: integer cents became floats, decimals appeared or dropped |
| DP-010 | value-range-shift | low | new numeric values fall outside the charter's observed min/max window |
| DP-011 | array-length-shift | medium | new array lengths fall outside the charter's observed min/max window |

## Corpus hygiene and security

| Code | Title | Severity | Fires when |
|------|-------|----------|------------|
| DP-014 | malformed-doc | low / medium / high | a corpus document failed to parse; cited with its line number. Majority-malformed or empty corpora REFUSE |
| DP-015 | budget-exceeded | high (REFUSE) | a fail-closed input budget was exceeded; the audit refuses rather than silently truncating |
| DP-016 | injection-content | medium | instruction-shaped text found in a value; cited as untrusted data, never followed |
| DP-017 | credential-content | medium | credential-shaped value found; masked in every surface, never stored in a charter |
| DP-018 | charter-invalid | high (REFUSE) | the charter file is malformed or not a driftproof charter |

## Enum-ness (the repeat-rate rule)

A path is enum-like only when its literals are tracked (not
censored), there are <= 24 distinct values, every value is <= 64
characters, and **occurrences >= 2 x distinct** - values must
actually repeat. A field holding twelve different timestamps or
twelve different emails is free text for comparison purposes, not an
enum, and produces no DP-006/007 noise when it naturally rotates.
This rule was added after a defect found during adversarial testing
(REG-001 in `tests/test_regressions.py`).

## Score and verdicts

The drift score sums severity weights (high 25, medium 10, low 3),
capped at 100. REFUSE always overrides: a fail-closed audit is never
a pass.
