# Engine design

driftproof is a single-file, stdlib-only Python engine (`driftproof.py`,
Python >= 3.10). It never calls a model, never touches the network,
and never writes an input file.

## The three commands

```
python3 driftproof.py charter CORPUS.jsonl [-o charter.json] [--label TEXT]
python3 driftproof.py audit --charter charter.json CORPUS.jsonl \
    [-o report.md] [--report-json report.json] [--label TEXT]
python3 driftproof.py codes
python3 driftproof.py diff CHARTER_A.json CHARTER_B.json [-o diff.md]
```

Corpora are JSONL/NDJSON (one document per line) or a `.json` file
(an array of documents, or one document). Malformed lines are
counted and cited with line numbers, never guessed. Documents with
duplicate object keys are treated as malformed (silent last-wins
would corrupt statistics).

Exit codes: 0 CLEAN, 1 DRIFT (or charter with malformed lines),
2 REFUSE (fail-closed), 3 usage error.

## The charter

A charter is the frozen contract inferred from a corpus: for every
JSON path (RFC-6901-ish with `*` for array items, keys escaped
`~0`/`~1`), a clause records:

- `present` - how many documents the path resolved in (presence is
  per document; an array item path resolves once per document even
  if several items carry it)
- `types` - occurrence census of JSON types (object/array/string/
  number/boolean/null), including nulls
- `literals` - tracked literal values with counts for string/boolean/
  integer scalars (floats are never enum-tracked); censored beyond
  256 distinct values per path; credential-shaped values are never
  stored, only counted in `masked_credentials`
- `format` - dominant well-known string format (date-time, date,
  uuid, uri, email, number-string, boolean-string) with its fraction
- `numeric` - observed min/max, max decimal digits, int/float counts
- `array_len` - observed length window
- `kind` - object / array / scalar, from the dominant type

The charter also records corpus metadata: document count, malformed
lines (bounded list, reasons masked), byte size, sha256. Charters
are deterministic: sorted keys, sorted paths, sorted literals, no
timestamps, no randomness, no absolute paths. The same corpus bytes
always produce the same charter bytes.

## The audit

1. Load and validate the charter (the charter file is untrusted
   input - structural validation, fail-closed DP-018).
2. Load the corpus (byte and document budgets, fail-closed DP-015)
   and walk every document, bounded by per-document node, corpus
   node, depth and distinct-path budgets.
3. Build the new corpus's clauses with the same inference.
4. Cross-examine clause by clause: presence, kind, dominant type,
   null rate, string format, enum membership (with the repeat-rate
   rule), numeric precision and range, array length window.
5. Flag untrusted content found in values: injection-shaped text
   (DP-016, cited as data, never followed) and credential-shaped
   values (DP-017, masked in every surface).
6. Render deterministic Markdown + JSON reports with a verdict, a
   drift score and cited evidence on both sides.

`diff` runs the same cross-examination with side B taken from a
charter file instead of a live corpus, so two eras can be compared
without keeping the newer raw documents around.

## Thresholds

All comparison thresholds are constants in the engine and are
documented in `references/finding-codes.md`: PRESENT_HIGH 0.95,
ABSENT_LOW 0.05, PRESENCE_DROP 0.25, NEW_FIELD_MIN 0.05, NULL_CLEAN
0.02, NULL_SPIKE 0.25, NULL_GROWTH 0.30, ENUM_DISTINCT_MAX 24,
ENUM_VALUE_MAX_LEN 64, ENUM_DROPPED_MIN_FRAC 0.05,
COLLAPSE_MIN_DISTINCT 3.

## Determinism and atomicity

Reports and charters contain no timestamps, no randomness and no
absolute paths; findings are sorted by severity, then code, then
path. CI byte-replays the committed examples on every push. Output
files are written atomically (temp file + `os.replace`); inputs are
read-only, hash-proven by tests; the engine refuses to write a
charter or report over an input path.
