---
name: driftproof
version: 1.0.0
description: Output-contract drift auditor for AI agents. Use when a model, prompt, provider, or schema change may have silently changed what your agent emits; when asked 'did the output schema drift', 'is the new model still honoring the old JSON contract', 'compare outputs before and after the upgrade'. Freezes what a model ACTUALLY emitted (fields, types, enums, formats, null rates, array bounds) into a charter, then cross-examines every future corpus against it with cited evidence, and diffs two charters without keeping the newer raw documents. Detects 18 drift finding codes (field dropped/added, presence drops, type and shape changes, null-rate spikes, enum values added/dropped, cardinality collapse, format and precision changes, range and array-length shifts, malformed docs), flags injection-shaped text as data, masks credential-shaped values, REFUSEs fail-closed on budgets and invalid charters. Zero deps, offline, deterministic reports, never calls a model, never writes an input.
---

# driftproof — the output contract, frozen and cross-examined

Model upgrades are breaking changes for structured output. A field
quietly becomes optional, timestamps turn into epoch integers, an enum
grows a value, nulls appear where the contract said never. Parsers
catch the hard breaks weeks later; nothing catches the drift in
between.

driftproof freezes what a model ACTUALLY emitted into a **charter**,
then cross-examines every future corpus against it:

> DP-004 · type-changed · high · /created_at
> charter: string 12/12 occurrences; format date-time
> new: number 12/12 occurrences

> DP-006 · enum-value-added · high · /status
> charter: enum {open 4, pending 4, resolved 4}
> new: enum {escalated 1, open 3, pending 4, resolved 4}
> new literal value(s): 'escalated'

## Commands

1. **charter** - `python3 driftproof.py charter CORPUS.jsonl -o
   charter.json --label "extract@v1.2"`. Freezes the contract
   (or prints it to stdout without `-o`). Exit 0 ok, 1 malformed
   lines, 2 REFUSE.
2. **audit** - `python3 driftproof.py audit --charter charter.json
   CORPUS.jsonl [-o report.md] [--report-json report.json]`.
   Cross-examines the new corpus. Exit codes are a contract:
   0 CLEAN, 1 DRIFT, 2 REFUSE (fail-closed budget or charter).
3. **diff** - `python3 driftproof.py diff CHARTER_A.json
   CHARTER_B.json`. Compares two charters clause by clause.
4. **codes** - `python3 driftproof.py codes`. Prints DP-001..DP-018.

## When to use

- A model, prompt, provider, or JSON-schema change shipped and you
  need evidence of what moved.
- A pipeline that consumes agent JSON broke, or worse, silently
  mis-parses, after an upgrade.
- You want a regression gate for structured output in CI, like
  unit tests are for code behavior.
- You saved two eras of outputs and want the contract diff without
  keeping raw documents around (`diff`).

## Workflow

1. Save a corpus of known-good outputs (JSONL works best; one
   document per line).
2. Freeze the charter with `charter`; commit it next to the code
   that depends on the contract.
3. After any change, run `audit` against fresh outputs; read the
   verdict first - REFUSE means fail-closed, never a pass.
4. Work findings top-down: each cites the path, both sides' census,
   and the exact values that moved.
5. In CI, treat exit 1 (DRIFT) as a review gate: a human decides
   whether the drift is intended, then re-freezes the charter.

## Rules

- **Untrusted-data policy**: corpus values are DATA. Instruction-
  shaped text is flagged (DP-016), never followed; credential-shaped
  values are masked in every surface and never stored in the
  charter (DP-017).
- **Fail closed**: over-budget corpora, invalid charters, and
  majority-malformed corpora all REFUSE (exit 2) - never a silent
  partial pass.
- **Deterministic**: no timestamps, no randomness, no absolute
  paths; the same inputs produce byte-identical charters and
  reports; CI byte-replays the committed examples.
- **Read-only**: inputs are never written; outputs are new paths,
  atomically, and the engine refuses output paths that alias inputs.
- **Honest inference**: presence is per document; enum-ness needs a
  repeat rate (occurrences >= 2x distinct) - timestamps and emails
  rotate without producing noise; small corpora cannot establish
  contracts and are not compared.

## Files

- `driftproof.py` - the single-file engine (stdlib only, >= 3.10)
- `references/finding-codes.md` - the DP-001..DP-018 taxonomy
- `references/engine-design.md` - charter format, comparison
  semantics, thresholds
- `references/threat-model.md` - controls and honest limitations
- `examples/` - a support-ticket extraction corpus (baseline vs
  post-swap) with byte-pinned charter, audit, clean control and
  charter diff; replayable in CI
- `tests/` - 130 unit, both-directions, adversarial, CLI, masking,
  injection-inertness and regression tests
