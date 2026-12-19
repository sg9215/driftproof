# Examples — support-ticket extraction, before and after a model swap

These artifacts are real outputs of the committed engine, regenerated
byte-identically by `bash examples/make-examples.sh` (CI proves the
byte-replay and the second-run determinism).

## The story

A support-ticket extraction agent emits structured tickets. The team
saved twelve documents of known-good output from model v1.2
(`fixtures/tickets.baseline.jsonl`), froze the contract
(`fixtures/tickets.baseline.charter.json`, label
`tickets@extraction-v1.2`), then swapped to a new model. Twelve new
documents (`fixtures/tickets.new.jsonl`, plus one truncated line the
new model produced) are cross-examined in
`reports/tickets-drift.report.md`:

- DP-004 `/created_at` — date-time strings became epoch integers
- DP-005 `/agent_notes`, `/customer/email` — nulls appeared where the
  charter was clean
- DP-006 `/status` — the enum grew `escalated`
- DP-013 + DP-007 `/priority` — four values collapsed to a single
  repeated `medium`
- DP-002 `/resolution_code` — presence dropped from 12/12 to 8/12
- DP-003 `/escalation_reason` — an unknown field appeared
- DP-009 + DP-007 `/items/*/qty` — integer quantities became floats
- DP-010 `/total` — a value escaped the charter's numeric window
- DP-011 `/items` — an array escaped the length window
- DP-014 — one malformed document, cited with its line number
- DP-016 — an injection-shaped agent note, cited as data, never
  followed
- DP-017 — a credential-shaped agent note, masked everywhere

Verdict: DRIFT, exit 1. Nothing is repaired or hidden; the report is
the cross-examination.

## The control

`reports/tickets-clean.report.md` audits the baseline corpus against
its own charter: CLEAN, zero findings — the false-positive control.

## The diff

`reports/tickets-charter-diff.md` compares the two frozen charters
clause by clause — the drift evidence that survives even after the
team discards the raw new documents.

## Files

- `fixtures/tickets.baseline.jsonl` — 12 known-good documents
- `fixtures/tickets.new.jsonl` — 12 drifted documents + 1 malformed
- `fixtures/tickets.baseline.charter.json` — the frozen contract
- `fixtures/tickets.new.charter.json` — the post-swap contract
- `reports/tickets-drift.report.md` / `.json` — the showcase audit
- `reports/tickets-clean.report.md` / `.json` — the CLEAN control
- `reports/tickets-charter-diff.md` — charter vs charter
- `write-fixtures.py` — deterministic fixture writer (run once; the
  fixtures are committed static inputs)
