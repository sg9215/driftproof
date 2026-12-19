<p align="center"><img src="assets/banner.png" alt="driftproof" width="880"></p>

# driftproof — the output contract, frozen and cross-examined

[![CI](https://github.com/sg9215/driftproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/driftproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](#dependencies)
[![Finding codes](https://img.shields.io/badge/finding_codes-18-informational.svg)](references/finding-codes.md)
[![Tests](https://img.shields.io/badge/tests-130-9cf.svg)](tests/)

Agents and LLM pipelines emit structured output against an implicit
contract: these fields, these types, these enums, this null policy.
Model upgrades are breaking changes for that contract — a documented,
current pain point: version drift breaking structured-output
contracts is called out as a first-class upgrade risk
([Model Upgrade as a Breaking Change](https://tianpan.co/blog/2026/04/20/model-upgrade-breaking-change),
[The Schema Problem](https://tianpan.co/blog/2026/04/17/schema-problem-llm-output-production)),
practitioners advise monitoring field population rates and enum
distributions because "sudden changes may indicate model updates
breaking implicit assumptions"
([Structured Outputs and JSON Mode 2026 guide](https://khimananda.com/blog/structured-outputs-and-json-mode-from-llms)),
and whole consultancies exist to re-test prompts after model
updates ([LLM output regression support](https://www.codersarts.com/support/ai-support/llm-output-regression-after-model-updates)).

The existing tools each cover a different slice. `jsonschema` /
Pydantic validate a single document against a hand-written schema —
they cannot tell you the null rate tripled or an enum quietly grew,
because the schema you wrote never knew what production actually
emitted. Eval harnesses (promptfoo, DeepEval) run live model
invocations with per-output assertions
([promptfoo vs DeepEval 2026](https://qaskills.sh/blog/promptfoo-vs-deepeval-2026))
— excellent for evaluating outputs, not for a deterministic,
offline, evidence-first answer to "did the contract hold after the
swap". Data-quality platforms track schema drift in tabular
pipelines (Soda, DataOps TestGen, iceDQ), not in JSON corpora of
agent outputs.

driftproof takes the engineer's side of that gap:

- **charter** — freeze what a model ACTUALLY emitted: per JSON path,
  presence, type census, enum literals, string formats (date-time,
  uuid, uri, email...), null rates, numeric windows, array bounds.
- **audit** — cross-examine a new corpus against the frozen charter.
  Every finding is a cited cross-examination on both sides:

```
### DP-004 · type-changed · high · /created_at
charter:   string 12/12 occurrences; format date-time
new:       number 12/12 occurrences
the dominant type changed from string to number

### DP-006 · enum-value-added · high · /status
charter:   enum {open 4, pending 4, resolved 4}
new:       enum {escalated 1, open 3, pending 4, resolved 4}
new literal value(s): 'escalated'
```

- **diff** — compare two charters clause by clause, for when you
  keep the frozen contracts but not the raw newer documents.

## What makes it different

- **Contract drift, not document validity** — jsonschema answers
  "is this document valid?"; driftproof answers "did the output
  contract change?" — including the parts you never wrote down
  (null rates, enum membership, precision, presence ratios).
- **Evidence-first** — every finding cites the path, both sides'
  censuses, and the exact literals that moved. No scores you can't
  check.
- **Deterministic and offline** — no model calls, no network, zero
  dependencies, stdlib only. Same inputs → byte-identical reports,
  proven byte-replay in CI. It is a regression gate you can put in
  a pipeline.
- **Untrusted-data discipline** — corpus values are data:
  injection-shaped text is flagged (DP-016), never followed;
  credential-shaped values are masked in every surface and never
  stored in the charter (DP-017). Fail-closed budgets REFUSE rather
  than silently truncating statistics (DP-015).
- **Honest inference** — enum-ness requires a repeat rate
  (occurrences ≥ 2× distinct): twelve different timestamps rotating
  is not an enum and produces no noise. Small corpora that cannot
  establish contracts are simply not compared.

## Usage

```bash
python3 driftproof.py charter good_outputs.jsonl \
    -o charter.json --label "extract@v1.2"

python3 driftproof.py audit --charter charter.json \
    new_outputs.jsonl -o report.md          # exit 0/1/2 is the verdict
```

Exit codes are a contract: `0` CLEAN, `1` DRIFT (findings — review
gate), `2` REFUSE (fail-closed: budget, charter invalid, majority
malformed), `3` usage error. In CI, treat `1` as "a human must look"
and `2` as "the audit itself could not be completed".

The committed showcase is a support-ticket extraction corpus before
and after a model swap: the audit returns 16 findings (a `status`
enum grew `escalated`, `created_at` timestamps became epoch ints,
`customer.email` nulls spiked, `priority` collapsed to one value,
integer quantities became floats, an unknown `escalation_reason`
appeared, one document is malformed, one carries injection-shaped
text, one carries a credential-shaped key) while the clean control —
the baseline corpus audited against its own charter — returns
CLEAN, zero findings. `bash examples/make-examples.sh` regenerates
every committed artifact byte-identically.

## Architecture

One file, `driftproof.py` (stdlib only, Python ≥ 3.10):
`load_corpus` (JSONL/NDJSON/JSON-array, duplicate-key detection,
byte and doc budgets) → `infer` (bounded per-path statistics: type
census, presence per document, literal tracking with censoring,
format detection, numeric windows, array bounds, untrusted-content
flags) → `build_clauses`/`render_charter` (the deterministic
charter) → `compare_clauses` (the cross-examination shared by
`audit` and `diff`) → deterministic Markdown + JSON reports. Details
in `references/engine-design.md`; the full 18-code taxonomy in
`references/finding-codes.md`.

## Installation

No installation: `python3 driftproof.py ...` from a checkout. No
dependencies, no network access, no background anything.

## Configuration

Comparison thresholds are engine constants, documented in
`references/finding-codes.md` (presence 0.95/0.05, drop 0.25, null
spike 0.25-from-0.02 or growth 0.30, enum-ness ≤ 24 distinct with
repeat rate, range/array-length windows from the charter). Budgets
(64 MiB corpus, 100k docs, 100k nodes/doc, depth 64, 20k paths,
256 literals/path) are fixed and fail-closed.

## Security model

- Untrusted corpus values are data: injection-shaped text flagged
  (DP-016) and provably inert — a test pins that an injected note
  changes nothing except the flag; credential-shaped values are
  masked in every surface and never written into charters (DP-017).
- No network, no subprocess, no eval/exec; the import set is
  whitelisted and pinned by tests.
- Read-only on inputs (hash-proven in tests); outputs are new
  paths, written atomically; output paths that alias inputs are
  refused.
- Fail-closed budgets and charter validation (DP-015 / DP-018).
  Honest limitations in `references/threat-model.md` — including
  that charters embed small-enum literal values, so do not commit
  charters of secret-bearing corpora.

## Testing

```bash
cd tests && python3 -m unittest discover -v    # 130 tests
bash examples/make-examples.sh                # byte-replayable
```

CI (`.github/workflows/ci.yml`) runs the matrix 3.10–3.13 plus
replay jobs: committed example reports regenerate byte-for-byte, a
second regeneration is identical, taxonomy pins all 18 codes,
fixtures are proven read-only, hostile text stays flagged-as-data,
credentials never leak into any committed report, and budget bombs
fail closed.

## Known limitations

Charter quality is bounded by corpus size (rare fields and rare
enum values are not comparable); float literals are not
enum-tracked; type comparison sees JSON types (int/float merge into
"number", with precision drift as the signal); injection and
credential detection is pattern-based and errs closed (long hex
runs get masked). Full list in `references/threat-model.md`.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) — ground rules: zero
dependencies, determinism as a contract, both-directions tests for
every finding code, examples regenerated from fixtures only.
