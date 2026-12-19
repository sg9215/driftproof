#!/usr/bin/env bash
# Regenerate every committed example artifact from the fixtures with the
# committed engine. Byte-replayable: running this twice produces identical
# bytes, which CI proves.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p examples/reports
rm -f examples/fixtures/tickets.baseline.charter.json
rm -f examples/fixtures/tickets.new.charter.json
rm -f examples/reports/*.md examples/reports/*.json

# 1. freeze the baseline charter (the contract: what v1.2 of the
#    extraction model actually emitted in production)
python3 driftproof.py charter examples/fixtures/tickets.baseline.jsonl \
  -o examples/fixtures/tickets.baseline.charter.json \
  --label "tickets@extraction-v1.2" > /dev/null

# 2. freeze the post-swap charter (same schema work, new model)
python3 driftproof.py charter examples/fixtures/tickets.new.jsonl \
  -o examples/fixtures/tickets.new.charter.json \
  --label "tickets@extraction-v2.0" > /dev/null || true

# 3. the showcase audit: new corpus cross-examined against the baseline
#    charter (exit 1 = DRIFT, expected)
python3 driftproof.py audit \
  --charter examples/fixtures/tickets.baseline.charter.json \
  examples/fixtures/tickets.new.jsonl \
  --label "tickets@extraction-v2.0-corpus" \
  -o examples/reports/tickets-drift.report.md \
  --report-json examples/reports/tickets-drift.report.json > /dev/null \
  || true

# 4. the clean control: the baseline corpus audited against its own
#    charter must be CLEAN, exit 0 (no false positives)
python3 driftproof.py audit \
  --charter examples/fixtures/tickets.baseline.charter.json \
  examples/fixtures/tickets.baseline.jsonl \
  -o examples/reports/tickets-clean.report.md \
  --report-json examples/reports/tickets-clean.report.json > /dev/null

# 5. the charter diff: the two frozen contracts, clause by clause
python3 driftproof.py diff \
  examples/fixtures/tickets.baseline.charter.json \
  examples/fixtures/tickets.new.charter.json \
  -o examples/reports/tickets-charter-diff.md > /dev/null || true

echo "examples regenerated"
