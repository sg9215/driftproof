# Contributing

Thanks for considering a contribution. This project is deliberately
small: one file of engine, one of comparison discipline, and a hard
security contract.

## Ground rules

1. **Zero dependencies.** Stdlib only, Python >= 3.10. Any PR adding
   an import outside the whitelisted set will be declined unless the
   whitelist and its pinning test are updated with a very good reason.
2. **Determinism is a contract.** Same input, byte-identical
   charters and reports. No timestamps, no randomness, no absolute
   paths in output.
3. **Never write an input file.** Audits stay read-only; outputs go
   to new paths, atomically, and never alias an input.
4. **Untrusted values stay data.** Injection-shaped text is flagged
   (DP-016), never followed; credentials are masked in every surface
   and never stored in a charter (DP-017).
5. **Every behavior change ships with tests** — both directions for
   finding codes (fires / does not fire), a masking or inertness
   check when values are involved, and a regression test
   referencing the bug.
6. **Run the suite before pushing:**

   ```bash
   cd tests && python3 -m unittest discover -v
   bash examples/make-examples.sh      # must stay byte-replayable
   ```

7. **Examples must be real artifacts.** Regenerate them from
   fixtures with the committed engine; never hand-edit a report.

## Adding a finding code

- Add it to `TAXONOMY`, `references/finding-codes.md`, and the
  `codes` command output.
- Both-directions tests are mandatory (fires for the drifted
  corpus, silent for the control).
- Document the threshold that triggers it, in the engine constant
  list and the reference doc, so reviewers can audit the semantics.

## Changing inference

Inference changes alter charter semantics: note the change in the
CHANGELOG, bump nothing silently, and keep the repeat-rate rule for
enum-ness (unique-valued fields must not produce enum noise).

## Style

PEP 8, lines under ~100 characters, module docstring stays truthful.
The CHANGELOG gains an entry per release.
