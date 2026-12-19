# Threat model

## Assets

- Saved agent output corpora (may contain user data, secrets pasted
  by users, or hostile text planted in tool outputs).
- The charter derived from a corpus (it is committed next to code in
  typical usage).
- The audit report (it is read by a human or an agent who trusts it).

## Adversary model

The corpus is untrusted: model output can carry anything a user or a
web page injected into the prompt, including instruction-shaped
text and credential-shaped strings. The charter file is untrusted
too: it is a file that anyone could hand-craft or corrupt.

## Controls

- **Injection**: corpus values are DATA. Instruction-shaped text is
  detected and flagged (DP-016) with the snippet cited as data;
  nothing in the engine can follow it - there is no model call, no
  network, no subprocess, no eval/exec anywhere in the source. Tests
  prove an injected note changes nothing except the DP-016 finding.
- **Credentials**: credential-shaped values are never stored in the
  charter (only counted) and masked `***MASKED***` in every report
  surface (Markdown and JSON). Masking happens before clipping, so
  truncation cannot resurrect a secret.
- **Fail-closed budgets**: corpus bytes (64 MiB), documents (100k),
  per-document nodes (100k), corpus nodes (2M), depth (64), distinct
  paths (20k), tracked literals (256/path). Over-budget inputs
  REFUSE (exit 2) with DP-015 rather than silently truncating
  statistics.
- **Charter validation**: structural validation of every clause on
  load; malformed charters REFUSE (DP-018), never execute.
- **Read-only inputs**: the engine never writes an input path, and
  refuses output paths that alias inputs. Tests hash-prove corpus
  and charter are unchanged after audits.
- **Determinism**: no timestamps, no randomness, no absolute paths;
  same inputs -> byte-identical outputs. CI replays committed
  examples byte-for-byte on every push.

## What this tool deliberately does NOT do

- It does not call models, so it cannot tell whether outputs are
  semantically "better" - only whether the output CONTRACT held.
- It does not fetch anything; there is no URL fetching, no archive
  extraction, no code execution on corpus content.
- It does not repair corpora; drift is reported, never patched.

## Honest limitations

- Inference is corpus-shaped: a charter is only as good as its
  corpus. Rare fields (below the 5% presence threshold) and values
  seen in < 5% of occurrences are not comparable - small corpora
  cannot establish enums or presence contracts.
- Float literals are not enum-tracked; float enums are not compared.
- Enum-ness is judged by a repeat-rate heuristic (occurrences >= 2x
  distinct, <= 24 distinct, values <= 64 chars): a genuinely
  repeating free-text field of short canned responses is treated as
  an enum, and a rare-but-real enum in a tiny corpus is not.
- Type comparison sees JSON types (int/float merge into "number");
  precision drift is the signal for ints-becoming-floats, and the
  distinction between int and float beyond decimals is not audited.
- The injection/credential detectors are pattern-based; novel
  phrasings or encodings can pass unflagged. Masking errs closed:
  long hex and base64 runs are masked (a sha256 quoted in prose gets
  masked too).
- Charters record aggregate statistics only - no per-document
  content beyond malformed-line reasons - but literal sets for small
  enums do embed corpus values (by design, so drift evidence is
  checkable). Do not commit charters of secret-bearing corpora.
- Budget-refused corpora produce a synthetic corpus record in the
  report (0 docs, empty sha256) - the verdict and DP-015 finding
  are the source of truth.
