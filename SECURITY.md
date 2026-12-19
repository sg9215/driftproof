# Security Policy

## Supported versions

Only the latest release line is supported.

## Reporting a vulnerability

Report privately to the maintainer contact in the repository owner
profile. Please include a minimal reproducer. Do **not** open a
public issue for a suspected vulnerability.

## Design posture (summary)

- The engine is read-only on inputs; outputs are new paths, written
  atomically, and output paths that alias inputs are refused.
- No network, no subprocess, no eval/exec; the import set is
  whitelisted and pinned by tests.
- Corpus values are untrusted data: instruction-shaped text is
  flagged (DP-016), never followed; credential-shaped values are
  masked in every surface and never stored in a charter (DP-017).
- Inputs are bounded and fail closed (DP-015); charters are
  structurally validated on load and invalid ones REFUSE (DP-018).
- Deterministic reports: no timestamps, no randomness, no absolute
  paths; CI byte-replays committed examples.

Details and honest limitations live in `references/threat-model.md`.
