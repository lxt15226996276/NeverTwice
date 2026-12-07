# Changelog

## 0.1.0 — 2026-12-07

First public cut, extracted from a real multi-client setup (3 workspaces × 3 clients × 7 agent roles).

- Hook engine with adapters for Antigravity, ZCode, Codex, Claude Code (PreToolUse + Stop).
- Rule packs: `core-shell` (byte truncation, `--no-verify`, destructive git), `windows-powershell` (`&&` in PS 5.1),
  `unity` (process command-line echo), `evidence` (completion claim without evidence).
- `selftest`: rule examples × clients, mutation test, adapter wire contracts, fail-open.
- `compile`: section library → entry files with managed markers, tier pins, size budget, absorb, drift check.
- `inventory`, `report`, `install` (dry-run by default, backup before merge).

Known findings baked into the adapters:
- Antigravity treats a hook stdout of `{}` as **deny**; the neutral output must be empty stdout.
- ZCode PreToolUse blocks on exit code 2 with the reason on stderr.
