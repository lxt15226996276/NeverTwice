# Changelog

## 0.2.0 — 2026-12-07

Architectural expansion from a 4-client hook script into **"1 Rule Kernel × 5 Enforcement Planes"** so users without specific paid IDE subscriptions — including hookless MCP extensions, CLI-only agents, and raw API builders — get full machine enforcement:

- **Kernel upgrades**:
  - Added `kind = "file_write"` rules + built-in `file-safety` pack (`SECRET-IN-SOURCE`, `WRITE-DOTGIT-INTERNAL`).
  - Added **Grounded Evidence Verification** (`verify_paths = true` on `stop` rules): blocks completion claims whose only cited evidence is nonexistent/hallucinated file paths on disk.
  - Added bilingual rule feedback (`title_en`, `fix_en`, `[runtime] lang = "auto" | "zh" | "en"`).
- **Plane 1 — Universal Client Hooks + Probe**:
  - Added `cursor` (`beforeShellExecution` + `stop`), `gemini-cli` (`BeforeTool` + `AfterAgent`), and `copilot` (`preToolUse`) presets.
  - Added config-driven `GenericJsonAdapter` (`[adapters.<name>]` in `nevertwice.toml`) to integrate any unlisted client without editing Python code.
  - Added `ntw probe` sanitized JSON payload schema recorder for zero-leakage community contract contributions.
  - Live-verified `codex` PreToolUse + Stop in addition to `antigravity` and `zcode`.
- **Plane 2 — Zero-dependency stdio MCP Server (`ntw mcp`)**:
  - Supports both newline-delimited JSON-RPC 2.0 and `Content-Length` framing; exposes `nevertwice_check_command`, `nevertwice_guarded_exec`, `nevertwice_check_file_write`, and `nevertwice_verify_completion` for Cline / Roo Code / Trae / Continue / Zed.
- **Plane 3 — CLI / Shell / Git Plane**:
  - Added `ntw exec`, `ntw wrap`, `ntw shim` (cross-platform PATH shims with recursion guard), and `ntw git-hook` (`pre-commit` staged diff scanner).
- **Plane 4 — Python SDK & Local OpenAI-Compatible API Proxy**:
  - Exported `from nevertwice import Guard` (`check_command`, `check_file_write`, `check_final`, `system_prompt`) + `examples/api_agent_loop.py`.
  - Added `ntw proxy` local HTTP reverse proxy for `/v1/chat/completions` with bounded 1-shot upstream self-correction retry and zero credential logging.
- **Plane 5 — Multi-format Compiler**:
  - `ntw compile` targets now support `format = "markdown" | "cursor-mdc" | "system-prompt"`.
- **Community Flywheel (`ntw promote`)**:
  - Added `ntw promote --rule <ID>` offline 4-gate promotion checker (disproof + mutation sensitivity, zero-PII & workspace-name scan, bilingual readiness, and anonymous hit-ledger PR card generator).
  - Added `docs/community-flywheel.md`, `.github/ISSUE_TEMPLATE/share-pitfall.yml` (no-regex pitfall sharing), and `.github/PULL_REQUEST_TEMPLATE.md`.

## 0.1.0 — 2026-12-07

First public cut, extracted from a real multi-client setup (3 workspaces × 3 clients × 7 agent roles).

- Hook engine with adapters for Antigravity, ZCode, Codex, Claude Code (PreToolUse + Stop).
- Rule packs: `core-shell`, `windows-powershell`, `unity`, `evidence`.
- `selftest`, `compile`, `inventory`, `report`, `install`.
