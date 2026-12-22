# Changelog

## 0.2.7 — 2026-12-22

Streaming proxy hardening, tokenized uninstaller, and telemetry/TTL accuracy:

- **Full SSE stream inspection (`nevertwice/proxy.py`, `tests/test_planes.py`)**: Buffered complete `/v1/chat/completions` SSE responses before forwarding, implemented WHATWG multi-line SSE event reassembly (`_iter_sse_chunks`), inspected all `choices` independently (closing text-before-`tool_calls`, multi-choice, multi-line SSE, and streamed `Stop` bypasses), and emitted OpenAI-compatible blocked SSE envelopes.
- **Launcher-verified safe uninstaller (`nevertwice/install.py`, `nevertwice/cli.py`, `tests/test_install.py`)**: Added `ntw uninstall --client ... --target ... [--dry-run|--apply]` backed by exact argv tokenization (`_is_nevertwice_argv`), removing only verified NeverTwice hook/MCP entries while preserving co-grouped third-party hooks, lookalike scripts, BOM, and CRLF.
- **Ledger observation & closed-allowlist telemetry (`nevertwice/audit_ttl.py`, `nevertwice/adapters.py`, `nevertwice/engine.py`)**: Distinguished `MISSING_LEDGER` / `EMPTY_LEDGER` from `OBSERVED` with upper-bound `<= today` window checks; added `"unknown"` model fallback, closed `ALLOWED_THINKING_TIERS` allowlist (preventing free-text leakage), and backward-compatible tail `Event.thinking_tier` (`selftest` 701/701, `unittest` 59/59).

## 0.2.6 — 2026-12-22

Autonomous telemetry, grounded path hardening, and equivalence-verified Unity rule scoping:

- **Grounded path & Markdown URI extraction (`rules.py`, `evidence.toml`, `tests/test_evidence_paths.py`)**: Replaced regex path patchwork with a balanced-parenthesis Markdown link extractor and post-extraction percent-decoding, fixing `file:///D:/...` phantom-drive false positives and CJK punctuation swallowing while closing percent-encoded space and parenthesis prefix truncation bypasses.
- **Zero-plaintext telemetry, opaque stop-state & neutral triage (`engine.py`, `report.py`, `cli.py`)**: Added closed-set `diag_code` (`UNKNOWN` fallback), salted session hashing (`s_<12-hex>`), high-entropy metadata redaction (preserving real model slugs), and automatic zero-plaintext migration of legacy `stop-state.json` entries to opaque `k_<24-hex>` / `legacy_<24-hex>` keys; removed naive `PROMOTE_WARN_AT = 3` (`warn -> deny`) auto-promotion and upgraded `ntw report --json [--strict]` to combine `hits.jsonl` + `errors.log` with action-bucket separation and neutral triage signals (`WARN_CLUSTER`, `CARRY_GAP`, `HOOK_TIMEOUT`, `auto_action="none"`).
- **Equivalence-verified `UNITY-PROCESS-CMDLINE-ECHO` scoping (`rulepacks/unity.toml`, `tests/test_rules.py`)**: Eliminates false positives on single-query exact non-Unity process monitors (`rclone.exe`, `compact.exe`, etc.) while closing cross-line pipe/assignment/CRLF/backtick queries, wildcard/full-object dumpers (`Select-Object *`, `Format-List *`, `CommandL*`, `ConvertTo-Json/Csv/Xml/Html`, `Export-Csv/Clixml`), `Tee-Object`/`-OutVariable`, and structurally removing the fragile `Select-String -Quiet` exemption (`selftest` 701/701, `unittest` 54/54).

## 0.2.5 — 2026-12-22

- **Multi-file `ApplyPatch` pairing, 12 shell write vectors, live `policy-audit`, strict Stop verification & `>64KB` raw slicing**: Paired per-file patch diffs, hardened `shell_write_targets()`, added `ntw policy-audit --strict`, `(session, rule, fingerprint)` Stop cooldowns, and deterministic `ntw raw-slice` schema census + byte-parity verification.

## 0.2.4 — 2026-12-21

Long-term anti-bloat governance and synchronous fast-gate resilience:

- **Rule genealogy & TTL subtraction audit (`ntw audit-ttl`)**: Added optional rule metadata fields (`born_from_case`, `target_weakness`, `review_ttl_days`, `last_reviewed`) across all built-in rulepacks, strict schema validation in `rules.py`, preservation in `promote.py`, and a new `ntw audit-ttl [--today YYYY-MM-DD] [--days 90] [--latency-ms 50] [--json] [--strict]` command that identifies `OVERDUE` / `DUE_SOON` / `MISSING_METADATA` rules and zero-hit overdue de-scaffolding candidates for model-upgrade reviews (never auto-deleting safety rules).
- **Pre-execution regex latency firewall (`50ms` ReDoS guard)**: Added `benchmark_rule_latency()` to `rules.py`, wired into `selftest` and `audit-ttl`, catching catastrophic-backtracking regexes before they can hold Python's GIL in a live hook.
- **Synchronous `<=500ms` hook deadline `Fail-Open` & emergency `SAFE_MODE`**: Added configurable `[runtime].hook_timeout_ms = 500` (overridable via `NEVERTWICE_HOOK_TIMEOUT_MS`), `run_hook_with_timeout()` with daemon watchdog + CLI `os._exit(code)` hard exit returning exact client neutral wire output on I/O/UNC/lock stalls (logging `TIMEOUT_FAIL_OPEN` / `SLOW_HOOK`), and `NEVERTWICE_SAFE_MODE=1` / `AISMT_SAFE_MODE=1` zero-rule emergency bypass.

## 0.2.3 — 2026-12-21

- **`code` payload inspection (`adapters.py`)**: Extended `CMD_KEYS` with `"code"` so tools passing executable code/shell snippets via `code` fields (e.g. MCP `execute_code` / script runners) undergo the same `command` and mixed-patch guardrail evaluation.

## 0.2.2 — 2026-12-21

Security hardening across multi-file patches, per-line secret exemptions, `.git` path normalization, git flag handling, bytecode suppression, and best-effort ledger writes:

- **Multi-file `ApplyPatch` & mixed shell+patch evaluation**: `adapters.py` and `engine.py` now extract all `Add File` / `Update File` / `Delete File` / `Move to` targets (`Event.file_paths`) and strip patch blocks rather than dropping surrounding shell commands.
- **Per-line `SECRET-IN-SOURCE` exemptions (`unless` vs `unless_path`)**: `rules.py` evaluates `unless` only on the matched line (and `unless_path` only on terminal `.example`/`.sample`/`.template` filenames), closing whole-file `#000000` / `# EXAMPLE` / `.sample.bak` / `examples/` bypasses.
- **`.git` internal write normalization**: Normalizes `..`, Windows trailing dots/spaces (`.git./`), and 8.3 `GIT~1` segments, and covers `config`, `hooks/`, `info/`, `modules/`, and `worktrees/`.
- **Git & shell rule hardening**: `GIT-DESTRUCTIVE-UNSIGNED` and `GIT-BYPASS-VERIFY` handle git global flags (`-C`, `-c`, `--git-dir`, `--work-tree`), intermediate flags (`reset -q --hard`, `clean -e ... -fd`), `checkout .`, and `+refspec` force pushes; `SHELL-BYTE-TRUNCATE-CJK` also catches `--characters` and `--bytes`.
- **Resilient hook runtime & installer**: `ntw.py` disables `.pyc` bytecode generation (`sys.dont_write_bytecode = True`), `install.py` emits `-B`, quotes spaced paths, widens ZCode `PreToolUse` matcher to `.*`, preserves co-grouped third-party hooks, `engine.py`/`sdk.py` isolate unwritable ledger errors from `deny`/`block` verdicts, and `compiler.py` backs up existing sections before `adopt` rebuilds.

## 0.2.1 — 2026-12-20

- Neutral stdout handling for Copilot warn-only `PreToolUse` (`W11`), raw sample redaction in `hits.jsonl` (`sample_sha1` + `sample_len` only), pre-write budget refusal in `ntw compile build` (`W06`), and in-place replacement of managed hook entries (`W12`).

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
