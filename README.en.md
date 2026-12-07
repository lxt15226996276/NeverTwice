# NeverTwice

[简体中文](README.md) | **English**

> Make every **class** of AI coding-agent mistake happen **at most once** — across workspaces and models, whether you use a paid IDE client, a free MCP extension, a CLI agent, or raw LLM APIs.

---

## Why v0.2: 1 Rule Kernel × 5 Enforcement Planes

Not everyone subscribes to the same AI coding clients — many developers use hookless IDE extensions (Cline, Roo Code, Trae, Continue, Zed), terminal-only tools (Aider, OpenCode, scripts), or direct LLM APIs (OpenAI, Anthropic, DeepSeek, OpenRouter).

NeverTwice compiles **one TOML rule set** (`command`, `file_write`, and grounded `stop` evidence rules with automatic English/Chinese feedback) across **five orthogonal enforcement planes**:

| How you use AI | Plane | One-liner setup |
|---|---|---|
| **Hook-capable clients** (Claude Code, Codex, Cursor, Gemini CLI, Copilot, Antigravity, ZCode) | **1. Lifecycle Hooks** (`ntw hook`) | `python ntw.py install --client cursor --config ntw.toml --target ~/.cursor/hooks.json --apply` |
| **Unlisted / custom hook clients** | **1b. Declarative JSON Adapter + `ntw probe`** | Add 4 lines under `[adapters.my-client]` in `nevertwice.toml` — zero Python changes |
| **Hookless MCP clients** (Cline, Roo Code, Trae, Continue, Zed, Cherry Studio) | **2. Zero-dep stdio MCP Server** (`ntw mcp`) | `python ntw.py install --client mcp --config ntw.toml` (4 tools incl. `nevertwice_verify_completion`) |
| **CLI agents & scripts** (Aider, OpenCode, Goose, CI scripts) | **3. CLI & Git Plane** (`exec` / `shim` / `wrap` / `git-hook`) | `python ntw.py shim --dir ~/.ntw-shims` + `python ntw.py git-hook install --repo .` |
| **Python raw API / custom agent loops** (OpenAI, Anthropic, DeepSeek, LangGraph) | **4a. Python SDK** (`Guard`) | `from nevertwice import Guard` — see [examples/api_agent_loop.py](examples/api_agent_loop.py) |
| **Polyglot raw API apps** (Node / Go / Rust / OpenAI-compatible SDKs) | **4b. Local HTTP API Proxy** (`ntw proxy`) | `python ntw.py proxy --upstream https://api.openai.com` → `OPENAI_BASE_URL=http://127.0.0.1:18787/v1` |
| **Static instructions & API prompts** | **5. Multi-format Compiler** (`ntw compile`) | Compiles `AGENTS.md`, `.cursor/rules/*.mdc` frontmatter, and raw API `system_prompt.txt` within size budgets |

---

## Quick Start

Requires Python ≥ 3.11, **zero third-party dependencies**.

```bash
git clone https://github.com/lxt15226996276/NeverTwice.git && cd NeverTwice
python ntw.py selftest

# Test commands, hardcoded-secret file writes, and un-evidenced completion claims
python ntw.py check "git reset --hard HEAD~1"
python ntw.py check --file-write "src/app.py::KEY='ghp_1234567890abcdefghijklmnopqrstuvwxyzAB'"
python ntw.py check --event Stop "Done, everything works now."

# CLI / Git plane
python ntw.py exec -- git status
python ntw.py git-hook install --repo .

# MCP server (stdio) & OpenAI-compatible local guardrail proxy
python ntw.py mcp
python ntw.py proxy --listen 127.0.0.1:18787 --upstream https://api.openai.com
```

## Highlights

- **Grounded Evidence Check (`verify_paths = true`)**: Catches agents that try to game "show evidence" prompts by hallucinating nonexistent file paths — NeverTwice verifies cited relative paths against `cwd` on disk.
- **Bilingual Auto-Detection (`lang = "auto" | "en" | "zh"`)**: Responds in English to English commands/replies and in Chinese to CJK inputs.
- **Mutation-Tested Rules**: Rules without `counterexamples` and `negatives` refuse to load; `selftest` mutates every rule's core regex to prove the examples are sensitive.
- **Community Contract Probe (`ntw probe`)**: Records sanitized JSON schemas (`<str:len>`, zero personal data) so contributors can add golden fixtures for any client without sharing private prompts.

## Community Flywheel: Battle-Test Locally, Feed Back Globally

Every developer hits different recurring AI mistakes across stacks (Python, TypeScript/React, Rust, Docker, SQL, Unity, mobile/minigames). NeverTwice turns individual scars into shared immunity — see **[docs/community-flywheel.md](docs/community-flywheel.md)**:

1. **Protect yourself first**: Drop new rules into your private `local-rules.toml` (`action = "warn"` -> `"deny"` after a few days of real work).
2. **One-command sanitization & PR card (`ntw promote`)**:
   ```bash
   python ntw.py promote --rule YOUR-RULE-ID --config ~/nevertwice/nevertwice.toml --pack docker
   ```
   Runs 4 offline gates (counterexample + mutation sensitivity, zero-PII/workspace scan, bilingual `en`+`zh` hints, and anonymous hit-ledger counts) and outputs a ready-to-paste PR card.
3. **No regex required**: Open a **[Share a Battle-Tested AI Mistake](../../issues/new?template=share-pitfall.yml)** Issue with a sanitized real failure and expected fix.

## License

[MIT](LICENSE)
