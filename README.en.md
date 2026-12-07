# NeverTwice

[简体中文](README.md) | **English**

> Make every **class** of AI-coding-agent mistake happen **at most once** — across workspaces, models and clients.

## The problem

You run several AI coding clients (Codex, Claude Code, Gemini/Antigravity, ZCode/GLM, …) over several workspaces.
A model repeats the same mistake; another workspace, same mistake; another model, same mistake again.
You end up correcting **workspaces × models × recurrences** times.

Writing lessons into `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` does not scale:

1. **Prose is not enforcement.** In the author's real data, a rule "never truncate CJK output with `head -c`" was added to the global
   instructions — and the same client violated it 16 times the next day ([docs/case-study.md](docs/case-study.md)).
2. **Files grow until nobody reads them.** Hand-synced instruction files drift apart and bloat past 100 KB.

## What NeverTwice does

Register each mistake class **once**, then turn it into a **machine check shared by every client**:

| Component | Purpose |
|---|---|
| **Rule packs** `nevertwice/rulepacks/*.toml` | pattern + correct fix + **counterexamples that must trigger** + **negatives that must not** |
| **Hook engine** `ntw hook` | one rule set, many clients' PreToolUse / Stop hooks; blocks and tells the model the right way |
| **Evidence gate** (`evidence` pack) | the agent says "done / fixed" with no command, exit code or file path → sent back to add evidence |
| **Entry-file compiler** `ntw compile` | one section library → many `AGENTS.md`/`GEMINI.md`; core inline, long tail as an on-demand index, size budget enforced |
| **Pitfall inventory** `ntw inventory` | scattered per-project "lessons learned" → one index + class × workspace × client matrix |
| **Hit ledger & report** `ntw report` | every block recorded (rule × model × workspace); suggests warn→deny promotions |

## Quick start

Python ≥ 3.11, no third-party dependencies.

```bash
git clone https://github.com/lxt15226996276/NeverTwice.git && cd NeverTwice
python ntw.py selftest
cp examples/nevertwice.example.toml ~/nevertwice/nevertwice.toml
python ntw.py check "git reset --hard HEAD~1"
python ntw.py check --event Stop "Done, it's fixed now."
python ntw.py install --client claude-code --config ~/nevertwice/nevertwice.toml --target ~/.claude/settings.json          # dry run
python ntw.py install --client claude-code --config ~/nevertwice/nevertwice.toml --target ~/.claude/settings.json --apply  # backup + merge
```

## Client support

| Client | PreToolUse block | Stop evidence gate | Verification |
|---|---|---|---|
| Antigravity | ✅ | ✅ | live-tested in fresh sessions |
| ZCode | ✅ | ✅ (exit 2) | live-tested in fresh sessions |
| Codex | ✅ | ✅ | contract pinned from client source, fixture-tested |
| Claude Code | ✅ | ✅ | per public docs; community verification welcome |

A new client is one ~30-line adapter — see [docs/adapters.md](docs/adapters.md).

## Principles

1. **The unit of learning is a gate, not a memo.** A mistake seen twice must become a check with counterexamples.
2. **Every rule carries its own disproof.** Rules without `counterexamples`/`negatives` fail to load; `selftest` also mutation-tests the tests.
3. **Never over-grant.** No match = the client's neutral output, never an explicit allow; client approvals/sandboxes stay in charge.
4. **Fail open.** Internal errors never block the client; they go to an error log.
5. **Label uncertainty.** Heuristic statistics are marked as such; unverified client contracts say so.

## License

[MIT](LICENSE)
