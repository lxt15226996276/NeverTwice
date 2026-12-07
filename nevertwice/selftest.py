# -*- coding: utf-8 -*-
"""Self-test: every rule's examples, adapter wire contracts, fail-open, and test sensitivity (mutation)."""
import glob
import json
import os
import re
import tempfile

from . import adapters, config as config_mod, engine, rules as rules_mod

CLIENTS = sorted(adapters.ADAPTERS)

PAYLOADS = {
    "antigravity": lambda cmd: {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": "/w", "modelName": "m", "conversationId": "s"},
    "zcode": lambda cmd: {"cwd": "/w", "hookEventName": "PreToolUse", "sessionId": "s", "toolName": "Bash", "toolInput": {"command": cmd}},
    "codex": lambda cmd: {"session_id": "s", "cwd": "/w", "tool_name": "shell", "tool_input": {"command": cmd}},
    "claude-code": lambda cmd: {"session_id": "s", "cwd": "/w", "tool_name": "Bash", "tool_input": {"command": cmd}},
}
STOP_PAYLOADS = {
    "zcode": lambda msg: {"cwd": "/w", "hookEventName": "Stop", "sessionId": "s-stop", "responsePreview": msg},
    "codex": lambda msg: {"session_id": "s-stop-codex", "cwd": "/w", "last_assistant_message": msg},
    "claude-code": lambda msg: {"session_id": "s-stop-cc", "cwd": "/w", "last_assistant_message": msg},
}


def _cfg(tmp):
    return config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))


def check_rules(rules):
    fails, n = [], 0
    for r in rules:
        for c in CLIENTS:
            applies = r.applies_to(c)
            for ex in r.counterexamples:
                n += 1
                hit = r.matches(ex) and applies
                if hit != applies:
                    fails.append(f"{r.id} [{c}] counterexample missed: {ex[:60]}")
            for ex in r.negatives:
                n += 1
                if applies and r.matches(ex):
                    fails.append(f"{r.id} [{c}] false positive: {ex[:60]}")
    return n, fails


def check_mutation(rules):
    """Each rule's counterexamples must stop matching when its core regex is broken."""
    fails, never = [], re.compile("NEVER_MATCH_\u0000")
    for r in rules:
        attr = "pattern" if r.kind == "command" else "claim"
        saved = getattr(r, attr)
        setattr(r, attr, never)
        still = [ex for ex in r.counterexamples if r.matches(ex)]
        setattr(r, attr, saved)
        if still:
            fails.append(f"{r.id}: mutation not detected by {len(still)} counterexample(s)")
    return len(rules), fails


def check_contracts(rules):
    fails, n = [], 0
    with tempfile.TemporaryDirectory() as tmp:
        cfg = _cfg(tmp)
        for c in CLIENTS:
            for cmd, deny in (("git reset --hard HEAD~1", True), ("git status", False)):
                n += 1
                out, code, _ = engine.run_hook(c, "PreToolUse", json.dumps(PAYLOADS[c](cmd)), cfg, rules)
                if not deny:
                    ok = out == "" and code == 0  # neutral output, never explicit allow
                elif c == "antigravity":
                    ok = json.loads(out).get("decision") == "deny"
                elif c == "zcode":
                    ok = code == 2 and "deny" in out
                else:
                    ok = json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
                if not ok:
                    fails.append(f"contract [{c}] PreToolUse {cmd!r}: code={code} out={out[:80]!r}")
        # Stop contracts (payload-carried message clients)
        bad = "好的，问题已经修复了，现在可以正常运行，你再试一下就行。"
        good = "已修复：改了 src/a.py，pytest 退出码 0，12 passed。"
        for c, mk in STOP_PAYLOADS.items():
            for msg, block in ((good, False), (bad, True), (bad, False)):  # 3rd = loop guard (cooldown)
                n += 1
                out, code, _ = engine.run_hook(c, "Stop", json.dumps(mk(msg)), cfg, rules)
                blocked = (code == 2) if c == "zcode" else bool(out and json.loads(out).get("decision") == "block")
                if blocked != block:
                    fails.append(f"contract [{c}] Stop block={block} got {blocked} msg={msg[:20]}")
        # Antigravity Stop reads the transcript file
        tp = os.path.join(tmp, "transcript.jsonl")
        with open(tp, "w", encoding="utf-8") as f:
            f.write(json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": bad}, ensure_ascii=False) + "\n")
        for cont, block in ((True, False), (False, True)):
            n += 1
            payload = {"transcriptPath": tp, "conversationId": f"ag-{cont}", "continuationActive": cont, "cwd": "/w"}
            out, code, _ = engine.run_hook("antigravity", "Stop", json.dumps(payload), cfg, rules)
            blocked = bool(out and json.loads(out).get("decision") == "continue")
            if blocked != block:
                fails.append(f"contract [antigravity] Stop continuation={cont} block={block} got {blocked}")
    return n, fails


def check_fail_open():
    import subprocess, sys
    launcher = os.path.join(config_mod.REPO_DIR, "ntw.py")
    fails, n = [], 0
    with tempfile.TemporaryDirectory() as tmp:
        cfgp = os.path.join(tmp, "nevertwice.toml")
        with open(cfgp, "w", encoding="utf-8") as f:
            f.write('[runtime]\nledger_dir = "./ledger"\n')
        for c in CLIENTS:
            n += 1
            p = subprocess.run([sys.executable, launcher, "hook", "--client", c, "--event", "PreToolUse", "--config", cfgp],
                               input=b"{not json", capture_output=True)
            if p.returncode != 0 or p.stdout:
                fails.append(f"fail-open [{c}] rc={p.returncode} out={p.stdout[:60]!r}")
    return n, fails


def run(cfg=None, verbose=True):
    packs = sorted(glob.glob(os.path.join(config_mod.BUILTIN_PACKS, "*.toml")))
    extra = list(cfg.extra_rule_files) if cfg else []
    rules = rules_mod.load_files(packs + extra)
    total, fails = 0, []
    for name, fn in (("rules", lambda: check_rules(rules)), ("mutation", lambda: check_mutation(rules)),
                     ("contracts", lambda: check_contracts(rules)), ("fail-open", check_fail_open)):
        n, f = fn()
        total += n
        fails += f
        if verbose:
            print(f"  {name:<10} checks={n:<4} fails={len(f)}")
    if verbose:
        print(f"rules={len(rules)} packs={len(packs)}+{len(extra)} checks={total} fails={len(fails)}")
        for x in fails:
            print("  FAIL", x)
    return 1 if fails else 0
