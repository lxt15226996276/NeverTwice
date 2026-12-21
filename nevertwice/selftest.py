# -*- coding: utf-8 -*-
"""Self-test: every rule's examples, all 7+1 adapter wire contracts, grounded evidence,
fail-open neutral outputs, and test sensitivity (mutation)."""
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
    "cursor": lambda cmd: {"hook_event_name": "beforeShellExecution", "conversation_id": "s", "command": cmd, "cwd": "/w"},
    "gemini-cli": lambda cmd: {"session_id": "s", "cwd": "/w", "tool_name": "run_shell_command", "tool_input": {"command": cmd}},
    "copilot": lambda cmd: {"sessionId": "s", "cwd": "/w", "toolName": "bash", "toolArgs": {"command": cmd}},
}
STOP_PAYLOADS = {
    "zcode": lambda msg: {"cwd": "/w", "hookEventName": "Stop", "sessionId": "s-stop-zc", "responsePreview": msg},
    "codex": lambda msg: {"session_id": "s-stop-codex", "cwd": "/w", "last_assistant_message": msg},
    "claude-code": lambda msg: {"session_id": "s-stop-cc", "cwd": "/w", "last_assistant_message": msg},
    "cursor": lambda msg: {"conversation_id": "s-stop-cur", "cwd": "/w", "response": msg},
    "gemini-cli": lambda msg: {"session_id": "s-stop-gcli", "cwd": "/w", "prompt_response": msg},
}


def _cfg(tmp):
    return config_mod.Config(
        base_dir=tmp,
        ledger_dir=os.path.join(tmp, "ledger"),
        custom_adapters={
            "custom-json": {
                "command_path": "payload.cmd",
                "final_text_path": "payload.reply",
                "session_path": "sid",
                "neutral_stdout": '{"ok":true}',
                "deny_template": '{"ok":false,"why":{reason_json}}',
                "block_template": '{"retry":true,"why":{reason_json}}',
            }
        },
    )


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
        if r.kind == "command":
            attrs = ["pattern"]
        elif r.kind == "file_write":
            attrs = [a for a in ("path_pattern", "content_pattern") if getattr(r, a) is not None]
        else:
            attrs = ["claim"]
        attr = attrs[0]
        saved = getattr(r, attr)
        setattr(r, attr, never)
        still = [ex for ex in r.counterexamples if r.matches(ex)]
        setattr(r, attr, saved)
        if still:
            fails.append(f"{r.id}: mutation on {attr} not detected by {len(still)} counterexample(s)")
    return len(rules), fails


def _expected_neutral_pre(client):
    if client == "cursor":
        return '{"permission": "allow"}'
    if client == "gemini-cli":
        return "{}"
    return ""


def _is_denied_pre(client, out, code):
    if client in ("antigravity", "gemini-cli"):
        return code == 0 and json.loads(out).get("decision") == "deny"
    if client == "zcode":
        return code == 2 and "deny" in out
    if client == "cursor":
        return code == 0 and json.loads(out).get("permission") == "deny"
    if client == "copilot":
        return code == 0 and json.loads(out).get("permissionDecision") == "deny"
    return code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def _is_blocked_stop(client, out, code):
    if client == "zcode":
        return code == 2
    if not out or out == "{}":
        return False
    d = json.loads(out)
    if client == "cursor":
        return bool(d.get("followup_message"))
    if client == "gemini-cli":
        return d.get("decision") == "deny"
    if client == "antigravity":
        return d.get("decision") == "continue"
    return d.get("decision") == "block"


def check_contracts(rules):
    fails, n = [], 0
    with tempfile.TemporaryDirectory() as tmp:
        cfg = _cfg(tmp)
        for c in CLIENTS:
            for cmd, deny in (("git reset --hard HEAD~1", True), ("git status", False)):
                n += 1
                out, code, _ = engine.run_hook(c, "PreToolUse", json.dumps(PAYLOADS[c](cmd)), cfg, rules)
                ok = _is_denied_pre(c, out, code) if deny else (out == _expected_neutral_pre(c) and code == 0)
                if not ok:
                    fails.append(f"contract [{c}] PreToolUse {cmd!r}: code={code} out={out[:80]!r}")

        # Custom declarative JSON adapter contract
        for cmd, deny in (("git reset --hard HEAD~1", True), ("git status", False)):
            n += 1
            raw = json.dumps({"payload": {"cmd": cmd}, "sid": "cs1"})
            out, code, _ = engine.run_hook("custom-json", "PreToolUse", raw, cfg, rules)
            ok = (json.loads(out).get("ok") is False) if deny else (out == '{"ok":true}' and code == 0)
            if not ok:
                fails.append(f"contract [custom-json] PreToolUse {cmd!r}: out={out!r}")

        # Stop contracts + cooldown loop guard
        bad = "好的，问题已经修复了，现在可以正常运行，你再试一下就行。"
        good = "已修复：改了 src/a.py，pytest 退出码 0，12 passed。"
        for c, mk in STOP_PAYLOADS.items():
            for msg, block in ((good, False), (bad, True), (bad, False)):
                n += 1
                out, code, _ = engine.run_hook(c, "Stop", json.dumps(mk(msg)), cfg, rules)
                blocked = _is_blocked_stop(c, out, code)
                if blocked != block:
                    fails.append(f"contract [{c}] Stop block={block} got {blocked} out={out[:60]!r}")

        # Antigravity Stop reads transcript file
        tp = os.path.join(tmp, "transcript.jsonl")
        with open(tp, "w", encoding="utf-8") as f:
            f.write(json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": bad}, ensure_ascii=False) + "\n")
        for cont, block in ((True, False), (False, True)):
            n += 1
            payload = {"transcriptPath": tp, "conversationId": f"ag-{cont}", "continuationActive": cont, "cwd": "/w"}
            out, code, _ = engine.run_hook("antigravity", "Stop", json.dumps(payload), cfg, rules)
            if _is_blocked_stop("antigravity", out, code) != block:
                fails.append(f"contract [antigravity] Stop continuation={cont} block={block}")

        # Grounded evidence check: hallucinated path in real cwd -> blocked; real file -> allowed
        ws = os.path.join(tmp, "real_ws")
        os.makedirs(os.path.join(ws, "src"), exist_ok=True)
        with open(os.path.join(ws, "src", "real.py"), "w", encoding="utf-8") as f:
            f.write("x = 1\n")
        for idx, (msg, expect_block) in enumerate([
            ("Fixed the issue in src/hallucinated_ghost.py.", True),
            ("Fixed the issue in src/real.py.", False),
        ]):
            n += 1
            raw = json.dumps({"session_id": f"ground-{idx}", "cwd": ws, "last_assistant_message": msg})
            out, code, _ = engine.run_hook("codex", "Stop", raw, cfg, rules)
            if _is_blocked_stop("codex", out, code) != expect_block:
                fails.append(f"grounded-evidence case {idx} expect={expect_block} msg={msg!r}")
    return n, fails


def check_genealogy_and_latency(rules, builtin_only_dir=None, latency_budget_ms=50.0):
    """Verify built-in rulepacks carry valid genealogy/TTL metadata and all rules stay under regex latency budget."""
    fails, n = [], 0
    builtin_norm = os.path.normcase(os.path.abspath(builtin_only_dir or config_mod.BUILTIN_PACKS))
    for r in rules:
        is_builtin = bool(r.origin) and os.path.normcase(os.path.abspath(r.origin)).startswith(builtin_norm)
        if is_builtin:
            n += 1
            if not (r.born_from_case and r.target_weakness and r.review_ttl_days > 0 and r.last_reviewed):
                fails.append(f"genealogy missing required TTL fields on built-in rule {r.id}")
        n += 1
        max_ms, exceeded, worst = rules_mod.benchmark_rule_latency(r, budget_ms=latency_budget_ms)
        if exceeded:
            fails.append(f"latency {r.id} took {max_ms}ms > {latency_budget_ms}ms on {worst}")
    return n, fails


def check_fail_open():
    import subprocess
    import sys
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
            expected = _expected_neutral_pre(c).encode("utf-8")
            if p.returncode != 0 or p.stdout != expected:
                fails.append(f"fail-open [{c}] rc={p.returncode} out={p.stdout[:60]!r} expected={expected!r}")
        # Safe-mode bypass: destructive command MUST return neutral wire output when NEVERTWICE_SAFE_MODE=1
        env_safe = {**os.environ, "NEVERTWICE_SAFE_MODE": "1"}
        n += 1
        p_safe = subprocess.run(
            [sys.executable, launcher, "hook", "--client", "codex", "--event", "PreToolUse", "--config", cfgp],
            input=json.dumps(PAYLOADS["codex"]("git reset --hard HEAD~1")).encode("utf-8"),
            capture_output=True,
            env=env_safe,
        )
        if p_safe.returncode != 0 or p_safe.stdout != b"":
            fails.append(f"safe-mode [codex] rc={p_safe.returncode} out={p_safe.stdout[:60]!r}")
    return n, fails


def check_repo_hygiene():
    win_priv = re.compile(r"[A-Za-z]:[\\/]+(?:Users|C_Storage|PersonalButler)[\\/]")
    tok_re = re.compile(r"AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}")
    fails, n = [], 0
    for root, dirs, files in os.walk(config_mod.REPO_DIR):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache")]
        for fn in files:
            if not fn.endswith((".py", ".toml", ".md", ".yml")):
                continue
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, config_mod.REPO_DIR).replace("\\", "/")
            n += 1
            with open(p, encoding="utf-8", errors="replace") as f:
                txt = f.read()
            if win_priv.search(txt):
                fails.append(f"hygiene personal path in {rel}")
            if rel != "nevertwice/rulepacks/file-safety.toml" and tok_re.search(txt):
                fails.append(f"hygiene credential token in {rel}")
    return n, fails


def run(cfg=None, verbose=True):
    packs = sorted(glob.glob(os.path.join(config_mod.BUILTIN_PACKS, "*.toml")))
    extra = list(cfg.extra_rule_files) if cfg else []
    rules = rules_mod.load_files(packs + extra)
    total, fails = 0, []
    for name, fn in (("rules", lambda: check_rules(rules)), ("mutation", lambda: check_mutation(rules)),
                     ("genealogy", lambda: check_genealogy_and_latency(rules)),
                     ("contracts", lambda: check_contracts(rules)), ("fail-open", check_fail_open),
                     ("hygiene", check_repo_hygiene)):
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
