# -*- coding: utf-8 -*-
"""Generate (and optionally merge) hook or MCP configuration for each client.

Default is print-only. With --target and --apply the file is backed up (<file>.bak-nevertwice-<ts>)
and the NeverTwice entries are merged idempotently (existing entries are preserved).
"""
import datetime
import json
import os
import shutil
import sys

from .config import REPO_DIR

MARK = " hook --client "


def _entry_parts(config_path):
    py = sys.executable.replace("\\", "/")
    launcher = os.path.join(REPO_DIR, "ntw.py")
    entry = launcher.replace("\\", "/") if os.path.exists(launcher) else "-m nevertwice"
    cfg = os.path.abspath(config_path).replace("\\", "/")
    return py, entry, cfg


def _q(token):
    return f'"{token}"' if (" " in token and not token.startswith("-m ")) else token


def command(client, event, config_path):
    py, entry, cfg = _entry_parts(config_path)
    return f"{_q(py)} -B {_q(entry)} hook --client {client} --event {event} --config {_q(cfg)}"


def snippet(client, config_path):
    if client == "antigravity":  # ~/.gemini/config/hooks.json (named hook groups)
        return {"nevertwice": {
            "PreToolUse": [{"matcher": "run_command|write_file|edit_file",
                            "hooks": [{"type": "command", "command": command(client, "PreToolUse", config_path), "timeout": 10}]}],
            "Stop": [{"type": "command", "command": command(client, "Stop", config_path), "timeout": 10}]}}
    if client == "zcode":  # ~/.zcode/cli/config.json -> hooks.events
        return {"PreToolUse": [{"matcher": ".*",
                                "hooks": [{"type": "command", "command": command(client, "PreToolUse", config_path), "timeout": 10}]}],
                "Stop": [{"hooks": [{"type": "command", "command": command(client, "Stop", config_path), "timeout": 10}]}]}
    if client in ("codex", "claude-code"):  # ~/.codex/hooks.json | ~/.claude/settings.json
        key = "timeout_sec" if client == "codex" else "timeout"
        return {"PreToolUse": [{"hooks": [{"type": "command", "command": command(client, "PreToolUse", config_path), key: 10}]}],
                "Stop": [{"hooks": [{"type": "command", "command": command(client, "Stop", config_path), key: 10}]}]}
    if client == "cursor":  # ~/.cursor/hooks.json | .cursor/hooks.json
        return {"beforeShellExecution": [{"command": command(client, "PreToolUse", config_path), "timeout": 10}],
                "stop": [{"command": command(client, "Stop", config_path), "timeout": 10}]}
    if client == "gemini-cli":  # ~/.gemini/settings.json | .gemini/settings.json
        return {"BeforeTool": [{"matcher": ".*", "hooks": [{"name": "nevertwice-pre", "type": "command",
                                                            "command": command(client, "PreToolUse", config_path)}]}],
                "AfterAgent": [{"hooks": [{"name": "nevertwice-stop", "type": "command",
                                           "command": command(client, "Stop", config_path)}]}]}
    if client == "copilot":  # .github/hooks/nevertwice.json
        cmd = command(client, "PreToolUse", config_path)
        return {"preToolUse": [{"type": "command", "bash": cmd, "powershell": cmd, "timeoutSec": 10}]}
    if client == "mcp":  # Cline / Roo Code / Continue / Trae / Zed / Cherry Studio MCP config
        py, entry, cfg = _entry_parts(config_path)
        args = ["-B", entry, "mcp", "--config", cfg] if entry != "-m nevertwice" else ["-B", "-m", "nevertwice", "mcp", "--config", cfg]
        return {"mcpServers": {"nevertwice": {"command": py, "args": args}}}
    raise SystemExit(f"unknown client {client}")


def _is_managed_group(group):
    return MARK in json.dumps(group, ensure_ascii=False)


def _strip_managed_from_group(group):
    if isinstance(group, dict) and isinstance(group.get("hooks"), list):
        rem = [
            h for h in group["hooks"]
            if not (isinstance(h, dict) and MARK in json.dumps(h, ensure_ascii=False))
        ]
        if not rem:
            return None
        if len(rem) == len(group["hooks"]):
            return group
        cloned = dict(group)
        cloned["hooks"] = rem
        return cloned
    return None if _is_managed_group(group) else group


def merge(client, doc, snip):
    if client == "antigravity":
        doc.update(snip)
        return doc
    if client == "mcp":
        doc.setdefault("mcpServers", {}).update(snip["mcpServers"])
        return doc
    if client in ("cursor", "copilot"):
        doc.setdefault("version", 1)
    events = doc.setdefault("hooks", {})
    if client == "zcode":
        events.setdefault("enabled", True)
        events = events.setdefault("events", {})
    for ev, groups in snip.items():
        cur = events.setdefault(ev, [])
        # W12 + v0.2.2: Replace existing NeverTwice-managed hooks in-place while preserving co-grouped third-party hooks
        kept = []
        for g in cur:
            cleaned = _strip_managed_from_group(g)
            if cleaned is not None:
                kept.append(cleaned)
        kept.extend(groups)
        events[ev] = kept
    return doc


def run(client, config_path, target=None, apply=False):
    snip = snippet(client, config_path)
    if not target:
        print(json.dumps(snip, ensure_ascii=False, indent=2))
        return 0
    target = os.path.expanduser(target)
    if os.path.exists(target):
        with open(target, "rb") as f:
            raw = f.read()
    else:
        raw = b"{}"
    bom, crlf = raw.startswith(b"\xef\xbb\xbf"), b"\r\n" in raw
    doc = merge(client, json.loads(raw.decode("utf-8-sig") or "{}"), snip)
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if crlf:
        text = text.replace("\n", "\r\n")
    if not apply:
        print(text)
        print(f"\n(dry run; add --apply to write {target})", file=sys.stderr)
        return 0
    if os.path.exists(target):
        bak = f"{target}.bak-nevertwice-{datetime.datetime.now():%Y%m%d-%H%M%S}"
        shutil.copy2(target, bak)
        print(f"backup: {bak}")
    os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
    with open(target, "wb") as f:
        f.write((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))
    with open(target, encoding="utf-8-sig") as f:
        json.loads(f.read())
    print(f"merged NeverTwice config into {target}")
    return 0
