# -*- coding: utf-8 -*-
"""Generate (and optionally merge) hook configuration for each client.

Default is print-only. With --target and --apply the file is backed up (<file>.bak-nevertwice-<ts>)
and the NeverTwice entries are merged idempotently (existing hooks are preserved).
"""
import datetime
import json
import os
import shutil
import sys

from .config import REPO_DIR

EVENTS = ("PreToolUse", "Stop")
MARK = " hook --client "


def command(client, event, config_path):
    py = sys.executable.replace("\\", "/")
    launcher = os.path.join(REPO_DIR, "ntw.py")
    entry = launcher.replace("\\", "/") if os.path.exists(launcher) else "-m nevertwice"
    cfg = os.path.abspath(config_path).replace("\\", "/")
    return f"{py} {entry} hook --client {client} --event {event} --config {cfg}"


def snippet(client, config_path):
    if client == "antigravity":  # ~/.gemini/config/hooks.json  (named hook groups)
        return {"nevertwice": {
            "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": command(client, "PreToolUse", config_path), "timeout": 10}]}],
            "Stop": [{"type": "command", "command": command(client, "Stop", config_path), "timeout": 10}]}}
    if client == "zcode":  # ~/.zcode/cli/config.json -> hooks.events
        return {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": command(client, "PreToolUse", config_path), "timeout": 10}]}],
                "Stop": [{"hooks": [{"type": "command", "command": command(client, "Stop", config_path), "timeout": 10}]}]}
    if client in ("codex", "claude-code"):  # ~/.codex/hooks.json  |  ~/.claude/settings.json
        key = "timeout_sec" if client == "codex" else "timeout"
        return {"PreToolUse": [{"hooks": [{"type": "command", "command": command(client, "PreToolUse", config_path), key: 10}]}],
                "Stop": [{"hooks": [{"type": "command", "command": command(client, "Stop", config_path), key: 10}]}]}
    raise SystemExit(f"unknown client {client}")


def _has_mark(groups):
    return any(MARK in json.dumps(g, ensure_ascii=False) for g in groups)


def merge(client, doc, snip):
    if client == "antigravity":
        doc.update(snip)
        return doc
    events = doc.setdefault("hooks", {})
    if client == "zcode":
        events.setdefault("enabled", True)
        events = events.setdefault("events", {})
    for ev, groups in snip.items():
        cur = events.setdefault(ev, [])
        if not _has_mark(cur):
            cur.extend(groups)
    return doc


def run(client, config_path, target=None, apply=False):
    snip = snippet(client, config_path)
    if not target:
        print(json.dumps(snip, ensure_ascii=False, indent=2))
        return 0
    target = os.path.expanduser(target)
    raw = open(target, "rb").read() if os.path.exists(target) else b"{}"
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
    json.loads(open(target, encoding="utf-8-sig").read())
    print(f"merged NeverTwice hooks into {target}")
    return 0
