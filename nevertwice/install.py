# -*- coding: utf-8 -*-
"""Generate (and optionally merge) hook or MCP configuration for each client.

Default is print-only. With --target and --apply the file is backed up (<file>.bak-nevertwice-<ts>)
and the NeverTwice entries are merged idempotently (existing entries are preserved).
"""
import datetime
import json
import os
import re
import shlex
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


def _split_cmd_tokens(cmd):
    if not isinstance(cmd, str) or not cmd.strip():
        return []
    try:
        raw = shlex.split(cmd, posix=False)
    except Exception:
        raw = cmd.split()
    out = []
    for tok in raw:
        if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
            tok = tok[1:-1]
        out.append(tok)
    return out


def _basename_lower(tok):
    return os.path.basename(str(tok or "").replace("\\", "/")).lower()


def _is_python_exe(tok):
    base = _basename_lower(tok)
    return bool(re.fullmatch(r"(pythonw?|python3|python\d+(\.\d+)?|py)(\.exe)?", base))


def _is_nevertwice_argv(tokens, expected_subcmd):
    """Verify exact NeverTwice launcher/module + subcommand from parsed argv tokens (no substring matching)."""
    if not tokens:
        return False
    base0 = _basename_lower(tokens[0])
    if base0 in ("nevertwice", "nevertwice.exe", "ntw", "ntw.exe", "ntw.py"):
        rest = tokens[1:]
        if not rest or rest[0] != expected_subcmd:
            return False
        return (expected_subcmd != "hook") or ("--client" in rest[1:])
    if not _is_python_exe(tokens[0]):
        return False
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "-m":
            if i + 2 < len(tokens) and tokens[i + 1] == "nevertwice" and tokens[i + 2] == expected_subcmd:
                rest = tokens[i + 3:]
                return (expected_subcmd != "hook") or ("--client" in rest)
            return False
        if t in ("-W", "-X"):
            i += 2
            continue
        if t.startswith("-"):
            i += 1
            continue
        if _basename_lower(t) == "ntw.py":
            if i + 1 < len(tokens) and tokens[i + 1] == expected_subcmd:
                rest = tokens[i + 2:]
                return (expected_subcmd != "hook") or ("--client" in rest)
        return False
    return False


def _is_managed_command(cmd):
    if not isinstance(cmd, str) or MARK not in cmd:
        return False
    return _is_nevertwice_argv(_split_cmd_tokens(cmd), "hook")


def _is_managed_hook_obj(obj):
    if isinstance(obj, dict):
        for k in ("command", "bash", "powershell"):
            if _is_managed_command(obj.get(k)):
                return True
    return False


def _is_managed_mcp_entry(entry):
    if not isinstance(entry, dict):
        return False
    cmd = entry.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    args = entry.get("args")
    if args is not None and not isinstance(args, list):
        return False
    tokens = [cmd] + [str(x) for x in (args or [])]
    return _is_nevertwice_argv(tokens, "mcp")


def _is_managed_group(group):
    if _is_managed_hook_obj(group):
        return True
    if isinstance(group, dict) and isinstance(group.get("hooks"), list):
        return any(_is_managed_hook_obj(h) for h in group["hooks"])
    return False


def _strip_managed_from_group(group):
    if isinstance(group, dict) and isinstance(group.get("hooks"), list):
        rem = [
            h for h in group["hooks"]
            if not _is_managed_hook_obj(h)
        ]
        if not rem:
            return None
        if len(rem) == len(group["hooks"]):
            return group
        cloned = dict(group)
        cloned["hooks"] = rem
        return cloned
    return None if _is_managed_hook_obj(group) else group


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


def unmerge(client, doc):
    """Remove only verified NeverTwice-managed hooks/MCP entries while preserving all third-party & co-grouped entries."""
    if not isinstance(doc, dict):
        return doc
    if client == "antigravity":
        grp = doc.get("nevertwice")
        if isinstance(grp, dict):
            cleaned_grp = {}
            for ev, cur in grp.items():
                if isinstance(cur, list):
                    kept = [c for g in cur if (c := _strip_managed_from_group(g)) is not None]
                    if kept:
                        cleaned_grp[ev] = kept
                else:
                    cleaned_grp[ev] = cur
            if cleaned_grp:
                doc["nevertwice"] = cleaned_grp
            else:
                doc.pop("nevertwice", None)
        return doc
    if client == "mcp":
        servers = doc.get("mcpServers")
        if isinstance(servers, dict) and "nevertwice" in servers and _is_managed_mcp_entry(servers["nevertwice"]):
            servers.pop("nevertwice", None)
        return doc
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        return doc
    events = hooks.get("events") if client == "zcode" else hooks
    if not isinstance(events, dict):
        return doc
    for ev, cur in list(events.items()):
        if not isinstance(cur, list):
            continue
        kept = []
        for g in cur:
            cleaned = _strip_managed_from_group(g)
            if cleaned is not None:
                kept.append(cleaned)
        events[ev] = kept
    return doc


def uninstall(client, target, apply=False):
    if client not in ("antigravity", "zcode", "codex", "claude-code", "cursor", "gemini-cli", "copilot", "mcp"):
        raise SystemExit(f"unknown client {client}")
    target = os.path.expanduser(target)
    if not os.path.exists(target):
        print(f"target not found: {target}", file=sys.stderr)
        return 1
    with open(target, "rb") as f:
        raw = f.read()
    bom, crlf = raw.startswith(b"\xef\xbb\xbf"), b"\r\n" in raw
    doc = unmerge(client, json.loads(raw.decode("utf-8-sig") or "{}"))
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if crlf:
        text = text.replace("\n", "\r\n")
    if not apply:
        print(text)
        print(f"\n(dry run; add --apply to write {target})", file=sys.stderr)
        return 0
    bak = f"{target}.bak-nevertwice-uninstall-{datetime.datetime.now():%Y%m%d-%H%M%S}"
    shutil.copy2(target, bak)
    print(f"backup: {bak}")
    with open(target, "wb") as f:
        f.write((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))
    with open(target, encoding="utf-8-sig") as f:
        json.loads(f.read())
    print(f"removed NeverTwice hooks from {target}")
    return 0
