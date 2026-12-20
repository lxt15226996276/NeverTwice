# -*- coding: utf-8 -*-
"""Client adapters: translate each client's hook payload into a common Event,
and render a Decision back into the exact wire format that client expects.

Verification tiers (see docs/adapters.md):
  antigravity  - live-verified  (PreToolUse + Stop)
  codex        - live-verified  (PreToolUse + Stop, also pinned from schema.rs)
  zcode        - live-verified  (PreToolUse + Stop)
  claude-code  - spec-pinned    (official hooks docs; shares wire format with codex)
  cursor       - spec-pinned    (official .cursor/hooks.json beforeShellExecution + stop)
  gemini-cli   - spec-pinned    (official .gemini/settings.json BeforeTool + AfterAgent)
  copilot      - spec-pinned    (official .github/hooks/*.json preToolUse)

Users with any unlisted client can also declare `[adapters.<name>]` in nevertwice.toml
using GenericJsonAdapter — zero Python changes required.
"""
import json
import os
import re
from dataclasses import dataclass, field

CMD_KEYS = ("command", "CommandLine", "cmd", "script", "code")
PATH_KEYS = ("file_path", "Path", "path", "target_file", "filePath")
CONTENT_KEYS = ("content", "Content", "new_string", "Replacement", "newText", "file_text", "patch")
CONT_KEYS = ("continuationActive", "stop_hook_active", "stopHookActive")
PATCH_HEADER_RE = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$", re.M)
PATCH_BLOCK_RE = re.compile(r"\*\*\* Begin Patch[\s\S]*?(?:\*\*\* End Patch|$)")


@dataclass
class Event:
    client: str
    event: str                 # "PreToolUse" | "Stop"
    tool: str = ""
    command: str = ""
    file_path: str = ""
    file_content: str = ""
    file_paths: list = field(default_factory=list)
    final_text: str = ""
    model: str = ""
    session: str = ""
    cwd: str = ""
    continuation: bool = False  # True = already inside a hook-forced continuation
    raw: dict = field(default_factory=dict)


@dataclass
class Decision:
    kind: str = "none"         # none | deny | warn | block
    reasons: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)

    @property
    def blocked(self):
        return self.kind in ("deny", "block")

    @property
    def text(self):
        return "\n".join(self.reasons)


def _as_dict(args):
    if isinstance(args, dict):
        return args
    if isinstance(args, str) and args.lstrip().startswith("{"):
        try:
            parsed = json.loads(args)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _strip_patch_blocks(text):
    if "*** Begin Patch" not in text:
        return text
    stripped = PATCH_BLOCK_RE.sub("", text).strip()
    return stripped


def _command_from(args):
    if isinstance(args, str) and not args.lstrip().startswith("{"):
        return _strip_patch_blocks(args)
    d = _as_dict(args)
    for k in CMD_KEYS:
        v = d.get(k)
        if isinstance(v, str):
            return _strip_patch_blocks(v)
        if isinstance(v, list):
            return _strip_patch_blocks(" ".join(str(x) for x in v))
    return ""


def _file_writes_from(tool, args):
    raw_patch = args if isinstance(args, str) else ""
    d = _as_dict(args)
    if not raw_patch:
        for k in (*CMD_KEYS, "patch", "input"):
            v = d.get(k)
            if isinstance(v, str) and "*** Begin Patch" in v:
                raw_patch = v
                break
    if "*** Begin Patch" in raw_patch:
        targets = []
        for raw_t in PATCH_HEADER_RE.findall(raw_patch):
            t = raw_t.strip()
            if t and t not in targets:
                targets.append(t)
        added_lines = [
            ln[1:] for ln in raw_patch.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        patch_body = "\n".join(added_lines) if added_lines else raw_patch
        return targets, patch_body

    tl = (tool or "").lower()
    if any(m in tl for m in ("read", "view", "grep", "search", "list", "glob")):
        return [], ""

    path = ""
    for k in PATH_KEYS:
        v = d.get(k)
        if isinstance(v, str) and v:
            path = v
            break
    parts = []
    for k in CONTENT_KEYS:
        v = d.get(k)
        if isinstance(v, str) and v:
            parts.append(v)
    if isinstance(d.get("Edits"), list):
        for item in d["Edits"]:
            if isinstance(item, dict) and isinstance(item.get("Replacement"), str):
                parts.append(item["Replacement"])
    if isinstance(d.get("edits"), list):
        for item in d["edits"]:
            if isinstance(item, dict):
                for ck in ("new_string", "newText", "Replacement", "content"):
                    if isinstance(item.get(ck), str):
                        parts.append(item[ck])
    content = "\n".join(parts)
    if path and (content or any(m in tl for m in ("write", "edit", "create", "patch", "save"))):
        return [path], content
    return ([], content) if content and any(m in tl for m in ("write", "edit", "patch")) else ([], "")


def _file_write_from(tool, args):
    fps, fc = _file_writes_from(tool, args)
    return (fps[0] if fps else ""), fc


def _continuation(evt):
    return any(bool(evt.get(k)) for k in CONT_KEYS)


def _dot_get(obj, dotted):
    if not dotted:
        return ""
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return ""
    return cur if isinstance(cur, str) else (json.dumps(cur, ensure_ascii=False) if cur is not None else "")


def _last_model_message_from_transcript(path, tail_bytes=2_000_000):
    """Antigravity transcript.jsonl: last MODEL / PLANNER_RESPONSE line with text content."""
    if not path or not os.path.exists(path):
        return ""
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - tail_bytes))
        data = f.read().decode("utf-8", "replace")
    for line in reversed(data.splitlines()):
        try:
            row = json.loads(line)
        except Exception:
            continue
        if row.get("source") == "MODEL" and row.get("type") == "PLANNER_RESPONSE" and row.get("content"):
            return row["content"]
    return ""


class Adapter:
    name = "base"
    verification = "spec-pinned"

    def parse(self, event, evt):
        raise NotImplementedError

    def render(self, ev, d):
        """Return (stdout, exit_code, stderr)."""
        raise NotImplementedError


class Antigravity(Adapter):
    name = "antigravity"
    verification = "live-verified"

    def parse(self, event, evt):
        tc = evt.get("toolCall") or {}
        tool, args = tc.get("name", ""), tc.get("args") or {}
        fps, fc = _file_writes_from(tool, args)
        final = _last_model_message_from_transcript(evt.get("transcriptPath")) if event == "Stop" else ""
        return Event(self.name, event, tool=tool, command=_command_from(args),
                     file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps,
                     final_text=final, model=evt.get("modelName", ""), session=evt.get("conversationId", ""),
                     cwd=evt.get("cwd", ""), continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        # IMPORTANT: stdout "{}" is treated as DENY by Antigravity (live-verified). Neutral = empty stdout.
        if ev.event == "PreToolUse" and d.kind == "deny":
            return json.dumps({"decision": "deny", "reason": d.text}, ensure_ascii=False), 0, ""
        if ev.event == "Stop" and d.kind == "block":
            return json.dumps({"decision": "continue", "reason": d.text}, ensure_ascii=False), 0, ""
        return "", 0, (d.text if d.kind == "warn" else "")


class Codex(Adapter):
    name = "codex"
    verification = "live-verified"

    def parse(self, event, evt):
        tool, args = evt.get("tool_name", ""), evt.get("tool_input")
        fps, fc = _file_writes_from(tool, args)
        return Event(self.name, event, tool=tool, command=_command_from(args),
                     file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps,
                     final_text=evt.get("last_assistant_message") or "", model=evt.get("model") or self.name,
                     session=evt.get("session_id", ""), cwd=evt.get("cwd", ""),
                     continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        if ev.event == "PreToolUse" and d.kind == "deny":
            return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                      "permissionDecisionReason": d.text}}, ensure_ascii=False), 0, ""
        if ev.event == "Stop" and d.kind == "block":
            return json.dumps({"decision": "block", "reason": d.text}, ensure_ascii=False), 0, ""
        return "", 0, (d.text if d.kind == "warn" else "")


class ClaudeCode(Codex):
    name = "claude-code"
    verification = "spec-pinned"


class ZCode(Adapter):
    name = "zcode"
    verification = "live-verified"

    def parse(self, event, evt):
        tool = evt.get("toolName") or evt.get("tool_name") or ""
        args = evt.get("toolInput") or evt.get("tool_input")
        fps, fc = _file_writes_from(tool, args)
        return Event(self.name, event, tool=tool, command=_command_from(args),
                     file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps,
                     final_text=evt.get("responsePreview") or evt.get("last_assistant_message") or "",
                     model=evt.get("model") or "zcode", session=evt.get("sessionId", ""), cwd=evt.get("cwd", ""),
                     continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        if d.kind in ("deny", "block"):
            payload = {"decision": "block", "reason": d.text}
            if ev.event == "PreToolUse":
                payload["hookSpecificOutput"] = {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": d.text}
            return json.dumps(payload, ensure_ascii=False), 2, d.text
        return "", 0, (d.text if d.kind == "warn" else "")


class Cursor(Adapter):
    """Cursor (.cursor/hooks.json): beforeShellExecution + stop."""
    name = "cursor"
    verification = "spec-pinned"

    def parse(self, event, evt):
        tool = evt.get("tool_name") or evt.get("hook_event_name") or "shell"
        cmd = evt.get("command") if isinstance(evt.get("command"), str) else _command_from(evt.get("tool_input"))
        fps, fc = _file_writes_from(tool, evt.get("tool_input") or evt)
        roots = evt.get("workspace_roots") or []
        cwd = evt.get("cwd") or (roots[0] if roots else "")
        final = evt.get("response") or evt.get("last_assistant_message") or evt.get("text") or ""
        return Event(self.name, event, tool=tool, command=cmd,
                     file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps,
                     final_text=final, model=evt.get("model") or "cursor",
                     session=evt.get("conversation_id") or evt.get("session_id") or "",
                     cwd=cwd, continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        if ev.event == "PreToolUse":
            if d.kind == "deny":
                return json.dumps({"permission": "deny", "user_message": d.text, "agent_message": d.text},
                                  ensure_ascii=False), 0, ""
            # Cursor beforeShellExecution expects explicit permission="allow"
            return json.dumps({"permission": "allow"}), 0, (d.text if d.kind == "warn" else "")
        if ev.event == "Stop" and d.kind == "block":
            return json.dumps({"followup_message": d.text}, ensure_ascii=False), 0, ""
        return "{}", 0, (d.text if d.kind == "warn" else "")


class GeminiCLI(Adapter):
    """Gemini CLI (.gemini/settings.json): BeforeTool + AfterAgent."""
    name = "gemini-cli"
    verification = "spec-pinned"

    def parse(self, event, evt):
        tool, args = evt.get("tool_name", ""), evt.get("tool_input")
        fps, fc = _file_writes_from(tool, args)
        final = evt.get("prompt_response") or evt.get("last_assistant_message") or ""
        return Event(self.name, event, tool=tool, command=_command_from(args),
                     file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps,
                     final_text=final, model=evt.get("model") or "gemini-cli",
                     session=evt.get("session_id", ""), cwd=evt.get("cwd", ""),
                     continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        if (ev.event == "PreToolUse" and d.kind == "deny") or (ev.event == "Stop" and d.kind == "block"):
            return json.dumps({"decision": "deny", "reason": d.text}, ensure_ascii=False), 0, ""
        return "{}", 0, (d.text if d.kind == "warn" else "")


class Copilot(Adapter):
    """GitHub Copilot (.github/hooks/*.json): preToolUse."""
    name = "copilot"
    verification = "spec-pinned"

    def parse(self, event, evt):
        tool = evt.get("toolName") or evt.get("tool_name") or ""
        args = evt.get("toolArgs") if "toolArgs" in evt else evt.get("tool_input")
        fps, fc = _file_writes_from(tool, args)
        final = evt.get("response") or evt.get("last_assistant_message") or ""
        return Event(self.name, event, tool=tool, command=_command_from(args),
                     file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps,
                     final_text=final, model=evt.get("model") or "copilot",
                     session=evt.get("sessionId") or evt.get("session_id") or "",
                     cwd=evt.get("cwd", ""), continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        if ev.event == "PreToolUse":
            if d.kind == "deny":
                return json.dumps({"permissionDecision": "deny", "permissionDecisionReason": d.text},
                                  ensure_ascii=False), 0, ""
            # W11: Neutral / warn-only returns empty stdout (no explicit allow decision), matching AGENTS §3 neutrality.
            return "", 0, (d.text if d.kind == "warn" else "")
        if ev.event == "Stop" and d.kind == "block":
            return json.dumps({"decision": "block", "reason": d.text}, ensure_ascii=False), 0, ""
        return "{}", 0, (d.text if d.kind == "warn" else "")


class GenericJsonAdapter(Adapter):
    """Config-driven adapter declared under [adapters.<name>] in nevertwice.toml."""
    verification = "user-configured"

    def __init__(self, name, spec):
        self.name = name
        self.spec = spec or {}

    def parse(self, event, evt):
        s = self.spec
        fp = _dot_get(evt, s.get("file_path", "tool_input.file_path"))
        return Event(
            self.name, event,
            tool=_dot_get(evt, s.get("tool_path", "tool_name")),
            command=_dot_get(evt, s.get("command_path", "tool_input.command")),
            file_path=fp,
            file_content=_dot_get(evt, s.get("content_path", "tool_input.content")),
            file_paths=[fp] if fp else [],
            final_text=_dot_get(evt, s.get("final_text_path", "last_assistant_message")),
            model=_dot_get(evt, s.get("model_path", "model")) or self.name,
            session=_dot_get(evt, s.get("session_path", "session_id")),
            cwd=_dot_get(evt, s.get("cwd_path", "cwd")),
            continuation=_continuation(evt),
            raw=evt,
        )

    def render(self, ev, d):
        s = self.spec
        neutral = s.get("neutral_stdout", "")
        if ev.event == "PreToolUse" and d.kind == "deny":
            tpl = s.get("deny_template", '{"decision": "deny", "reason": {reason_json}}')
            out = tpl.replace("{reason_json}", json.dumps(d.text, ensure_ascii=False)).replace("{reason}", d.text)
            code = int(s.get("deny_exit_code", 0))
            err = d.text if s.get("deny_stderr", False) else ""
            return out, code, err
        if ev.event == "Stop" and d.kind == "block":
            tpl = s.get("block_template", '{"decision": "block", "reason": {reason_json}}')
            out = tpl.replace("{reason_json}", json.dumps(d.text, ensure_ascii=False)).replace("{reason}", d.text)
            code = int(s.get("block_exit_code", 0))
            err = d.text if s.get("block_stderr", False) else ""
            return out, code, err
        return neutral, 0, (d.text if d.kind == "warn" else "")


ADAPTERS = {a.name: a for a in (
    Antigravity(), Codex(), ClaudeCode(), ZCode(), Cursor(), GeminiCLI(), Copilot(),
)}


def get(name, custom_specs=None):
    if custom_specs and name in custom_specs:
        return GenericJsonAdapter(name, custom_specs[name])
    try:
        return ADAPTERS[name]
    except KeyError:
        known = sorted(set(ADAPTERS) | set(custom_specs or {}))
        raise SystemExit(f"unknown client {name!r}; choose from {known} or define [adapters.{name}] in config")
