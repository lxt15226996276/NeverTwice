# -*- coding: utf-8 -*-
"""Client adapters: translate each client's hook payload into a common Event,
and render a Decision back into the exact wire format that client expects.

Contract status (see docs/adapters.md for evidence):
  antigravity  - PreToolUse deny/no-decision + Stop continue: live-verified.
  zcode        - PreToolUse deny/no-decision + Stop block: live-verified.
  codex        - PreToolUse deny + Stop block: pinned from client source (schema.rs).
  claude-code  - same wire format as codex per public docs; community-verified only.

Golden rule for every adapter: "no decision" must be the client's *neutral* output,
never an explicit allow (that would bypass the client's own approval/sandbox flow).
"""
import json
import os
from dataclasses import dataclass, field

CMD_KEYS = ("command", "CommandLine", "cmd", "script")
CONT_KEYS = ("continuationActive", "stop_hook_active", "stopHookActive")


@dataclass
class Event:
    client: str
    event: str                 # "PreToolUse" | "Stop"
    tool: str = ""
    command: str = ""
    final_text: str = ""
    model: str = ""
    session: str = ""
    cwd: str = ""
    continuation: bool = False  # True = we are already inside a hook-forced continuation
    raw: dict = field(default_factory=dict)


@dataclass
class Decision:
    kind: str = "none"         # none | deny | warn | block
    reasons: list = field(default_factory=list)

    @property
    def text(self):
        return "\n".join(self.reasons)


def _command_from(args):
    if isinstance(args, str):
        return args
    if isinstance(args, dict):
        for k in CMD_KEYS:
            v = args.get(k)
            if isinstance(v, str):
                return v
            if isinstance(v, list):
                return " ".join(str(x) for x in v)
    return ""


def _continuation(evt):
    return any(bool(evt.get(k)) for k in CONT_KEYS)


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

    def parse(self, event, evt):
        raise NotImplementedError

    def render(self, ev, d):
        """Return (stdout, exit_code, stderr)."""
        raise NotImplementedError


class Antigravity(Adapter):
    name = "antigravity"

    def parse(self, event, evt):
        tc = evt.get("toolCall") or {}
        final = ""
        if event == "Stop":
            final = _last_model_message_from_transcript(evt.get("transcriptPath"))
        return Event(self.name, event, tool=tc.get("name", ""), command=_command_from(tc.get("args") or {}),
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

    def parse(self, event, evt):
        return Event(self.name, event, tool=evt.get("tool_name", ""), command=_command_from(evt.get("tool_input")),
                     final_text=evt.get("last_assistant_message") or "", model=evt.get("model") or "codex",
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

    def parse(self, event, evt):
        ev = super().parse(event, evt)
        ev.client, ev.model = self.name, evt.get("model") or "claude-code"
        return ev


class ZCode(Adapter):
    name = "zcode"

    def parse(self, event, evt):
        return Event(self.name, event, tool=evt.get("toolName") or evt.get("tool_name") or "",
                     command=_command_from(evt.get("toolInput") or evt.get("tool_input")),
                     final_text=evt.get("responsePreview") or evt.get("last_assistant_message") or "",
                     model=evt.get("model") or "zcode", session=evt.get("sessionId", ""), cwd=evt.get("cwd", ""),
                     continuation=_continuation(evt), raw=evt)

    def render(self, ev, d):
        if d.kind in ("deny", "block"):
            # Live-verified for PreToolUse: stderr reason + exit 2 blocks the call and feeds the reason back.
            payload = {"decision": "block", "reason": d.text}
            if ev.event == "PreToolUse":
                payload["hookSpecificOutput"] = {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": d.text}
            return json.dumps(payload, ensure_ascii=False), 2, d.text
        return "", 0, (d.text if d.kind == "warn" else "")


ADAPTERS = {a.name: a for a in (Antigravity(), Codex(), ClaudeCode(), ZCode())}


def get(name):
    try:
        return ADAPTERS[name]
    except KeyError:
        raise SystemExit(f"unknown client {name!r}; choose from {sorted(ADAPTERS)}")
