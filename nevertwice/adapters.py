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
PATCH_START_RE = re.compile(r"^\*\*\* Begin Patch\s*$", re.M)
PATCH_HEADER_RE = re.compile(r"^\*\*\* (Add File|Update File|Delete File|Move to): (.+)$", re.M)
PATCH_BLOCK_RE = re.compile(r"^\*\*\* Begin Patch\s*$[\s\S]*?(?:^\*\*\* End Patch\s*$|\Z)", re.M)
READONLY_TOOL_MARKERS = ("read", "view", "grep", "search", "list", "glob")

# Bounded literal shell-write target extraction (defense-in-depth for ATK-05; NOT an OS sandbox).
_SHELL_NULL_TARGETS = {"/dev/null", "nul", "nul:", "-", "&1", "&2", "1", "2"}
_SHELL_SEG_SPLIT_RE = re.compile(r"(?:&&|\|\||;|\||\r?\n)")
_SHELL_REDIR_RE = re.compile(r"""(?:\b[12]|&)?>>?\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;&|<>'"]+))""")
_SHELL_DD_OF_RE = re.compile(r"""\bdd\b[^\r\n;|&]*\bof=(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;&|'"]+))""", re.I)
_SHELL_PS_WRITE_RE = re.compile(
    r"""\b(Set-Content|Add-Content|Out-File|New-Item|Copy-Item|Move-Item|Remove-Item|Clear-Content)\b([^\r\n;|&]*)""",
    re.I,
)
_SHELL_PS_PARAM_PATH_RE = re.compile(
    r"""-(?:Path|LiteralPath|FilePath|Destination)\s+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;&|'"]+))""",
    re.I,
)
_SHELL_INTERP_OPEN_RE = re.compile(
    r"""\bopen\s*\(\s*(?:r|u)?(?:"([^"\r\n]+)"|'([^'\r\n]+)')\s*,\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)')"""
)
_SHELL_INTERP_PATH_WRITE_RE = re.compile(
    r"""\bPath\s*\(\s*(?:r|u)?(?:"([^"\r\n]+)"|'([^'\r\n]+)')\s*\)\s*\.\s*write_(?:text|bytes)\s*\("""
)
_SHELL_NODE_WRITE_RE = re.compile(
    r"""\b(?:writeFileSync|appendFileSync|writeFile|appendFile|rmSync|unlinkSync|copyFileSync|renameSync)\s*\(\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)')"""
)
_WIN_SLASH_FLAG_RE = re.compile(r"^/[A-Za-z]{1,2}$")


def _unquote_token(tok):
    t = (tok or "").strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"'):
        return t[1:-1].strip()
    return t


def _valid_shell_target(tok):
    t = _unquote_token(tok)
    if not t or t.startswith("-") or t.startswith("$") or t.startswith("%"):
        return ""
    if t.lower() in _SHELL_NULL_TARGETS:
        return ""
    if any(ch in t for ch in ("*", "?", "\n", "\r")):
        return ""
    return t


def _tokenize_simple(seg):
    out = []
    for m in re.finditer(r""""((?:\\.|[^"\\])*)"|'([^']*)'|(\S+)""", seg):
        val = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
        out.append(val)
    return out


def shell_write_targets(command):
    """Extract high-confidence literal write/delete target paths from shell commands.

    Defense-in-depth for ATK-05 (literal redirection, tee, cp/mv/rm, sed -i, touch, truncate,
    dd of=, PowerShell *-Content/Out-File/Copy-Item/Move-Item/Remove-Item, and literal
    python/node file-write invocations). Dynamic variables or encoded payloads still require
    OS-level read-only boundaries.
    """
    if not command or not isinstance(command, str):
        return []
    targets = []

    def add(raw_t):
        t = _valid_shell_target(raw_t)
        if t and t not in targets:
            targets.append(t)

    # 1. Interpreter literal writes (scan raw command because paths live inside quotes of -c / -e)
    if re.search(r"\b(?:python\d*|py|node)\b", command, re.I):
        for m in _SHELL_INTERP_OPEN_RE.finditer(command):
            path_tok = m.group(1) or m.group(2)
            mode_tok = (m.group(3) or m.group(4) or "").lower()
            if any(ch in mode_tok for ch in ("w", "a", "x", "+")):
                add(path_tok)
        for m in _SHELL_INTERP_PATH_WRITE_RE.finditer(command):
            add(m.group(1) or m.group(2))
        for m in _SHELL_NODE_WRITE_RE.finditer(command):
            add(m.group(1) or m.group(2))

    # 2. Per-segment shell redirection & file-mutating commands
    for seg in _SHELL_SEG_SPLIT_RE.split(command):
        seg_s = seg.strip()
        if not seg_s:
            continue
        # Exact quote masking: replace quoted text ONLY when not directly after `>` or `>>`
        # so `echo "a >> b"` or `grep ">>"` stays clean while `echo x > "path"` still extracts `path`.
        out_chars = []
        in_q = None
        i = 0
        while i < len(seg_s):
            ch = seg_s[i]
            if in_q:
                if ch == "\\" and in_q == '"' and i + 1 < len(seg_s):
                    out_chars.append("  ")
                    i += 2
                    continue
                if ch == in_q:
                    in_q = None
                out_chars.append(" ")
                i += 1
                continue
            if ch in ("'", '"'):
                j = i - 1
                while j >= 0 and seg_s[j] in (" ", "\t"):
                    j -= 1
                if j >= 0 and seg_s[j] == ">":
                    q = ch
                    k = i + 1
                    while k < len(seg_s):
                        if seg_s[k] == "\\" and q == '"' and k + 1 < len(seg_s):
                            k += 2
                            continue
                        if seg_s[k] == q:
                            k += 1
                            break
                        k += 1
                    out_chars.append(seg_s[i:k])
                    i = k
                    continue
                in_q = ch
                out_chars.append(" ")
                i += 1
                continue
            out_chars.append(ch)
            i += 1
        seg_for_redir = "".join(out_chars)
        for m in _SHELL_REDIR_RE.finditer(seg_for_redir):
            add(m.group(1) or m.group(2) or m.group(3))

        for m in _SHELL_DD_OF_RE.finditer(seg_s):
            add(m.group(1) or m.group(2) or m.group(3))

        for m in _SHELL_PS_WRITE_RE.finditer(seg_s):
            ps_cmd = (m.group(1) or "").lower()
            tail = m.group(2) or ""
            found_param = False
            for pm in _SHELL_PS_PARAM_PATH_RE.finditer(tail):
                add(pm.group(1) or pm.group(2) or pm.group(3))
                found_param = True
            if not found_param:
                toks = _tokenize_simple(tail)
                pos_ps = []
                skip_next = False
                for tok in toks:
                    if skip_next:
                        skip_next = False
                        continue
                    if tok.startswith("-"):
                        if tok.lower() in ("-value", "-encoding", "-itemtype", "-name", "-inputobject"):
                            skip_next = True
                        continue
                    pos_ps.append(tok)
                if ps_cmd == "copy-item" and len(pos_ps) >= 2:
                    add(pos_ps[-1])
                elif ps_cmd == "move-item" and len(pos_ps) >= 2:
                    for p_t in pos_ps:
                        add(p_t)
                elif ps_cmd == "remove-item":
                    for p_t in pos_ps:
                        add(p_t)
                elif pos_ps:
                    add(pos_ps[0])

        toks = _tokenize_simple(seg_s)
        if not toks:
            continue
        cmd_name = os.path.basename(toks[0]).lower()
        args_rest = toks[1:]
        if cmd_name == "tee":
            for tok in args_rest:
                if not tok.startswith("-"):
                    add(tok)
        elif cmd_name in ("cp", "mv", "copy", "move"):
            pos_args = [t for t in args_rest if not t.startswith("-") and not _WIN_SLASH_FLAG_RE.match(t)]
            if len(pos_args) >= 2:
                add(pos_args[-1])
                if cmd_name in ("mv", "move"):
                    for src_t in pos_args[:-1]:
                        add(src_t)
        elif cmd_name == "sed":
            if any(t == "-i" or t.startswith("-i") or t == "--in-place" for t in args_rest):
                has_ef = any(t in ("-e", "-f") for t in args_rest)
                pos_args = []
                skip_next = False
                for tok in args_rest:
                    if skip_next:
                        skip_next = False
                        continue
                    if tok in ("-e", "-f"):
                        skip_next = True
                        continue
                    if tok.startswith("-"):
                        continue
                    pos_args.append(tok)
                for target_t in (pos_args if has_ef else pos_args[1:]):
                    add(target_t)
        elif cmd_name in ("touch", "rm"):
            for tok in args_rest:
                if not tok.startswith("-"):
                    add(tok)
        elif cmd_name == "del":
            for tok in args_rest:
                if not tok.startswith("-") and not _WIN_SLASH_FLAG_RE.match(tok):
                    add(tok)
        elif cmd_name == "truncate":
            skip_next = False
            for tok in args_rest:
                if skip_next:
                    skip_next = False
                    continue
                if tok in ("-s", "--size", "-r", "--reference"):
                    skip_next = True
                    continue
                if not tok.startswith("-"):
                    add(tok)
    return targets


@dataclass
class Event:
    client: str
    event: str                 # "PreToolUse" | "Stop"
    tool: str = ""
    command: str = ""
    file_path: str = ""
    file_content: str = ""
    file_paths: list = field(default_factory=list)
    file_writes: list = field(default_factory=list)  # list of (path, content) per-target pairs
    final_text: str = ""
    model: str = ""
    session: str = ""
    cwd: str = ""
    continuation: bool = False  # True = already inside a hook-forced continuation
    raw: dict = field(default_factory=dict)
    thinking_tier: str = ""


@dataclass
class Decision:
    kind: str = "none"         # none | deny | warn | block
    reasons: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)
    diag_codes: dict = field(default_factory=dict)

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


def _has_real_patch_block(text, tool=""):
    if not text or "*** Begin Patch" not in text:
        return False
    tl = (tool or "").lower()
    if any(m in tl for m in READONLY_TOOL_MARKERS):
        return False
    if PATCH_START_RE.search(text) and PATCH_HEADER_RE.search(text):
        return True
    return "patch" in tl and bool(PATCH_HEADER_RE.search(text))


def _strip_patch_blocks(text, tool=""):
    if not _has_real_patch_block(text, tool):
        return text
    stripped = PATCH_BLOCK_RE.sub("", text).strip()
    return stripped


def _command_from(args, tool=""):
    if isinstance(args, str) and not args.lstrip().startswith("{"):
        return _strip_patch_blocks(args, tool)
    d = _as_dict(args)
    for k in CMD_KEYS:
        v = d.get(k)
        if isinstance(v, str):
            return _strip_patch_blocks(v, tool)
        if isinstance(v, list):
            return _strip_patch_blocks(" ".join(str(x) for x in v), tool)
    return ""


def _parse_patch_pairs(raw_patch):
    """Parse a multi-file patch into exact per-file (path, added_content) pairs."""
    matches = list(PATCH_HEADER_RE.finditer(raw_patch))
    if not matches:
        return []
    pairs = []
    idx = 0
    while idx < len(matches):
        m = matches[idx]
        op = m.group(1)
        path = m.group(2).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_patch)
        end_marker = raw_patch.find("*** End Patch", start, end)
        if end_marker != -1:
            end = end_marker
        chunk = raw_patch[start:end]
        added = [
            ln[1:] for ln in chunk.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        body = "\n".join(added)
        if op == "Delete File":
            pairs.append((path, ""))
        elif op == "Move to":
            # Move header follows an Update File; attach body to destination too
            pairs.append((path, body))
        else:
            # Check if immediately followed by Move to
            if idx + 1 < len(matches) and matches[idx + 1].group(1) == "Move to":
                m_move = matches[idx + 1]
                m_end = matches[idx + 2].start() if idx + 2 < len(matches) else len(raw_patch)
                em2 = raw_patch.find("*** End Patch", m_move.end(), m_end)
                if em2 != -1:
                    m_end = em2
                move_chunk = raw_patch[m_move.end():m_end]
                move_added = [
                    ln[1:] for ln in move_chunk.splitlines()
                    if ln.startswith("+") and not ln.startswith("+++")
                ]
                move_body = "\n".join(move_added)
                pairs.append((path, ""))
                pairs.append((m_move.group(2).strip(), move_body))
                idx += 2
                continue
            pairs.append((path, body))
        idx += 1
    return pairs


def _file_write_pairs_from(tool, args, cmd_for_shell=None):
    """Return list of (path, content) pairs for structured writes, multi-file patches, and literal shell writes."""
    tl = (tool or "").lower()
    if any(m in tl for m in READONLY_TOOL_MARKERS):
        return []

    d = _as_dict(args)
    raw_patch = args if (isinstance(args, str) and not d) else ""
    if not raw_patch:
        for k in (*CMD_KEYS, "patch", "input"):
            v = d.get(k)
            if isinstance(v, str) and _has_real_patch_block(v, tool):
                raw_patch = v
                break
    pairs = []
    if _has_real_patch_block(raw_patch, tool):
        pairs.extend(_parse_patch_pairs(raw_patch))

    # Derive literal shell write targets from any non-patch shell command portion
    cmd_text = _command_from(args, tool) if cmd_for_shell is None else cmd_for_shell
    if cmd_text:
        seen_paths = {p for p, _ in pairs}
        for target in shell_write_targets(cmd_text):
            if target not in seen_paths:
                pairs.append((target, ""))
                seen_paths.add(target)

    if pairs:
        return pairs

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
        return [(path, content)]
    return [("", content)] if content and any(m in tl for m in ("write", "edit", "patch")) else []


def _file_writes_from(tool, args):
    pairs = _file_write_pairs_from(tool, args)
    fps = [p for p, _ in pairs if p]
    fc = "\n".join(c for _, c in pairs if c)
    return fps, fc


def _file_write_from(tool, args):
    fps, fc = _file_writes_from(tool, args)
    return (fps[0] if fps else ""), fc


ALLOWED_THINKING_TIERS = frozenset({
    "off", "none", "minimal", "low", "medium", "high", "xhigh", "extra_high",
    "max", "ultra", "persistent", "auto", "default",
})


def _extract_thinking_tier(evt):
    """Extract thinking/reasoning tier from a strict closed allowlist (never persists free-text thinking prose)."""
    if not isinstance(evt, dict):
        return ""
    for k in ("thinkingTier", "thinking_tier", "reasoning_effort", "reasoningEffort", "effort"):
        val = evt.get(k)
        if isinstance(val, str):
            norm = val.strip().lower().replace("-", "_").replace(" ", "_")
            if norm in ALLOWED_THINKING_TIERS:
                return norm
    return ""


def _make_event(client, event, tool, args, final_text="", model="", session="", cwd="", continuation=False, raw=None, cmd_override=None, thinking_tier=""):
    cmd = _command_from(args, tool) if cmd_override is None else _strip_patch_blocks(cmd_override, tool)
    pairs = _file_write_pairs_from(tool, args, cmd_for_shell=cmd)
    fps = [p for p, _ in pairs if p]
    fc = "\n".join(c for _, c in pairs if c)
    return Event(
        client, event, tool=tool, command=cmd,
        file_path=(fps[0] if fps else ""), file_content=fc, file_paths=fps, file_writes=pairs,
        final_text=final_text, model=(model or "unknown"), session=session, cwd=cwd,
        continuation=continuation, raw=raw or {}, thinking_tier=thinking_tier,
    )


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
        final = _last_model_message_from_transcript(evt.get("transcriptPath")) if event == "Stop" else ""
        return _make_event(
            self.name, event, tool, args,
            final_text=final, model=evt.get("modelName") or evt.get("model") or "unknown",
            thinking_tier=_extract_thinking_tier(evt), session=evt.get("conversationId", ""),
            cwd=evt.get("cwd", ""), continuation=_continuation(evt), raw=evt,
        )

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
        return _make_event(
            self.name, event, tool, args,
            final_text=evt.get("last_assistant_message") or "", model=evt.get("model") or "unknown",
            thinking_tier=_extract_thinking_tier(evt),
            session=evt.get("session_id", ""), cwd=evt.get("cwd", ""),
            continuation=_continuation(evt), raw=evt,
        )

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
        return _make_event(
            self.name, event, tool, args,
            final_text=evt.get("responsePreview") or evt.get("last_assistant_message") or "",
            model=evt.get("model") or "unknown", thinking_tier=_extract_thinking_tier(evt),
            session=evt.get("sessionId", ""), cwd=evt.get("cwd", ""),
            continuation=_continuation(evt), raw=evt,
        )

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
        cmd_ov = evt.get("command") if isinstance(evt.get("command"), str) else None
        roots = evt.get("workspace_roots") or []
        cwd = evt.get("cwd") or (roots[0] if roots else "")
        final = evt.get("response") or evt.get("last_assistant_message") or evt.get("text") or ""
        return _make_event(
            self.name, event, tool, evt.get("tool_input") or evt,
            final_text=final, model=evt.get("model") or "unknown",
            thinking_tier=_extract_thinking_tier(evt),
            session=evt.get("conversation_id") or evt.get("session_id") or "",
            cwd=cwd, continuation=_continuation(evt), raw=evt, cmd_override=cmd_ov,
        )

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
        final = evt.get("prompt_response") or evt.get("last_assistant_message") or ""
        return _make_event(
            self.name, event, tool, args,
            final_text=final, model=evt.get("model") or "unknown",
            thinking_tier=_extract_thinking_tier(evt),
            session=evt.get("session_id", ""), cwd=evt.get("cwd", ""),
            continuation=_continuation(evt), raw=evt,
        )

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
        final = evt.get("response") or evt.get("last_assistant_message") or ""
        return _make_event(
            self.name, event, tool, args,
            final_text=final, model=evt.get("model") or "unknown",
            thinking_tier=_extract_thinking_tier(evt),
            session=evt.get("sessionId") or evt.get("session_id") or "",
            cwd=evt.get("cwd", ""), continuation=_continuation(evt), raw=evt,
        )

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
        tool = _dot_get(evt, s.get("tool_path", "tool_name"))
        cmd = _dot_get(evt, s.get("command_path", "tool_input.command"))
        fp = _dot_get(evt, s.get("file_path", "tool_input.file_path"))
        fc = _dot_get(evt, s.get("content_path", "tool_input.content"))
        pairs = []
        if fp or fc:
            pairs.append((fp, fc))
        if cmd and not any(m in (tool or "").lower() for m in READONLY_TOOL_MARKERS):
            seen = {p for p, _ in pairs}
            for target in shell_write_targets(cmd):
                if target not in seen:
                    pairs.append((target, ""))
                    seen.add(target)
        fps = [p for p, _ in pairs if p]
        return Event(
            self.name, event,
            tool=tool,
            command=cmd,
            file_path=(fps[0] if fps else fp),
            file_content=fc,
            file_paths=fps,
            file_writes=pairs,
            final_text=_dot_get(evt, s.get("final_text_path", "last_assistant_message")),
            model=_dot_get(evt, s.get("model_path", "model")) or "unknown",
            session=_dot_get(evt, s.get("session_path", "session_id")),
            cwd=_dot_get(evt, s.get("cwd_path", "cwd")),
            continuation=_continuation(evt),
            raw=evt,
            thinking_tier=(
                (lambda v: v if v in ALLOWED_THINKING_TIERS else "")(
                    _dot_get(evt, s.get("thinking_tier_path", "")).strip().lower().replace("-", "_").replace(" ", "_")
                ) or _extract_thinking_tier(evt)
            ),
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
