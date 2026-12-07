# -*- coding: utf-8 -*-
"""Zero-dependency stdio MCP Server (`ntw mcp`).

Brings machine-enforced NeverTwice guardrails to clients that do NOT have lifecycle hooks
but DO support MCP (Cline, Roo Code, Continue, Trae, Zed, Cherry Studio, Cursor MCP, etc.).

Supports both standard MCP newline-delimited JSON-RPC 2.0 over stdio and Content-Length framing.
"""
import json
import os
import subprocess
import sys

from . import __version__
from .sdk import Guard

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "nevertwice_check_command",
        "description": "Preflight-check a shell command against NeverTwice safety & anti-mistake rules before executing it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Exact shell command to check."},
                "cwd": {"type": "string", "description": "Optional working directory."},
            },
            "required": ["command"],
        },
    },
    {
        "name": "nevertwice_guarded_exec",
        "description": "Check a shell command against NeverTwice rules and execute it only if allowed. Returns fix instructions when blocked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to run."},
                "cwd": {"type": "string", "description": "Working directory (defaults to current)."},
                "timeout_sec": {"type": "integer", "description": "Timeout in seconds (default 60)."},
            },
            "required": ["command"],
        },
    },
    {
        "name": "nevertwice_check_file_write",
        "description": "Check a planned file write/edit against NeverTwice file-safety rules (secrets, .git internals, protected paths).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Target file path."},
                "content": {"type": "string", "description": "Content or diff being written."},
                "cwd": {"type": "string"},
            },
            "required": ["file_path"],
        },
    },
    {
        "name": "nevertwice_verify_completion",
        "description": "Mandatory completion gate for hookless clients: call before declaring a task done. Verifies evidence markers and checks that cited files exist on disk.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "summary": {"type": "string", "description": "Proposed final completion summary."},
                "evidence_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Paths of modified/created files or artifact logs.",
                },
                "cwd": {"type": "string", "description": "Workspace root directory."},
            },
            "required": ["summary"],
        },
    },
]


def _tool_result(payload, is_error=False):
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    return {"content": [{"type": "text", "text": text}], "isError": bool(is_error)}


def dispatch_tool(guard, name, args):
    args = args or {}
    cwd = args.get("cwd") or os.getcwd()
    if name == "nevertwice_check_command":
        d = guard.check_command(args.get("command", ""), cwd=cwd)
        return _tool_result({"blocked": d.blocked, "decision": d.kind, "rules": d.rule_ids, "message": d.text}, d.blocked)
    if name == "nevertwice_guarded_exec":
        cmd = args.get("command", "")
        d = guard.check_command(cmd, cwd=cwd)
        if d.blocked:
            return _tool_result(d.text, is_error=True)
        timeout = max(1, min(int(args.get("timeout_sec", 60)), 600))
        try:
            proc = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=timeout)
            return _tool_result({
                "exit_code": proc.returncode,
                "stdout": proc.stdout[-8000:],
                "stderr": proc.stderr[-4000:],
                "warning": d.text if d.kind == "warn" else "",
            }, is_error=(proc.returncode != 0))
        except subprocess.TimeoutExpired:
            return _tool_result(f"Command timed out after {timeout}s", is_error=True)
    if name == "nevertwice_check_file_write":
        d = guard.check_file_write(args.get("file_path", ""), args.get("content", ""), cwd=cwd)
        return _tool_result({"blocked": d.blocked, "decision": d.kind, "rules": d.rule_ids, "message": d.text}, d.blocked)
    if name == "nevertwice_verify_completion":
        summary = args.get("summary", "")
        ev_files = args.get("evidence_files") or []
        missing = [
            p for p in ev_files
            if not os.path.exists(p if os.path.isabs(p) else os.path.join(cwd, p))
        ]
        if missing:
            return _tool_result({
                "verified": False,
                "missing_files": missing,
                "message": f"[NeverTwice·BLOCK MISSING-EVIDENCE-FILE] Cited evidence file(s) do not exist on disk: {missing}",
            }, is_error=True)
        combined = summary + ("\n" + " ".join(ev_files) if ev_files else "")
        d = guard.check_final(combined, cwd=cwd)
        if d.blocked:
            return _tool_result({"verified": False, "rules": d.rule_ids, "message": d.text}, is_error=True)
        return _tool_result({"verified": True, "checked_files": len(ev_files), "message": "OK: completion evidence verified."})
    raise KeyError(f"unknown tool {name!r}")


def handle_rpc(guard, req):
    method = req.get("method", "")
    msg_id = req.get("id")
    params = req.get("params") or {}
    if msg_id is None:  # JSON-RPC notification (e.g. notifications/initialized)
        return None
    if method == "initialize":
        client_ver = params.get("protocolVersion") or PROTOCOL_VERSION
        return {"jsonrpc": "2.0", "id": msg_id, "result": {
            "protocolVersion": client_ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "nevertwice", "version": __version__},
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            res = dispatch_tool(guard, params.get("name", ""), params.get("arguments") or {})
            return {"jsonrpc": "2.0", "id": msg_id, "result": res}
        except KeyError as e:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": str(e)}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32603, "message": str(e)}}
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _read_messages(instream):
    """Yield (msg_dict, framed_bool) from either newline JSON-RPC or Content-Length framing."""
    while True:
        line = instream.readline()
        if not line:
            return
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = instream.readline()
                if not hdr or not hdr.strip():
                    break
            body = instream.read(length)
            if not body:
                return
            yield json.loads(body.decode("utf-8", errors="replace")), True
        else:
            yield json.loads(stripped.decode("utf-8", errors="replace")), False


def _write_message(outstream, resp, framed):
    payload = json.dumps(resp, ensure_ascii=False).encode("utf-8")
    if framed:
        outstream.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
    else:
        outstream.write(payload + b"\n")
    outstream.flush()


def serve_stdio(config_path=None, instream=None, outstream=None):
    guard = Guard(config_path=config_path, client="mcp")
    instream = instream or sys.stdin.buffer
    outstream = outstream or sys.stdout.buffer
    for req, framed in _read_messages(instream):
        resp = handle_rpc(guard, req)
        if resp is not None:
            _write_message(outstream, resp, framed)
    return 0
