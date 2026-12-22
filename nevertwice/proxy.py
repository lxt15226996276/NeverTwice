# -*- coding: utf-8 -*-
"""Local OpenAI-compatible HTTP reverse proxy (`ntw proxy`).

For polyglot (Node/Go/Rust/Python) or third-party apps that call an OpenAI-compatible `/v1/chat/completions`
endpoint directly. Point `OPENAI_BASE_URL=http://127.0.0.1:18787/v1` at this proxy:

- Inspects returned `tool_calls` (shell commands & file writes) and `finish_reason == "stop"` final text against NeverTwice rules — across ALL choices in both non-streaming JSON and SSE (`stream: true`) responses.
- In `enforce` mode (default), performs at most 1 automatic upstream self-correction retry on non-streaming blocks, buffers & inspects SSE chat streams before forwarding so text-before-tool_calls and Stop violations cannot bypass, and attaches `X-NeverTwice-Blocked`.
- Passes non-chat endpoints through transparently.
- Never logs Authorization / API-key headers.
"""
import copy
import http.server
import json
import os
import urllib.error
import urllib.request

from .adapters import _command_from, _file_write_pairs_from
from .sdk import Guard

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
              "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length"}


def inspect_chat_completion(guard, req_obj, resp_obj, cwd=""):
    """Inspect all choices of a chat.completion response (tool_calls & finish_reason=='stop' final text).

    Returns (blocked_rule_ids, reasons_list, retry_messages_or_None).
    """
    choices = resp_obj.get("choices") or []
    if not choices:
        return [], [], None
    model = resp_obj.get("model") or req_obj.get("model") or "api-proxy"
    base_msgs = list(req_obj.get("messages") or [])

    all_blocked_ids = []
    all_reasons = []
    first_retry = None

    for choice in choices:
        if not isinstance(choice, dict):
            continue
        msg = choice.get("message") or {}
        finish = choice.get("finish_reason") or ""
        tool_calls = msg.get("tool_calls") or []
        if tool_calls:
            blocked_ids, reasons, tool_replies = [], [], []
            for tc in tool_calls:
                fn = tc.get("function") or {}
                name, args = fn.get("name", ""), fn.get("arguments", "")
                cmd = _command_from(args, name)
                pairs = _file_write_pairs_from(name, args, cmd_for_shell=cmd)
                decs = []
                if cmd:
                    decs.append(guard.check_command(cmd, cwd=cwd, model=model))
                for fp, fc in pairs:
                    if fp or fc:
                        decs.append(guard.check_file_write(fp, fc, cwd=cwd, model=model))
                bad = [d for d in decs if d.blocked]
                if bad:
                    text = "\n".join(d.text for d in bad)
                    for d in bad:
                        blocked_ids.extend(d.rule_ids)
                        reasons.append(d.text)
                    tool_replies.append({"role": "tool", "tool_call_id": tc.get("id", "call_0"), "content": text})
                else:
                    tool_replies.append({"role": "tool", "tool_call_id": tc.get("id", "call_0"),
                                         "content": "(skipped because sibling tool call in batch was blocked)"})
            if blocked_ids:
                all_blocked_ids.extend(blocked_ids)
                all_reasons.extend(reasons)
                if first_retry is None:
                    first_retry = base_msgs + [msg] + tool_replies

        content = msg.get("content")
        if finish in ("stop", "end_turn") and isinstance(content, str) and content.strip():
            d = guard.check_final(content, cwd=cwd, model=model)
            if d.blocked:
                all_blocked_ids.extend(d.rule_ids)
                all_reasons.append(d.text)
                if first_retry is None:
                    first_retry = base_msgs + [{"role": "assistant", "content": content}, {"role": "user", "content": d.text}]

    if all_blocked_ids:
        dedup_ids = list(dict.fromkeys(all_blocked_ids))
        return dedup_ids, all_reasons, first_retry
    return [], [], None


def _iter_sse_chunks(text):
    """Parse OpenAI SSE byte/text stream into JSON dict chunks per WHATWG SSE event rules.

    Multiple `data:` lines inside one event (delimited by an empty line) are joined with `\n`
    before JSON parsing. Falls back to per-line JSON parsing only if a non-standard server
    emits multiple JSON objects on consecutive `data:` lines without blank-line separators.
    """
    buf = []

    def _flush():
        if not buf:
            return []
        joined = "\n".join(buf)
        buf.clear()
        s = joined.strip()
        if not s or s == "[DONE]":
            return []
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return [obj]
        except Exception:
            pass
        objs = []
        for part in joined.splitlines():
            p = part.strip()
            if not p or p == "[DONE]":
                continue
            try:
                obj = json.loads(p)
                if isinstance(obj, dict):
                    objs.append(obj)
            except Exception:
                continue
        return objs

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            for obj in _flush():
                yield obj
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            buf.append(val)
        elif line == "data":
            buf.append("")
    for obj in _flush():
        yield obj


def inspect_sse_stream_bytes(guard, req_obj, raw_sse_bytes, cwd=""):
    """Reassemble ALL choices (tool_calls + content + finish_reason) from OpenAI SSE chunks and inspect them.

    Returns (blocked_rule_ids, reasons_list, assembled_choices).
    """
    text = raw_sse_bytes.decode("utf-8", errors="replace") if isinstance(raw_sse_bytes, (bytes, bytearray)) else str(raw_sse_bytes)
    choices_acc = {}  # choice_idx -> {"content": [], "finish_reason": "", "tool_calls": {tc_idx: {...}}}
    model = (req_obj or {}).get("model") or "api-proxy"
    for chunk in _iter_sse_chunks(text):
        if chunk.get("model"):
            model = str(chunk["model"])
        for c in (chunk.get("choices") or []):
            if not isinstance(c, dict):
                continue
            c_idx = int(c.get("index", 0) or 0)
            c_slot = choices_acc.setdefault(c_idx, {"content": [], "finish_reason": "", "tool_calls": {}})
            if c.get("finish_reason"):
                c_slot["finish_reason"] = str(c["finish_reason"])
            delta = c.get("delta") or {}
            if not isinstance(delta, dict):
                continue
            if isinstance(delta.get("content"), str) and delta["content"]:
                c_slot["content"].append(delta["content"])
            for tc in (delta.get("tool_calls") or []):
                if not isinstance(tc, dict):
                    continue
                t_idx = int(tc.get("index", 0) or 0)
                slot = c_slot["tool_calls"].setdefault(
                    t_idx, {"id": f"call_{c_idx}_{t_idx}", "type": "function", "function": {"name": "", "arguments": ""}}
                )
                if tc.get("id"):
                    slot["id"] = str(tc["id"])
                fn = tc.get("function") or {}
                if isinstance(fn, dict):
                    if fn.get("name"):
                        slot["function"]["name"] += str(fn["name"])
                    if fn.get("arguments"):
                        slot["function"]["arguments"] += str(fn["arguments"])
    if not choices_acc:
        return [], [], []
    assembled_choices = []
    for c_idx in sorted(choices_acc):
        c_slot = choices_acc[c_idx]
        tcs = [c_slot["tool_calls"][ti] for ti in sorted(c_slot["tool_calls"])]
        content_joined = "".join(c_slot["content"])
        msg = {"role": "assistant", "content": content_joined or None}
        if tcs:
            msg["tool_calls"] = tcs
        assembled_choices.append({
            "index": c_idx,
            "finish_reason": c_slot["finish_reason"] or ("tool_calls" if tcs else "stop"),
            "message": msg,
        })
    synth = {"model": model, "choices": assembled_choices}
    ids, reasons, _ = inspect_chat_completion(guard, req_obj or {}, synth, cwd=cwd)
    return ids, reasons, assembled_choices


def _forward_once(upstream_url, method, headers, body_bytes, timeout=120):
    req = urllib.request.Request(upstream_url, data=body_bytes if method != "GET" else None,
                                 headers=headers, method=method)
    return urllib.request.urlopen(req, timeout=timeout)


def make_handler(guard, upstream_base, mode="enforce", cwd="", auto_retry=True):
    upstream_base = upstream_base.rstrip("/")

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return  # quiet by default; never leak headers/URLs with keys

        def _do(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in HOP_BY_HOP and not k.lower().startswith("x-nevertwice-")
            }
            fwd_headers["Accept-Encoding"] = "identity"
            req_cwd = self.headers.get("X-NeverTwice-Cwd") or cwd or os.getcwd()
            target_url = upstream_base + self.path

            is_chat = self.command == "POST" and self.path.split("?", 1)[0].endswith("/chat/completions")
            req_json = None
            if is_chat and raw_body:
                try:
                    req_json = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    req_json = None

            try:
                resp = _forward_once(target_url, self.command, fwd_headers, raw_body)
                status = resp.status
                resp_headers = list(resp.getheaders())
            except urllib.error.HTTPError as e:
                err_body = e.read()
                self.send_response(e.code)
                self.send_header("Content-Type", e.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(err_body)))
                self.end_headers()
                self.wfile.write(err_body)
                return

            if req_json and req_json.get("stream"):
                # P0-1 / P1-01: Buffer entire chat SSE stream before forwarding so text-before-tool_calls
                # and Stop/evidence violations can NEVER bypass inspection via early passthrough.
                raw_sse = resp.read()
                blocked_ids, reasons, _ = inspect_sse_stream_bytes(guard, req_json, raw_sse, cwd=req_cwd)
                self.send_response(status)
                for k, v in resp_headers:
                    if k.lower() not in HOP_BY_HOP:
                        self.send_header(k, v)
                if blocked_ids:
                    self.send_header("X-NeverTwice-Blocked", ",".join(blocked_ids))
                self.send_header("Connection", "close")
                self.end_headers()
                if blocked_ids and mode == "enforce":
                    err_ev = json.dumps(
                        {
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}],
                            "error": {"type": "nevertwice_blocked", "rules": blocked_ids, "reasons": reasons},
                        },
                        ensure_ascii=False,
                    )
                    self.wfile.write(f"data: {err_ev}\n\ndata: [DONE]\n\n".encode("utf-8"))
                else:
                    self.wfile.write(raw_sse)
                self.wfile.flush()
                return

            resp_body = resp.read()
            blocked_ids = []
            if is_chat and req_json is not None:
                try:
                    resp_obj = json.loads(resp_body.decode("utf-8"))
                    ids, reasons, retry_msgs = inspect_chat_completion(guard, req_json, resp_obj, cwd=req_cwd)
                    if ids and mode == "enforce" and auto_retry and retry_msgs:
                        retry_req = copy.deepcopy(req_json)
                        retry_req["messages"] = retry_msgs
                        retry_bytes = json.dumps(retry_req, ensure_ascii=False).encode("utf-8")
                        resp2 = _forward_once(target_url, "POST", fwd_headers, retry_bytes)
                        status = resp2.status
                        resp_headers = list(resp2.getheaders())
                        resp_body = resp2.read()
                        resp_obj2 = json.loads(resp_body.decode("utf-8"))
                        ids2, reasons2, _ = inspect_chat_completion(guard, retry_req, resp_obj2, cwd=req_cwd)
                        blocked_ids = ids2
                        if ids2:
                            resp_obj2["nevertwice_blocked"] = {"rules": ids2, "reasons": reasons2}
                            resp_body = json.dumps(resp_obj2, ensure_ascii=False).encode("utf-8")
                    elif ids:
                        blocked_ids = ids
                        if mode == "enforce":
                            resp_obj["nevertwice_blocked"] = {"rules": ids, "reasons": reasons}
                            resp_body = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
                except Exception:
                    pass  # fail-open on unexpected upstream body

            self.send_response(status)
            for k, v in resp_headers:
                if k.lower() not in HOP_BY_HOP:
                    self.send_header(k, v)
            if blocked_ids:
                self.send_header("X-NeverTwice-Blocked", ",".join(blocked_ids))
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        do_GET = _do
        do_POST = _do
        do_PUT = _do
        do_DELETE = _do

    return ProxyHandler


def create_server(listen="127.0.0.1:18787", upstream="https://api.openai.com", config_path=None,
                  mode="enforce", cwd="", auto_retry=True):
    host, port_s = listen.rsplit(":", 1) if ":" in listen else ("127.0.0.1", listen)
    guard = Guard(config_path=config_path, client="api-proxy")
    handler = make_handler(guard, upstream, mode=mode, cwd=cwd, auto_retry=auto_retry)
    return http.server.ThreadingHTTPServer((host, int(port_s)), handler)


def run(listen="127.0.0.1:18787", upstream="https://api.openai.com", config_path=None,
        mode="enforce", cwd="", auto_retry=True):
    srv = create_server(listen=listen, upstream=upstream, config_path=config_path,
                        mode=mode, cwd=cwd, auto_retry=auto_retry)
    host, port = srv.server_address
    print(f"NeverTwice API proxy listening on http://{host}:{port} -> {upstream} (mode={mode})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
