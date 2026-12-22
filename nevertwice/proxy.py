# -*- coding: utf-8 -*-
"""Local OpenAI-compatible HTTP reverse proxy (`ntw proxy`).

For polyglot (Node/Go/Rust/Python) or third-party apps that call an OpenAI-compatible `/v1/chat/completions`
endpoint directly. Point `OPENAI_BASE_URL=http://127.0.0.1:18787/v1` at this proxy:

- Inspects returned `tool_calls` (shell commands & file writes) against NeverTwice rules.
- Inspects returned `finish_reason == "stop"` final text against Stop/evidence rules.
- In `enforce` mode (default), performs at most 1 automatic upstream self-correction retry when blocked,
  and attaches `X-NeverTwice-Blocked` if a violation still remains.
- Passes SSE (`stream: true`) and non-chat endpoints through transparently.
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
    """Inspect a non-streaming chat.completion response.

    Returns (blocked_rule_ids, reasons_list, retry_messages_or_None).
    """
    choices = resp_obj.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return [], [], None
    choice = choices[0]
    msg = choice.get("message") or {}
    finish = choice.get("finish_reason") or ""
    model = resp_obj.get("model") or req_obj.get("model") or "api-proxy"
    base_msgs = list(req_obj.get("messages") or [])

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
            return blocked_ids, reasons, base_msgs + [msg] + tool_replies
        return [], [], None

    content = msg.get("content")
    if finish in ("stop", "end_turn") and isinstance(content, str) and content.strip():
        d = guard.check_final(content, cwd=cwd, model=model)
        if d.blocked:
            retry = base_msgs + [{"role": "assistant", "content": content}, {"role": "user", "content": d.text}]
            return list(d.rule_ids), [d.text], retry
    return [], [], None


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
                self.send_response(status)
                for k, v in resp_headers:
                    if k.lower() not in HOP_BY_HOP:
                        self.send_header(k, v)
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = resp.read(4096)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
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
