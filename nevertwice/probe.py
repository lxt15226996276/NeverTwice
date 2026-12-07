# -*- coding: utf-8 -*-
"""Sanitized hook contract recorder (`ntw probe`).

Lets community contributors record the exact JSON schema sent by any AI client (Cursor, Copilot,
Windsurf, etc.) without leaking personal paths, commands, prompts, or tokens.
"""
import datetime
import json
import os
import sys

SAFE_ENUM_KEYS = {"hookEventName", "hook_event_name", "type", "mode", "riskLevel", "terminationReason"}


def redact(value, key=""):
    if isinstance(value, dict):
        return {k: redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key) for v in value[:5]]
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        if key in SAFE_ENUM_KEYS and len(value) <= 40:
            return value
        return f"<str:{len(value)}>"
    return f"<{type(value).__name__}>"


def run(client, event, out_dir, neutral=""):
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw) if raw.strip() else {}
        shape = redact(parsed)
        valid_json = True
    except Exception:
        shape = {"_raw_non_json_len": len(raw)}
        valid_json = False
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    record = {
        "client": client,
        "event": event,
        "recorded_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "valid_json": valid_json,
        "payload_shape": shape,
    }
    path = os.path.join(out_dir, f"probe-{client}-{event}-{stamp}.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    if neutral:
        sys.stdout.write(neutral)
    return 0
