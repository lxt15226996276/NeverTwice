# -*- coding: utf-8 -*-
"""Evaluation engine + ledger.

evaluate() is pure (no I/O) so it can be unit-tested; hook() wires stdin -> adapter -> engine
-> ledger -> stdout and is fail-open: any internal error yields the client's neutral output.
"""
import datetime
import hashlib
import io
import json
import os
import sys
import time

from . import adapters, config as config_mod, rules as rules_mod
from .adapters import Decision

STOP_COOLDOWN_SEC = 600  # never block the same session's stop twice within this window


def evaluate(rules, ev):
    hits = []
    if ev.event == "PreToolUse" and ev.command:
        hits = [r for r in rules if r.kind == "command" and r.applies_to(ev.client) and r.match_command(ev.command)]
    elif ev.event == "Stop" and ev.final_text and not ev.continuation:
        hits = [r for r in rules if r.kind == "stop" and r.applies_to(ev.client) and r.match_stop(ev.final_text)]
    if not hits:
        return Decision(), hits
    hard = [r for r in hits if r.action in ("deny", "block")]
    soft = [r for r in hits if r not in hard]
    reasons = [f"[NeverTwice·{'拦截' if r in hard else '提醒'} {r.id}] {r.title}。正确做法：{r.fix}" for r in hard + soft]
    if hard:
        reasons.append("不要换写法绕过这条规则；确需执行，请先向用户说明并取得明确授权。")
        return Decision("deny" if ev.event == "PreToolUse" else "block", reasons), hits
    return Decision("warn", reasons), hits


class Ledger:
    def __init__(self, ledger_dir):
        self.dir = ledger_dir
        self.hits = os.path.join(ledger_dir, "hits.jsonl")
        self.errors = os.path.join(ledger_dir, "errors.log")
        self.stop_state = os.path.join(ledger_dir, "stop-state.json")

    def _ensure(self):
        os.makedirs(self.dir, exist_ok=True)

    def record(self, ev, rule, action, workspace):
        self._ensure()
        sample = ev.command if ev.event == "PreToolUse" else ev.final_text
        row = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "client": ev.client, "event": ev.event,
               "model": ev.model, "workspace": workspace, "rule": rule.id, "action": action, "session": ev.session,
               "sample_sha1": hashlib.sha1(sample.encode("utf-8")).hexdigest()[:12], "sample_head": sample[:80]}
        with io.open(self.hits, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def error(self, msg):
        try:
            self._ensure()
            with io.open(self.errors, "a", encoding="utf-8") as f:
                f.write(f"{datetime.datetime.now().isoformat(timespec='seconds')} {msg}\n")
        except Exception:
            pass

    def stop_recently_blocked(self, session):
        try:
            with open(self.stop_state, encoding="utf-8") as f:
                state = json.load(f)
        except Exception:
            return False
        return time.time() - state.get(session, 0) < STOP_COOLDOWN_SEC

    def mark_stop_blocked(self, session):
        self._ensure()
        try:
            with open(self.stop_state, encoding="utf-8") as f:
                state = json.load(f)
        except Exception:
            state = {}
        now = time.time()
        state = {k: v for k, v in state.items() if now - v < 86400}
        state[session] = now
        tmp = self.stop_state + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, self.stop_state)


def run_hook(client, event, raw, cfg, rules=None):
    """Pure-ish core of the hook (ledger side effects only). Returns (stdout, code, stderr)."""
    ad = adapters.get(client)
    ledger = Ledger(cfg.ledger_dir)
    evt = json.loads(raw) if raw.strip() else {}
    if getattr(cfg, "debug", False):
        os.makedirs(cfg.ledger_dir, exist_ok=True)
        with io.open(os.path.join(cfg.ledger_dir, f"debug-last-{client}-{event}.json"), "w", encoding="utf-8") as f:
            f.write(raw[:20000])
    ev = ad.parse(event, evt)
    if rules is None:
        rules = rules_mod.load_files(cfg.pack_paths(), cfg.disabled)
    if ev.event == "Stop" and ev.session and ledger.stop_recently_blocked(ev.session):
        ev.continuation = True  # loop guard for clients without a continuation flag
    d, hits = evaluate(rules, ev)
    ws = cfg.workspace_of(ev.cwd)
    for r in hits:
        ledger.record(ev, r, d.kind if r.action in ("deny", "block") else "warn", ws)
    if d.kind == "block" and ev.session:
        ledger.mark_stop_blocked(ev.session)
    return ad.render(ev, d)


def hook_main(client, event, config_path=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    raw, cfg = "", None
    try:
        cfg = config_mod.load(config_path)
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        out, code, err = run_hook(client, event, raw, cfg)
    except Exception as e:  # fail-open: never break the client
        if cfg is not None:
            Ledger(cfg.ledger_dir).error(f"{client} {event} {type(e).__name__}: {e}")
        out, code, err = "", 0, ""
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code
