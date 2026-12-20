# -*- coding: utf-8 -*-
"""Evaluation engine + ledger.

evaluate() is pure (aside from optional grounded path existence checks in ev.cwd) so it can be
embedded directly in SDKs, CLI wrappers, MCP servers, HTTP proxies, or client lifecycle hooks.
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


def _sample_of(ev):
    if ev.event == "PreToolUse":
        if ev.command:
            return ev.command
        paths = list(ev.file_paths) if getattr(ev, "file_paths", None) else ([ev.file_path] if ev.file_path else [])
        if paths or ev.file_content:
            return f"{','.join(paths)}::{ev.file_content[:120]}"
    return ev.final_text or ""


def evaluate(rules, ev, lang="auto"):
    hits = []
    if ev.event == "PreToolUse":
        if ev.command:
            hits += [r for r in rules if r.kind == "command" and r.applies_to(ev.client) and r.match_command(ev.command)]
        raw_paths = list(ev.file_paths) if getattr(ev, "file_paths", None) else ([ev.file_path] if ev.file_path else [])
        if raw_paths or ev.file_content:
            cwd_clean = ev.cwd.rstrip("/\\")
            eff_paths = [
                f"{cwd_clean}/{p}"
                if (cwd_clean and p and not os.path.isabs(p))
                else p
                for p in (raw_paths or [""])
            ]
            hits += [
                r for r in rules
                if r.kind == "file_write"
                and r.applies_to(ev.client)
                and any(r.match_file_write(ep, ev.file_content) for ep in eff_paths)
            ]
    elif ev.event == "Stop" and ev.final_text and not ev.continuation:
        hits = [r for r in rules if r.kind == "stop" and r.applies_to(ev.client) and r.match_stop(ev.final_text, ev.cwd)]
    if not hits:
        return Decision(), hits
    sample = _sample_of(ev)
    hard = [r for r in hits if r.action in ("deny", "block")]
    soft = [r for r in hits if r not in hard]
    reasons = []
    any_en = False
    for r in hard + soft:
        title, fix, is_en = r.localized(lang, sample)
        any_en = any_en or is_en
        if is_en:
            tag = "BLOCK" if r in hard else "WARN"
            reasons.append(f"[NeverTwice·{tag} {r.id}] {title}. Fix: {fix}")
        else:
            tag = "拦截" if r in hard else "提醒"
            reasons.append(f"[NeverTwice·{tag} {r.id}] {title}。正确做法：{fix}")
    ids = [r.id for r in hard + soft]
    if hard:
        if any_en and rules_mod.prefers_english(lang, sample):
            reasons.append("Do not rephrase to bypass this rule; explain to the user and get explicit approval if required.")
        else:
            reasons.append("不要换写法绕过这条规则；确需执行，请先向用户说明并取得明确授权。")
        return Decision("deny" if ev.event == "PreToolUse" else "block", reasons, ids), hits
    return Decision("warn", reasons, ids), hits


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
        sample = _sample_of(ev)
        # W11: Never persist raw command/file fragments to hits.jsonl (prevents secret/PII leaks in ledger).
        row = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "client": ev.client, "event": ev.event,
               "model": ev.model, "workspace": workspace, "rule": rule.id, "action": action, "session": ev.session,
               "sample_sha1": hashlib.sha1(sample.encode("utf-8")).hexdigest()[:12], "sample_len": len(sample)}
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


def neutral_render(client, event, custom_specs=None):
    try:
        ad = adapters.get(client, custom_specs)
        return ad.render(adapters.Event(client, event), Decision())
    except Exception:
        return "", 0, ""


def run_hook(client, event, raw, cfg, rules=None):
    """Core of the hook (ledger side effects only). Returns (stdout, code, stderr)."""
    ad = adapters.get(client, getattr(cfg, "custom_adapters", None))
    ledger = Ledger(cfg.ledger_dir)
    evt = json.loads(raw) if raw.strip() else {}
    if getattr(cfg, "debug", False):
        try:
            os.makedirs(cfg.ledger_dir, exist_ok=True)
            with io.open(os.path.join(cfg.ledger_dir, f"debug-last-{client}-{event}.json"), "w", encoding="utf-8") as f:
                f.write(raw[:20000])
        except Exception as de:
            ledger.error(f"debug-write {type(de).__name__}: {de}")
    ev = ad.parse(event, evt)
    if rules is None:
        rules = rules_mod.load_files(cfg.pack_paths(), cfg.disabled)
    if ev.event == "Stop" and ev.session and ledger.stop_recently_blocked(ev.session):
        ev.continuation = True  # loop guard for clients without a continuation flag
    d, hits = evaluate(rules, ev, lang=getattr(cfg, "lang", "auto"))
    ws = cfg.workspace_of(ev.cwd)
    for r in hits:
        try:
            ledger.record(ev, r, d.kind if r.action in ("deny", "block") else "warn", ws)
        except Exception as le:
            ledger.error(f"ledger-record {type(le).__name__}: {le}")
    if d.kind == "block" and ev.session:
        try:
            ledger.mark_stop_blocked(ev.session)
        except Exception as le:
            ledger.error(f"ledger-stop-state {type(le).__name__}: {le}")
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
    except Exception as e:  # fail-open: return the client's neutral wire output
        if cfg is not None:
            Ledger(cfg.ledger_dir).error(f"{client} {event} {type(e).__name__}: {e}")
        out, code, err = neutral_render(client, event, getattr(cfg, "custom_adapters", None) if cfg else None)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code
