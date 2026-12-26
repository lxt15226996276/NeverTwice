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
import re
import sys
import threading
import time

from . import adapters, config as config_mod, rules as rules_mod
from .adapters import Decision

STOP_COOLDOWN_SEC = 600  # never block the same session's stop twice within this window
SAFE_MODE_TRUTHY = {"1", "true", "yes", "on"}
_SAFE_META_RE = re.compile(r"^[A-Za-z0-9._/:~-]{1,64}$")
_SENSITIVE_META_RE = re.compile(r"(?:secret|token|apikey|api_key|password|passwd|bearer|gh[pousr]_|github_pat_|sk-|akia|aiza)", re.I)
_HASHED_SESSION_RE = re.compile(r"^s_[0-9a-f]{12}$")
_OPAQUE_ALNUM_SEG_RE = re.compile(r"[A-Za-z0-9]{16,}")
_UPPER_MARKER_RE = re.compile(r"^[A-Z0-9_]{12,}$")


def hash_session_id(raw):
    """Irreversibly hash any session identifier for ledger/cooldown storage (idempotent on s_<12-hex>)."""
    val = str(raw or "").strip()
    if not val:
        return ""
    if _HASHED_SESSION_RE.match(val):
        return val
    return "s_" + hashlib.sha1(val.encode("utf-8")).hexdigest()[:12]


def sanitize_meta_field(raw):
    """Sanitize model metadata: preserve hyphen/slash-delimited model slugs; hash opaque >=16-alnum tokens or markers."""
    val = str(raw or "").strip()
    if not val:
        return ""
    if (
        _SAFE_META_RE.match(val)
        and not _SENSITIVE_META_RE.search(val)
        and not _OPAQUE_ALNUM_SEG_RE.search(val)
        and not _UPPER_MARKER_RE.match(val)
        and val.count("_") < 2
    ):
        return val
    return "redacted_" + hashlib.sha1(val.encode("utf-8")).hexdigest()[:12]


def is_safe_mode():
    for env_key in ("NEVERTWICE_SAFE_MODE", "AISMT_SAFE_MODE"):
        val = str(os.environ.get(env_key, "")).strip().lower()
        if val in SAFE_MODE_TRUTHY:
            return True
    return False


def effective_hook_timeout_ms(cfg=None):
    raw_env = os.environ.get("NEVERTWICE_HOOK_TIMEOUT_MS")
    if raw_env is not None and str(raw_env).strip() != "":
        try:
            v = int(str(raw_env).strip())
            if v >= 0:
                return v
        except ValueError:
            pass
    if cfg is not None:
        v = getattr(cfg, "hook_timeout_ms", config_mod.DEFAULT_HOOK_TIMEOUT_MS)
        if not isinstance(v, bool) and isinstance(v, int) and v >= 0:
            return v
    return config_mod.DEFAULT_HOOK_TIMEOUT_MS


def _sample_of(ev):
    if ev.event == "PreToolUse":
        if ev.command:
            return ev.command
        paths = list(ev.file_paths) if getattr(ev, "file_paths", None) else ([ev.file_path] if ev.file_path else [])
        if paths or ev.file_content:
            return f"{','.join(paths)}::{ev.file_content[:120]}"
    return ev.final_text or ""


_TOOL_ACTIVITY_MARKERS = (
    '"tool_calls"', '"tool_use"', '"function_call"', '"custom_tool_call"',
    '"CommandExecution"', '"write_file"', '"edit_file"', '"run_command"', '"apply_patch"',
)


def _is_verified_pure_chat_turn(ev):
    """True ONLY when a real transcript proves the latest turn executed zero tools/commands."""
    raw = getattr(ev, "raw", None)
    if not isinstance(raw, dict):
        return False
    tp = raw.get("transcript_path") or raw.get("transcriptPath") or ""
    if not isinstance(tp, str) or not tp.strip() or not os.path.isfile(tp):
        return False
    try:
        size = os.path.getsize(tp)
        with open(tp, "rb") as fp:
            if size > 131072:
                fp.seek(size - 131072)
                fp.readline()
            tail = fp.read().decode("utf-8", "replace")
        last_user_pos = max(tail.rfind('"role":"user"'), tail.rfind('"role": "user"'), tail.rfind('"USER_REQUEST"'))
        if last_user_pos < 0:
            return False
        turn_slice = tail[last_user_pos:]
        return not any(m in turn_slice for m in _TOOL_ACTIVITY_MARKERS)
    except Exception:
        return False


def evaluate(rules, ev, lang="auto"):
    hits = []
    diag_codes = {}
    if ev.event == "PreToolUse":
        if ev.command:
            for r in rules:
                if r.kind == "command" and r.applies_to(ev.client) and r.match_command(ev.command):
                    hits.append(r)
                    diag_codes[r.id] = rules_mod.DIAG_COMMAND_MATCH
        cwd_clean = ev.cwd.rstrip("/\\")
        raw_pairs = list(getattr(ev, "file_writes", None) or [])
        if not raw_pairs:
            raw_paths = list(ev.file_paths) if getattr(ev, "file_paths", None) else ([ev.file_path] if ev.file_path else [])
            if raw_paths or ev.file_content:
                raw_pairs = [(p, ev.file_content) for p in (raw_paths or [""])]
        if ev.command and not any(m in (ev.tool or "").lower() for m in adapters.READONLY_TOOL_MARKERS):
            seen_targets = {p for p, _ in raw_pairs}
            for target in adapters.shell_write_targets(ev.command):
                if target not in seen_targets:
                    raw_pairs.append((target, ""))
                    seen_targets.add(target)
        if raw_pairs:
            eff_pairs = [
                (
                    f"{cwd_clean}/{p}" if (cwd_clean and p and not os.path.isabs(p)) else p,
                    body,
                )
                for p, body in raw_pairs
            ]
            seen_ids = {r.id for r in hits}
            for r in rules:
                if r.kind == "file_write" and r.applies_to(ev.client) and r.id not in seen_ids:
                    if any(r.match_file_write(ep, eb) for ep, eb in eff_pairs):
                        hits.append(r)
                        diag_codes[r.id] = rules_mod.DIAG_FILE_WRITE_MATCH
                        seen_ids.add(r.id)
    elif ev.event == "Stop" and ev.final_text and not ev.continuation and not _is_verified_pure_chat_turn(ev):
        for r in rules:
            if r.kind == "stop" and r.applies_to(ev.client):
                matched, code = r.diagnose_stop(ev.final_text, ev.cwd)
                if matched:
                    hits.append(r)
                    diag_codes[r.id] = code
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
        return Decision("deny" if ev.event == "PreToolUse" else "block", reasons, ids, diag_codes), hits
    return Decision("warn", reasons, ids, diag_codes), hits


class Ledger:
    def __init__(self, ledger_dir):
        self.dir = ledger_dir
        self.hits = os.path.join(ledger_dir, "hits.jsonl")
        self.errors = os.path.join(ledger_dir, "errors.log")
        self.stop_state = os.path.join(ledger_dir, "stop-state.json")

    def _ensure(self):
        os.makedirs(self.dir, exist_ok=True)

    def record(self, ev, rule, action, workspace, diag_code=""):
        self._ensure()
        sample = _sample_of(ev)
        # W11 + Wave A: Never persist raw command/file fragments or sensitive session/model metadata to hits.jsonl.
        safe_diag = rules_mod.sanitize_diag_code(diag_code)
        row = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "client": ev.client, "event": ev.event,
               "model": sanitize_meta_field(ev.model) or "unknown",
               "thinking_tier": sanitize_meta_field(ev.thinking_tier),
               "workspace": workspace, "rule": rule.id, "action": action,
               "session": hash_session_id(ev.session),
               "sample_sha1": hashlib.sha1(sample.encode("utf-8")).hexdigest()[:12], "sample_len": len(sample),
               "diag_code": safe_diag}
        with io.open(self.hits, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def error(self, msg):
        try:
            self._ensure()
            with io.open(self.errors, "a", encoding="utf-8") as f:
                f.write(f"{datetime.datetime.now().isoformat(timespec='seconds')} {msg}\n")
        except Exception:
            pass

    @staticmethod
    def _opaque_key(prefix, raw):
        return f"{prefix}_" + hashlib.sha1(str(raw).encode("utf-8")).hexdigest()[:24]

    @classmethod
    def _stop_key(cls, session, rule_id="", fingerprint=""):
        return cls._opaque_key("k", f"{session}\x00{rule_id}\x00{fingerprint}")

    @classmethod
    def _legacy_stop_keys(cls, session, rule_id="", fingerprint=""):
        cands = []
        if rule_id and fingerprint:
            cands.append(f"{session}::{rule_id}::{fingerprint}")
        if fingerprint:
            cands.append(f"{session}::{fingerprint}")
        if session:
            cands.append(str(session))
        return [cls._opaque_key("legacy", c) for c in cands]

    @classmethod
    def _normalize_stop_state(cls, raw_state):
        """Migrate every non-opaque legacy key into a flat opaque digest so zero raw bytes ever survive."""
        migrated = {}
        if not isinstance(raw_state, dict):
            return migrated
        for k, ts in raw_state.items():
            if not isinstance(ts, (int, float)):
                continue
            ks = str(k)
            nk = ks if re.match(r"^(?:k|legacy)_[0-9a-f]{24}$", ks) else cls._opaque_key("legacy", ks)
            prev = migrated.get(nk)
            if prev is None or ts > prev:
                migrated[nk] = ts
        return migrated

    def stop_recently_blocked(self, session, rule_id="", fingerprint=""):
        try:
            with open(self.stop_state, encoding="utf-8") as f:
                state = self._normalize_stop_state(json.load(f))
        except Exception:
            return False
        now = time.time()
        keys = [self._stop_key(session, rule_id=rule_id, fingerprint=fingerprint)] + self._legacy_stop_keys(
            session, rule_id=rule_id, fingerprint=fingerprint
        )
        return any(now - state.get(k, 0) < STOP_COOLDOWN_SEC for k in keys)

    def mark_stop_blocked(self, session, rule_id="", fingerprint=""):
        self._ensure()
        try:
            with open(self.stop_state, encoding="utf-8") as f:
                state = self._normalize_stop_state(json.load(f))
        except Exception:
            state = {}
        now = time.time()
        state = {k: v for k, v in state.items() if now - v < 86400}
        key = self._stop_key(session, rule_id=rule_id, fingerprint=fingerprint)
        state[key] = now
        tmp = self.stop_state + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, self.stop_state)


def stop_evidence_fingerprint(text):
    norm = " ".join((text or "").split())
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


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
    stop_fp = ""
    eval_rules = rules
    if ev.event == "Stop" and ev.session and ev.final_text and not ev.continuation:
        stop_fp = stop_evidence_fingerprint(ev.final_text)
        eval_rules = [
            r for r in rules
            if not (r.kind == "stop" and ledger.stop_recently_blocked(ev.session, rule_id=r.id, fingerprint=stop_fp))
        ]
    d, hits = evaluate(eval_rules, ev, lang=getattr(cfg, "lang", "auto"))
    ws = cfg.workspace_of(ev.cwd)
    for r in hits:
        try:
            ledger.record(ev, r, d.kind if r.action in ("deny", "block") else "warn", ws,
                          diag_code=d.diag_codes.get(r.id, ""))
        except Exception as le:
            ledger.error(f"ledger-record {type(le).__name__}: {le}")
    if d.kind == "block" and ev.session:
        for r in hits:
            if r.kind == "stop" and r.action == "block":
                try:
                    ledger.mark_stop_blocked(ev.session, rule_id=r.id, fingerprint=stop_fp)
                except Exception as le:
                    ledger.error(f"ledger-stop-state {type(le).__name__}: {le}")
    return ad.render(ev, d)


def run_hook_with_timeout(client, event, raw, cfg, rules=None, timeout_ms=None, _runner=None):
    """Run synchronous hook evaluation under a hard fail-open deadline (default <=500ms).

    Returns (stdout, code, stderr, timed_out, elapsed_ms).
    - Protects host clients against slow filesystem/UNC path checks, locked ledgers,
      giant transcripts, or hung custom runners via a daemon watchdog thread.
    - Note on CPython GIL: CPU-bound catastrophic regex backtracking inside C `_sre`
      holds the GIL and is intercepted upfront by the `selftest`/`audit-ttl` 50ms regex
      latency gate (plus post-hoc SLOW_HOOK logging here).
    """
    custom = getattr(cfg, "custom_adapters", None) if cfg else None
    if is_safe_mode():
        if cfg is not None:
            Ledger(cfg.ledger_dir).error(f"SAFE_MODE bypass client={client} event={event}")
        out, code, err = neutral_render(client, event, custom)
        return out, code, err, False, 0.0

    budget_ms = effective_hook_timeout_ms(cfg) if timeout_ms is None else int(timeout_ms)
    runner = _runner or run_hook
    t0 = time.perf_counter()

    if budget_ms <= 0:
        out, code, err = runner(client, event, raw, cfg, rules)
        return out, code, err, False, round((time.perf_counter() - t0) * 1000.0, 2)

    box = {}
    done = threading.Event()

    def _worker():
        try:
            box["result"] = runner(client, event, raw, cfg, rules)
        except BaseException as exc:  # propagate cleanly back to caller fail-open
            box["error"] = exc
        finally:
            done.set()

    th = threading.Thread(target=_worker, name="nevertwice-hook-worker", daemon=True)
    th.start()
    finished = done.wait(timeout=budget_ms / 1000.0)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if not finished:
        if cfg is not None:
            Ledger(cfg.ledger_dir).error(
                f"TIMEOUT_FAIL_OPEN client={client} event={event} budget_ms={budget_ms} elapsed_ms={elapsed_ms}"
            )
        out, code, err = neutral_render(client, event, custom)
        return out, code, err, True, elapsed_ms

    if "error" in box:
        raise box["error"]

    out, code, err = box["result"]
    if elapsed_ms > budget_ms and cfg is not None:
        Ledger(cfg.ledger_dir).error(
            f"SLOW_HOOK client={client} event={event} budget_ms={budget_ms} elapsed_ms={elapsed_ms}"
        )
    return out, code, err, False, elapsed_ms


def hook_main(client, event, config_path=None, hard_exit=True):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    raw, cfg, timed_out = "", None, False
    try:
        if is_safe_mode():
            try:
                cfg = config_mod.load(config_path)
            except Exception:
                cfg = None
            out, code, err, timed_out, _ = run_hook_with_timeout(client, event, "", cfg)
        else:
            cfg = config_mod.load(config_path)
            raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
            out, code, err, timed_out, _ = run_hook_with_timeout(client, event, raw, cfg)
    except Exception as e:  # fail-open: return the client's neutral wire output
        if cfg is not None:
            Ledger(cfg.ledger_dir).error(f"{client} {event} {type(e).__name__}: {e}")
        out, code, err = neutral_render(client, event, getattr(cfg, "custom_adapters", None) if cfg else None)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    if timed_out and hard_exit:
        os._exit(code)
    return code
