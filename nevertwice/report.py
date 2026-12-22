# -*- coding: utf-8 -*-
"""Hit-ledger & hook-error triage report (`ntw report [--json] [--strict]`).

Produces read-only diagnostic signals from `hits.jsonl` and `errors.log` without
auto-promoting `warn` rules to `deny`, mixing action buckets, or leaking unsanitized `diag_code`.
"""
import collections
import datetime
import io
import json
import os

from . import engine as engine_mod, rules as rules_mod

WARN_CLUSTER_SESSION_AT = 10   # single-session warn burst -> inspect rule overbroadness or polling loop
CARRY_GAP_HITS_AT = 20         # high-volume deny/block across sessions -> inspect entry carry or false positives
CARRY_GAP_SESSIONS_AT = 5


def _to_naive_local(dt):
    if dt.tzinfo is not None:
        return dt.astimezone().replace(tzinfo=None)
    return dt


def _parse_ts(raw_ts):
    s = str(raw_ts or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return _to_naive_local(datetime.datetime.fromisoformat(s))


def load_hits(path, days, now=None):
    if not os.path.exists(path):
        return []
    ref = _to_naive_local(now or datetime.datetime.now())
    since = ref - datetime.timedelta(days=max(0, int(days)))
    rows = []
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                r = json.loads(line)
                ts = _parse_ts(r["ts"])
                if since <= ts <= ref:
                    rows.append(r)
            except Exception:
                continue
    return rows


def load_errors(path, days, now=None):
    summary = {"total": 0, "timeout_fail_open": 0, "slow_hook": 0, "safe_mode": 0, "other": 0}
    if not os.path.exists(path):
        return summary
    ref = _to_naive_local(now or datetime.datetime.now())
    since = ref - datetime.timedelta(days=max(0, int(days)))
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            parts = s.split(" ", 1)
            if len(parts) < 2:
                continue
            try:
                ts = _parse_ts(parts[0])
            except Exception:
                continue
            if not (since <= ts <= ref):
                continue
            msg = parts[1]
            summary["total"] += 1
            if "TIMEOUT_FAIL_OPEN" in msg:
                summary["timeout_fail_open"] += 1
            elif "SLOW_HOOK" in msg:
                summary["slow_hook"] += 1
            elif "SAFE_MODE" in msg:
                summary["safe_mode"] += 1
            else:
                summary["other"] += 1
    return summary


def build_report(cfg, days=7, now=None):
    ref = _to_naive_local(now or datetime.datetime.now())
    since = ref - datetime.timedelta(days=max(0, int(days)))
    hits_path = os.path.join(cfg.ledger_dir, "hits.jsonl")
    errors_path = os.path.join(cfg.ledger_dir, "errors.log")
    rows = load_hits(hits_path, days, now=ref)
    hook_errors = load_errors(errors_path, days, now=ref)

    by_rule = collections.Counter()
    by_client = collections.Counter()
    by_workspace = collections.Counter()
    by_diag_code = collections.Counter()
    rc = collections.Counter()
    rw = collections.Counter()
    models = collections.Counter()
    rule_actions = collections.defaultdict(collections.Counter)
    warn_session = collections.Counter()
    hard_client_hits = collections.Counter()
    hard_client_sessions = collections.defaultdict(set)

    for r in rows:
        rule = str(r.get("rule") or "unknown")
        client = str(r.get("client") or "unknown")
        ws = str(r.get("workspace") or "other")
        act = str(r.get("action") or "unknown").lower()
        sess = engine_mod.hash_session_id(r.get("session"))
        model = engine_mod.sanitize_meta_field(r.get("model")) or "?"
        # Strict closed-set whitelist on read as well as write (zero unsanitized text in report JSON)
        diag = rules_mod.sanitize_diag_code(r.get("diag_code"))
        by_rule[rule] += 1
        by_client[client] += 1
        by_workspace[ws] += 1
        by_diag_code[diag] += 1
        rc[(rule, client)] += 1
        rw[(rule, ws)] += 1
        models[(rule, model)] += 1
        rule_actions[rule][act] += 1
        if act == "warn" and sess:
            warn_session[(rule, client, sess)] += 1
        elif act in ("deny", "block"):
            hard_client_hits[(rule, client)] += 1
            if sess:
                hard_client_sessions[(rule, client)].add(sess)

    signals = []
    # 1) Neutral single-session warn burst (strictly from act == "warn" rows; NEVER auto-promote warn -> deny)
    best_warn_burst = {}
    for (rule, client, sess), cnt in warn_session.items():
        if cnt < WARN_CLUSTER_SESSION_AT:
            continue
        prev = best_warn_burst.get((rule, client))
        if prev is None or cnt > prev[0]:
            best_warn_burst[(rule, client)] = (cnt, sess)
    for (rule, client), (cnt, sess) in sorted(best_warn_burst.items()):
        signals.append({
            "kind": "WARN_CLUSTER",
            "rule": rule,
            "client": client,
            "hits_in_session": cnt,
            "session": sess,
            "label": "unlabelled",
            "auto_action": "none",
            "note": "High single-session warn burst; sample hits to check rule overbroadness or polling loop (do NOT auto-promote to deny).",
        })

    # 2) Cross-session high-volume deny/block candidate (strictly from act in ("deny", "block") rows)
    for (rule, client), cnt in sorted(hard_client_hits.items()):
        sess_count = len(hard_client_sessions[(rule, client)])
        if cnt >= CARRY_GAP_HITS_AT and sess_count >= CARRY_GAP_SESSIONS_AT:
            signals.append({
                "kind": "CARRY_GAP",
                "rule": rule,
                "client": client,
                "hits": cnt,
                "sessions": sess_count,
                "label": "unlabelled",
                "auto_action": "none",
                "note": "Repeated cross-session blocks; inspect diag_code and sample before deciding between tool fix vs entry carry update.",
            })

    # 3) Hook latency / timeout fail-open signal from errors.log
    if hook_errors["timeout_fail_open"] > 0:
        signals.append({
            "kind": "HOOK_TIMEOUT",
            "rule": "*",
            "client": "*",
            "count": hook_errors["timeout_fail_open"],
            "label": "unlabelled",
            "auto_action": "none",
            "note": "One or more hooks exceeded latency budget and failed open; inspect regex latency or filesystem I/O.",
        })

    clients = sorted(by_client.keys())
    workspaces = sorted(by_workspace.keys())

    def _rule_action_label(rule_id):
        acts = rule_actions[rule_id]
        if len(acts) == 1:
            return next(iter(acts.keys()))
        return "/".join(sorted(acts.keys()))

    return {
        "window_days": int(days),
        "window_start": since.isoformat(timespec="seconds"),
        "window_end": ref.isoformat(timespec="seconds"),
        "denominator": "unobserved",
        "total_hits": len(rows),
        "clients": clients,
        "workspaces": workspaces,
        "by_rule": [
            {
                "rule": rule,
                "action": _rule_action_label(rule),
                "actions": dict(sorted(rule_actions[rule].items())),
                "total": n,
                "by_client": {c: rc[(rule, c)] for c in clients},
                "by_workspace": {w: rw[(rule, w)] for w in workspaces},
            }
            for rule, n in by_rule.most_common()
        ],
        "by_diag_code": dict(by_diag_code.most_common()),
        "top_rule_model": [
            {"rule": rule, "model": model, "hits": n}
            for (rule, model), n in models.most_common(10)
        ],
        "hook_errors": hook_errors,
        "triage_signals": signals,
    }


def render_markdown(rep):
    lines = [f"# NeverTwice report — last {rep['window_days']} days — {rep['total_hits']} hits (denominator: {rep['denominator']})\n"]
    clients = rep["clients"]
    workspaces = rep["workspaces"]
    if rep["by_rule"]:
        lines.append("| rule | action | " + " | ".join(clients) + " | Σ |")
        lines.append("|---|---|" + "---:|" * (len(clients) + 1))
        for item in rep["by_rule"]:
            lines.append(
                f"| {item['rule']} | {item['action']} | "
                + " | ".join(str(item["by_client"][c]) for c in clients)
                + f" | {item['total']} |"
            )
        lines.append("\n| rule | " + " | ".join(workspaces) + " |")
        lines.append("|---|" + "---:|" * len(workspaces))
        for item in rep["by_rule"]:
            lines.append(f"| {item['rule']} | " + " | ".join(str(item["by_workspace"][w]) for w in workspaces) + " |")
        lines.append("\nTop rule x model:")
        for item in rep["top_rule_model"]:
            lines.append(f"- {item['rule']} · {item['model']}: {item['hits']}")
    he = rep["hook_errors"]
    lines.append(
        f"\nHook errors (`errors.log`): total={he['total']} "
        f"(timeout_fail_open={he['timeout_fail_open']}, slow_hook={he['slow_hook']}, safe_mode={he['safe_mode']}, other={he['other']})"
    )
    if rep["triage_signals"]:
        lines.append("\nTriage signals (read-only; unlabelled until sampled):")
        for sig in rep["triage_signals"]:
            lines.append(f"- [{sig['kind']}] {sig['rule']} ({sig['client']}): {sig['note']}")
    return "\n".join(lines)


def run(cfg, days=7, as_json=False, strict=False, now=None):
    rep = build_report(cfg, days=days, now=now)
    if as_json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(rep))
    if strict and rep["triage_signals"]:
        return 1
    return 0
