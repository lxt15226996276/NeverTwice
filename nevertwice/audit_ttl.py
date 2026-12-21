# -*- coding: utf-8 -*-
"""Rule genealogy, TTL review audit, regex latency firewall, and de-scaffolding candidates (`ntw audit-ttl`).

Implements anti-bloat rule hygiene:
  - Tracks `born_from_case`, `target_weakness`, `review_ttl_days`, and `last_reviewed`.
  - Flags OVERDUE / DUE_SOON / MISSING_METADATA rules and zero-hit overdue de-scaffolding candidates
    (intended for model-upgrade subtraction reviews; NEVER auto-deletes safety gates).
  - Benchmarks every active rule's worst-case regex latency against a fast-gate budget (default 50ms).
"""
import collections
import datetime
import io
import json
import os

from . import rules as rules_mod

DUE_SOON_DAYS = 14
DEFAULT_LATENCY_BUDGET_MS = 50.0


def _count_recent_hits(ledger_dir, window_days, today):
    counts = collections.Counter()
    hits_path = os.path.join(ledger_dir, "hits.jsonl") if ledger_dir else ""
    if not hits_path or not os.path.exists(hits_path):
        return counts
    cutoff = today - datetime.timedelta(days=max(0, int(window_days)))
    with io.open(hits_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                row = json.loads(line)
                ts_date = datetime.date.fromisoformat(str(row.get("ts", ""))[:10])
                if ts_date >= cutoff and row.get("rule"):
                    counts[row["rule"]] += 1
            except Exception:
                continue
    return counts


def audit_rules(rules, ledger_dir="", today=None, window_days=90, latency_budget_ms=DEFAULT_LATENCY_BUDGET_MS):
    ref_day = today or datetime.date.today()
    hit_counts = _count_recent_hits(ledger_dir, window_days, ref_day)
    items = []
    overdue = []
    due_soon = []
    missing_meta = []
    slow_rules = []
    de_scaffolding = []

    for r in rules:
        genealogy = r.born_from_case or r.source
        ttl = int(r.review_ttl_days or 0)
        reviewed_str = r.last_reviewed or ""
        age_days = None
        remaining_days = None

        if not genealogy or ttl <= 0 or not reviewed_str:
            status = "MISSING_METADATA"
            missing_meta.append(r.id)
        else:
            reviewed_date = datetime.date.fromisoformat(reviewed_str)
            age_days = (ref_day - reviewed_date).days
            remaining_days = ttl - age_days
            if remaining_days < 0:
                status = "OVERDUE"
                overdue.append(r.id)
            elif remaining_days <= DUE_SOON_DAYS:
                status = "DUE_SOON"
                due_soon.append(r.id)
            else:
                status = "FRESH"

        hits = int(hit_counts.get(r.id, 0))
        max_ms, slow, worst_probe = rules_mod.benchmark_rule_latency(r, budget_ms=latency_budget_ms)
        if slow:
            slow_rules.append(r.id)
        is_descaffold = (status == "OVERDUE") and (hits == 0)
        if is_descaffold:
            de_scaffolding.append(r.id)

        items.append({
            "id": r.id,
            "kind": r.kind,
            "action": r.action,
            "born_from_case": r.born_from_case,
            "target_weakness": r.target_weakness,
            "review_ttl_days": ttl,
            "last_reviewed": reviewed_str,
            "age_days": age_days,
            "remaining_days": remaining_days,
            "status": status,
            "hits_in_window": hits,
            "de_scaffolding_candidate": is_descaffold,
            "max_latency_ms": max_ms,
            "slow_regex": slow,
            "worst_probe": worst_probe,
        })

    ok_strict = not (overdue or missing_meta or slow_rules)
    return {
        "today": ref_day.isoformat(),
        "window_days": int(window_days),
        "latency_budget_ms": float(latency_budget_ms),
        "total_rules": len(items),
        "ok_strict": ok_strict,
        "overdue": overdue,
        "due_soon": due_soon,
        "missing_metadata": missing_meta,
        "slow_rules": slow_rules,
        "de_scaffolding_candidates": de_scaffolding,
        "rules": items,
    }


def render_markdown(report):
    lines = [
        f"# NeverTwice Rule TTL & Latency Audit ({report['today']})",
        "",
        f"- Active rules: **{report['total_rules']}** | Hit window: **{report['window_days']}d** | Regex budget: **{report['latency_budget_ms']}ms**",
        f"- Overdue: **{len(report['overdue'])}** | Due soon (<=14d): **{len(report['due_soon'])}** | Missing metadata: **{len(report['missing_metadata'])}** | Slow regex: **{len(report['slow_rules'])}**",
        "",
        "| Rule | Action | Weakness | TTL (d) | Last Reviewed | Status | Hits | Max ms | De-scaffold? |",
        "|---|---|---|---:|---|---|---:|---:|---|",
    ]
    for it in report["rules"]:
        ds = "CANDIDATE" if it["de_scaffolding_candidate"] else "-"
        lat = f"{it['max_latency_ms']:.2f}" + (" (!)" if it["slow_regex"] else "")
        lines.append(
            f"| {it['id']} | {it['action']} | {it['target_weakness'] or '-'} | {it['review_ttl_days'] or '-'} "
            f"| {it['last_reviewed'] or '-'} | {it['status']} | {it['hits_in_window']} | {lat} | {ds} |"
        )
    if report["de_scaffolding_candidates"]:
        lines.extend([
            "",
            "## De-scaffolding Review Candidates (Model-Upgrade Subtraction)",
            "- " + ", ".join(report["de_scaffolding_candidates"]),
            "- Safety policy: zero hits never authorizes automatic deletion; retire a rule only after equivalence regression proves the underlying failure is eliminated.",
        ])
    if report["slow_rules"]:
        lines.extend([
            "",
            "## Slow Regex Alerts (ReDoS Risk)",
            "- " + ", ".join(report["slow_rules"]),
        ])
    return "\n".join(lines)


def run(cfg, today_str=None, window_days=90, as_json=False, strict=False, latency_budget_ms=DEFAULT_LATENCY_BUDGET_MS):
    today = datetime.date.fromisoformat(today_str) if today_str else datetime.date.today()
    rules = rules_mod.load_files(cfg.pack_paths(), cfg.disabled)
    report = audit_rules(
        rules,
        ledger_dir=cfg.ledger_dir,
        today=today,
        window_days=window_days,
        latency_budget_ms=latency_budget_ms,
    )
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_markdown(report))
    if strict and not report["ok_strict"]:
        return 1
    return 0
