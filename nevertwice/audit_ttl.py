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
import hashlib
import io
import json
import os
import re
import shlex

from . import rules as rules_mod

DUE_SOON_DAYS = 14
DEFAULT_LATENCY_BUDGET_MS = 50.0


def _count_recent_hits(ledger_dir, window_days, today):
    counts = collections.Counter()
    hits_path = os.path.join(ledger_dir, "hits.jsonl") if ledger_dir else ""
    if not hits_path or not os.path.exists(hits_path):
        return counts, "MISSING_LEDGER"
    cutoff = today - datetime.timedelta(days=max(0, int(window_days)))
    valid_in_window = 0
    with io.open(hits_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                row = json.loads(line)
                ts_date = datetime.date.fromisoformat(str(row.get("ts", ""))[:10])
                if cutoff <= ts_date <= today and row.get("rule"):
                    counts[row["rule"]] += 1
                    valid_in_window += 1
            except Exception:
                continue
    return counts, ("OBSERVED" if valid_in_window > 0 else "EMPTY_LEDGER")


def audit_rules(rules, ledger_dir="", today=None, window_days=90, latency_budget_ms=DEFAULT_LATENCY_BUDGET_MS):
    ref_day = today or datetime.date.today()
    hit_counts, ledger_status = _count_recent_hits(ledger_dir, window_days, ref_day)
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
        # Distinguish missing/empty hit logs from genuinely observed zero hits (prevents false retirement signals).
        is_descaffold = (status == "OVERDUE") and (hits == 0) and (ledger_status == "OBSERVED")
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
        "ledger_status": ledger_status,
        "total_window_hits": int(sum(hit_counts.values())),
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
        f"- Active rules: **{report['total_rules']}** | Hit window: **{report['window_days']}d** ({report.get('ledger_status', 'OBSERVED')}) | Regex budget: **{report['latency_budget_ms']}ms**",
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


def _sha256_file(path):
    if not path or not os.path.isfile(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_strings(item)
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_strings(v)


def _extract_hook_invocations(hook_doc):
    """Extract (script_path, config_path, raw_cmd) from any JSON hook configuration tree."""
    found = []
    seen = set()
    for text in _iter_strings(hook_doc):
        if "ntw.py" not in text and "nevertwice" not in text.lower():
            continue
        if "hook" not in text:
            continue
        try:
            toks = shlex.split(text, posix=(os.name != "nt"))
        except Exception:
            toks = text.split()
        cleaned = [t.strip("\"'") for t in toks]
        script_path = ""
        cfg_path = ""
        for idx, tok in enumerate(cleaned):
            low = tok.lower().replace("\\", "/")
            if low.endswith("ntw.py") or low.endswith("/ntw.py"):
                script_path = tok
            elif tok == "--config" and idx + 1 < len(cleaned):
                cfg_path = cleaned[idx + 1]
            elif tok.startswith("--config="):
                cfg_path = tok.split("=", 1)[1].strip("\"'")
        if script_path or cfg_path:
            sig = (script_path, cfg_path, text)
            if sig not in seen:
                seen.add(sig)
                found.append({"script_path": script_path, "config_path": cfg_path, "command": text})
    return found


def _norm_abs(path):
    return os.path.normcase(os.path.abspath(os.path.expanduser(path))) if path else ""


def policy_audit(cfg, expected_rules=None, hook_files=None):
    """Audit effective active rules, config/pack SHA-256 hashes, and client hook mount consistency."""
    pack_paths = cfg.pack_paths()
    active_rules = rules_mod.load_files(pack_paths, cfg.disabled)
    active_ids = [r.id for r in active_rules]
    active_set = set(active_ids)

    cfg_path = cfg.source or ""
    cfg_sha = _sha256_file(cfg_path)
    pack_hashes = {os.path.basename(p): {"path": p, "sha256": _sha256_file(p)} for p in pack_paths}

    errors = []
    missing_rules = []
    for rid in (expected_rules or []):
        rid_s = str(rid).strip()
        if rid_s and rid_s not in active_set:
            missing_rules.append(rid_s)
            errors.append(f"MISSING_RULE:{rid_s}")

    hook_checks = []
    norm_cfg = _norm_abs(cfg_path)
    for hf in (hook_files or []):
        hf_abs = os.path.abspath(os.path.expanduser(hf))
        entry = {"hook_file": hf_abs, "ok": True, "invocations": [], "errors": []}
        if not os.path.isfile(hf_abs):
            entry["ok"] = False
            entry["errors"].append(f"HOOK_FILE_MISSING:{hf_abs}")
            errors.extend(entry["errors"])
            hook_checks.append(entry)
            continue
        try:
            with open(hf_abs, encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as exc:
            entry["ok"] = False
            entry["errors"].append(f"HOOK_JSON_INVALID:{hf_abs}:{exc}")
            errors.extend(entry["errors"])
            hook_checks.append(entry)
            continue
        invs = _extract_hook_invocations(doc)
        entry["invocations"] = invs
        if not invs:
            entry["ok"] = False
            entry["errors"].append(f"HOOK_NOT_WIRED:{hf_abs}")
        for inv in invs:
            sp = inv.get("script_path", "")
            cp = inv.get("config_path", "")
            if not sp or not os.path.isfile(os.path.expanduser(sp)):
                entry["ok"] = False
                entry["errors"].append(f"HOOK_UNREACHABLE:{sp or '<empty>'}")
            if not cp:
                if norm_cfg:
                    entry["ok"] = False
                    entry["errors"].append(f"SHADOW_CONFIG_MISMATCH:{hf_abs}:<default>")
            else:
                cp_abs = os.path.abspath(os.path.expanduser(cp))
                if not os.path.isfile(cp_abs):
                    entry["ok"] = False
                    entry["errors"].append(f"HOOK_CONFIG_MISSING:{cp_abs}")
                elif norm_cfg and _norm_abs(cp_abs) != norm_cfg and _sha256_file(cp_abs) != cfg_sha:
                    entry["ok"] = False
                    entry["errors"].append(f"SHADOW_CONFIG_MISMATCH:{hf_abs}:{cp_abs}")
        errors.extend(entry["errors"])
        hook_checks.append(entry)

    return {
        "ok": len(errors) == 0,
        "config_path": cfg_path,
        "config_sha256": cfg_sha,
        "packs": list(cfg.packs),
        "extra_rule_files": list(cfg.extra_rule_files),
        "disabled": list(cfg.disabled),
        "pack_hashes": pack_hashes,
        "rule_count": len(active_rules),
        "active_rule_ids": active_ids,
        "active_rules": [
            {"id": r.id, "kind": r.kind, "action": r.action, "clients": list(r.clients), "origin": r.origin}
            for r in active_rules
        ],
        "missing_rules": missing_rules,
        "hook_checks": hook_checks,
        "errors": errors,
    }


def render_policy_markdown(report):
    lines = [
        "# NeverTwice Live Policy Audit",
        "",
        f"- Status: **{'PASS' if report['ok'] else 'FAIL'}** | Active rules: **{report['rule_count']}** | Disabled: **{len(report['disabled'])}**",
        f"- Config: `{report['config_path'] or '<defaults>'}` (`sha256={report['config_sha256'][:16] or 'none'}`)",
    ]
    if report["missing_rules"]:
        lines.append(f"- Missing expected rules: `{', '.join(report['missing_rules'])}`")
    if report["hook_checks"]:
        lines.append("")
        lines.append("## Mounted Client Hook Checks")
        for hc in report["hook_checks"]:
            st = "OK" if hc["ok"] else "FAIL"
            lines.append(f"- [{st}] `{hc['hook_file']}` (invocations={len(hc['invocations'])})")
            for err in hc["errors"]:
                lines.append(f"  - `{err}`")
    if report["errors"]:
        lines.append("")
        lines.append("## Errors")
        for err in report["errors"]:
            lines.append(f"- `{err}`")
    return "\n".join(lines)


def run_policy_audit(cfg, expected_rules=None, expected_file=None, hook_files=None, as_json=False, strict=False):
    exp = list(expected_rules or [])
    if expected_file:
        with open(expected_file, encoding="utf-8") as f:
            raw = f.read().strip()
        if expected_file.lower().endswith(".json"):
            doc = json.loads(raw)
            if isinstance(doc, list):
                exp.extend(str(x) for x in doc)
            elif isinstance(doc, dict):
                exp.extend(str(x) for x in (doc.get("expected_rules") or doc.get("rules") or []))
        else:
            for ln in raw.splitlines():
                s = ln.strip()
                if s and not s.startswith("#"):
                    exp.append(s)
    report = policy_audit(cfg, expected_rules=exp, hook_files=hook_files)
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_policy_markdown(report))
    if strict and not report["ok"]:
        return 1
    return 0
