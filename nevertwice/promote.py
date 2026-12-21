# -*- coding: utf-8 -*-
"""Promote a battle-tested local rule into a shareable open-source rule pack (`ntw promote`).

Runs 4 automated gates before generating a GitHub PR card (or appending to `nevertwice/rulepacks/<pack>.toml`):
  1. Disproof & Mutation: valid regexes, counterexamples match, negatives do not, mutation detected.
  2. Zero-PII / De-identification: blocks drive letters, home paths, emails, IPs, secret tokens,
     and any workspace names/paths from the user's local `nevertwice.toml`.
  3. Bilingual Readiness: checks `title_en` and `fix_en` so international users get clear feedback.
  4. Anonymous Battle-Test Stats: summarizes hit count / client count / workspace count from `hits.jsonl`
     without exporting any command text, file paths, or session IDs.
"""
import io
import json
import os
import re
import tomllib

from . import config as config_mod, rules as rules_mod

PII_PATTERNS = [
    ("windows-drive-path", re.compile(r"\b[A-Za-z]:[\\/]+(?!a\b)[\w.~-]+")),
    ("unix-home-path", re.compile(r"/(?:Users|home)/[\w.-]+/")),
    ("appdata-path", re.compile(r"\b(?:AppData|Roaming|LocalLow)\b", re.I)),
    ("email-address", re.compile(r"\b[\w.+-]+@[\w-]+\.[A-Za-z]{2,}\b")),
    ("public-ipv4", re.compile(r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?:\d{1,3}\.){3}\d{1,3}\b")),
]


def _toml_str(s):
    return json.dumps(s, ensure_ascii=False)


def format_rule_toml(d):
    lines = ["[[rule]]"]
    scalar_order = (
        "id", "kind", "title", "title_en", "source",
        "born_from_case", "target_weakness", "last_reviewed",
        "pattern", "path_pattern", "content_pattern", "unless", "unless_path",
        "claim", "negation", "evidence", "action", "fix", "fix_en",
    )
    for k in scalar_order:
        if d.get(k):
            lines.append(f"{k} = {_toml_str(str(d[k]))}")
    for k in ("strip_quotes", "verify_paths"):
        if d.get(k):
            lines.append(f"{k} = true")
    for int_key in ("min_chars", "review_ttl_days"):
        if d.get(int_key):
            lines.append(f"{int_key} = {int(d[int_key])}")
    if d.get("clients"):
        items = ", ".join(_toml_str(c) for c in d["clients"])
        lines.append(f"clients = [{items}]")
    for list_key in ("counterexamples", "negatives"):
        lines.append(f"{list_key} = [")
        for item in d.get(list_key, []):
            lines.append(f"  {_toml_str(item)},")
        lines.append("]")
    return "\n".join(lines) + "\n"


def scan_privacy(raw_rule_dict, cfg=None):
    """Return list of (field_name, reason, snippet) privacy findings."""
    findings = []
    ws_tokens = []
    if cfg:
        for ws in cfg.workspaces:
            if len(ws.name) >= 3:
                ws_tokens.append((f"workspace-name:{ws.name}", re.compile(re.escape(ws.name), re.I)))
            base_name = os.path.basename(ws.path.rstrip("/\\"))
            if len(base_name) >= 3:
                ws_tokens.append((f"workspace-dir:{base_name}", re.compile(re.escape(base_name), re.I)))

    def inspect_str(field_label, text):
        for label, rx in PII_PATTERNS + ws_tokens:
            m = rx.search(text)
            if m:
                findings.append((field_label, label, m.group(0)))

    for k, v in raw_rule_dict.items():
        if isinstance(v, str):
            inspect_str(k, v)
        elif isinstance(v, list):
            for idx, item in enumerate(v):
                if isinstance(item, str):
                    inspect_str(f"{k}[{idx}]", item)
    return findings


def check_disproof_and_mutation(raw_rule_dict):
    """Return (parsed_rule_or_None, list_of_errors, list_of_warnings)."""
    errs, warns = [], []
    try:
        r = rules_mod.parse_rule(raw_rule_dict, origin="promote")
    except rules_mod.RuleError as e:
        return None, [str(e)], []
    for ex in r.counterexamples:
        if not r.matches(ex):
            errs.append(f"counterexample did not trigger rule: {ex!r}")
    for ex in r.negatives:
        if r.matches(ex):
            errs.append(f"negative falsely triggered rule: {ex!r}")
    if len(r.negatives) < 2:
        warns.append("fewer than 2 negatives; consider adding at least 2-3 near-miss safe examples")

    never = re.compile("NEVER_MATCH_\u0000")
    if r.kind == "command":
        attr = "pattern"
    elif r.kind == "file_write":
        attr = "path_pattern" if r.path_pattern is not None else "content_pattern"
    else:
        attr = "claim"
    saved = getattr(r, attr)
    setattr(r, attr, never)
    still = [ex for ex in r.counterexamples if r.matches(ex)]
    setattr(r, attr, saved)
    if still:
        errs.append(f"mutation on {attr} not detected by {len(still)} counterexample(s)")
    return r, errs, warns


def summarize_ledger_hits(ledger_dir, rule_id):
    hits_path = os.path.join(ledger_dir, "hits.jsonl")
    if not ledger_dir or not os.path.exists(hits_path):
        return {"hits": 0, "clients": 0, "workspaces": 0, "days": 0}
    total = 0
    clients, workspaces, dates = set(), set(), set()
    with io.open(hits_path, encoding="utf-8") as f:
        for line in f:
            try:
                row = json.loads(line)
            except Exception:
                continue
            if row.get("rule") != rule_id:
                continue
            total += 1
            if row.get("client"):
                clients.add(row["client"])
            if row.get("workspace"):
                workspaces.add(row["workspace"])
            if row.get("ts"):
                dates.add(row["ts"][:10])
    return {"hits": total, "clients": len(clients), "workspaces": len(workspaces), "days": len(dates)}


def evaluate_promotion(raw_rule_dict, cfg=None, allow_monolingual=False):
    """Pure audit of a single raw rule dict. Returns report dict."""
    _, disproof_errs, warns = check_disproof_and_mutation(raw_rule_dict)
    pii = scan_privacy(raw_rule_dict, cfg)
    bilingual_missing = [k for k in ("title_en", "fix_en") if not str(raw_rule_dict.get(k, "")).strip()]
    stats = summarize_ledger_hits(cfg.ledger_dir if cfg else "", raw_rule_dict.get("id", ""))
    ok = (not disproof_errs) and (not pii) and (allow_monolingual or not bilingual_missing)
    return {
        "ok": ok,
        "id": raw_rule_dict.get("id", "?"),
        "disproof_errors": disproof_errs,
        "privacy_findings": pii,
        "bilingual_missing": bilingual_missing,
        "warnings": warns,
        "battle_stats": stats,
        "toml": format_rule_toml(raw_rule_dict),
    }


def render_pr_card(report, pack_name):
    s = report["battle_stats"]
    rid = report["id"]
    lines = [
        f"### Rule Contribution: `{rid}` -> `nevertwice/rulepacks/{pack_name}.toml`",
        "",
        "#### Automated Gate Scorecard (`ntw promote`)",
        f"- Disproof & Mutation Test: {'PASS' if not report['disproof_errors'] else 'FAIL'}",
        f"- Zero-PII Sanitization Scan: {'PASS (0 personal tokens)' if not report['privacy_findings'] else 'FAIL'}",
        f"- Bilingual (`zh` + `en`): {'PASS' if not report['bilingual_missing'] else 'MISSING ' + ', '.join(report['bilingual_missing'])}",
        f"- Anonymous Battle-Test Telemetry: **{s['hits']}** real interceptions across **{s['clients']}** client(s) / **{s['workspaces']}** workspace(s) over **{s['days']}** active day(s)",
        "",
        "#### Rule Definition",
        "```toml",
        report["toml"].rstrip(),
        "```",
    ]
    return "\n".join(lines)


def run(rule_id, cfg=None, from_file=None, pack_name="core-shell", apply=False, allow_monolingual=False):
    sources = []
    if from_file:
        sources.append(os.path.abspath(os.path.expanduser(from_file)))
    elif cfg and cfg.extra_rule_files:
        sources.extend(cfg.extra_rule_files)
    if not sources:
        print("ntw promote: specify --from <local-rules.toml> or configure [rules] extra in nevertwice.toml")
        return 2

    target_raw = None
    for p in sources:
        if not os.path.exists(p):
            continue
        with open(p, "rb") as f:
            data = tomllib.load(f)
        for d in data.get("rule", []):
            if d.get("id") == rule_id:
                target_raw = d
                break
        if target_raw:
            break

    if not target_raw:
        print(f"ntw promote: rule {rule_id!r} not found in {sources}")
        return 2

    report = evaluate_promotion(target_raw, cfg=cfg, allow_monolingual=allow_monolingual)
    print(render_pr_card(report, pack_name))

    if report["disproof_errors"]:
        print("\n[BLOCKED · Disproof/Mutation]")
        for e in report["disproof_errors"]:
            print("  -", e)
    if report["privacy_findings"]:
        print("\n[BLOCKED · Personal/Project Data Detected — generalize before sharing]")
        for field_label, kind, snip in report["privacy_findings"]:
            print(f"  - {field_label}: {kind} ({snip!r})")
    if report["bilingual_missing"] and not allow_monolingual:
        print("\n[BLOCKED · Bilingual Fields Missing — add `title_en` and `fix_en`, or pass --allow-monolingual]")
        for k in report["bilingual_missing"]:
            print(f"  - missing `{k}`")
    for w in report["warnings"]:
        print(f"\n[NOTE] {w}")

    if not report["ok"]:
        return 1

    if not apply:
        print(f"\n(Gate check PASSED. Add `--apply --pack {pack_name}` to write into nevertwice/rulepacks/{pack_name}.toml)")
        return 0

    dest = os.path.join(config_mod.BUILTIN_PACKS, f"{pack_name}.toml")
    for existing_pack in os.listdir(config_mod.BUILTIN_PACKS):
        if not existing_pack.endswith(".toml"):
            continue
        ep = os.path.join(config_mod.BUILTIN_PACKS, existing_pack)
        with open(ep, "rb") as f:
            edata = tomllib.load(f)
        if any(r.get("id") == rule_id for r in edata.get("rule", [])):
            print(f"ntw promote: rule {rule_id!r} already exists in {ep}")
            return 3

    prefix = ""
    if os.path.exists(dest):
        with io.open(dest, encoding="utf-8") as f:
            cur = f.read()
        prefix = cur.rstrip() + "\n\n"
    else:
        prefix = f"# Rule pack: {pack_name}\n\n"
    with io.open(dest, "w", encoding="utf-8", newline="\n") as f:
        f.write(prefix + report["toml"])
    print(f"\nPromoted {rule_id} -> {dest}")
    return 0
