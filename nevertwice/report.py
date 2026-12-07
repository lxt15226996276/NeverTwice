# -*- coding: utf-8 -*-
"""Hit-ledger report: which rule fired, for which client/model, in which workspace,
and which rules are candidates for promotion (warn -> deny) or review (deny firing a lot)."""
import collections
import datetime
import io
import json
import os

PROMOTE_WARN_AT = 3      # a warn rule firing >= N times in the window -> propose deny
REVIEW_DENY_AT = 20      # a deny rule firing this often -> check for false positives or a training gap


def load_hits(path, days):
    if not os.path.exists(path):
        return []
    since = datetime.datetime.now() - datetime.timedelta(days=days)
    rows = []
    with io.open(path, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
                if datetime.datetime.fromisoformat(r["ts"]) >= since:
                    rows.append(r)
            except Exception:
                continue
    return rows


def run(cfg, days=7):
    rows = load_hits(os.path.join(cfg.ledger_dir, "hits.jsonl"), days)
    print(f"# NeverTwice report — last {days} days — {len(rows)} hits\n")
    if not rows:
        return 0
    by_rule = collections.Counter(r["rule"] for r in rows)
    clients = sorted({r["client"] for r in rows})
    workspaces = sorted({r["workspace"] for r in rows})
    rc = collections.Counter((r["rule"], r["client"]) for r in rows)
    rw = collections.Counter((r["rule"], r["workspace"]) for r in rows)
    action = {r["rule"]: r["action"] for r in rows}
    print("| rule | action | " + " | ".join(clients) + " | Σ |")
    print("|---|---|" + "---:|" * (len(clients) + 1))
    for rule, n in by_rule.most_common():
        print(f"| {rule} | {action[rule]} | " + " | ".join(str(rc[(rule, c)]) for c in clients) + f" | {n} |")
    print("\n| rule | " + " | ".join(workspaces) + " |")
    print("|---|" + "---:|" * len(workspaces))
    for rule, _ in by_rule.most_common():
        print(f"| {rule} | " + " | ".join(str(rw[(rule, w)]) for w in workspaces) + " |")
    models = collections.Counter((r["rule"], r.get("model", "")) for r in rows)
    print("\nTop rule x model:")
    for (rule, model), n in models.most_common(10):
        print(f"- {rule} · {model or '?'}: {n}")
    print("\nSuggestions:")
    for rule, n in by_rule.items():
        if action[rule] == "warn" and n >= PROMOTE_WARN_AT:
            print(f"- PROMOTE? {rule} warned {n}x — consider action = \"deny\" after checking samples for false positives")
        if action[rule] in ("deny", "block") and n >= REVIEW_DENY_AT:
            print(f"- REVIEW  {rule} blocked {n}x — sample the hits; if all true, the model needs a prompt/role change (L4)")
    return 0
