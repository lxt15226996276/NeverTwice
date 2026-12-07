# -*- coding: utf-8 -*-
"""Command line entry: python ntw.py <command> [...]"""
import argparse
import sys

from . import __version__, config as config_mod


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ntw", description="NeverTwice: every class of agent mistake at most once.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hook", help="run as a client hook (reads payload JSON on stdin)")
    h.add_argument("--client", required=True)
    h.add_argument("--event", default="PreToolUse", choices=["PreToolUse", "Stop"])
    h.add_argument("--config")

    s = sub.add_parser("selftest", help="replay every rule example + adapter contracts")
    s.add_argument("--config")

    c = sub.add_parser("check", help="test a command or final message against the active rules")
    c.add_argument("text")
    c.add_argument("--client", default="codex")
    c.add_argument("--event", default="PreToolUse", choices=["PreToolUse", "Stop"])
    c.add_argument("--config")

    r = sub.add_parser("report", help="summarize the hit ledger (rule x model x workspace)")
    r.add_argument("--config")
    r.add_argument("--days", type=int, default=7)

    i = sub.add_parser("install", help="print (or apply) hook config for a client")
    i.add_argument("--client", required=True)
    i.add_argument("--config", required=True)
    i.add_argument("--target", help="client config file to merge into (omit = print snippet only)")
    i.add_argument("--apply", action="store_true", help="write the merge (a timestamped backup is made first)")

    inv = sub.add_parser("inventory", help="extract pitfall ledgers into an index + matrix report")
    inv.add_argument("--config", required=True)

    cp = sub.add_parser("compile", help="adopt / build / check agent entry files (AGENTS.md etc.)")
    cp.add_argument("action", choices=["adopt", "build", "check"])
    cp.add_argument("--config", required=True)
    cp.add_argument("--apply", action="store_true", help="build: write targets (default = dry run to staging)")

    a = ap.parse_args(argv)
    if a.cmd == "hook":
        from .engine import hook_main
        return hook_main(a.client, a.event, a.config)
    if a.cmd == "selftest":
        from . import selftest
        return selftest.run(config_mod.load(a.config) if a.config else None)
    if a.cmd == "check":
        from . import adapters, engine, rules as rules_mod
        cfg = config_mod.load(a.config)
        rules = rules_mod.load_files(cfg.pack_paths(), cfg.disabled)
        ev = adapters.Event(a.client, a.event, command=a.text if a.event == "PreToolUse" else "",
                            final_text=a.text if a.event == "Stop" else "")
        d, hits = engine.evaluate(rules, ev)
        print(d.kind, [r.id for r in hits])
        print(d.text)
        return 0
    if a.cmd == "report":
        from . import report
        return report.run(config_mod.load(a.config), a.days)
    if a.cmd == "install":
        from . import install
        return install.run(a.client, a.config, a.target, a.apply)
    if a.cmd == "inventory":
        from . import inventory
        return inventory.run(config_mod.load(a.config))
    if a.cmd == "compile":
        from . import compiler
        return compiler.run(config_mod.load(a.config), a.action, a.apply)
    return 2


if __name__ == "__main__":
    sys.exit(main())
