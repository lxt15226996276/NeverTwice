# -*- coding: utf-8 -*-
"""Command line entry: python ntw.py <command> [...]"""
import argparse
import sys

from . import __version__, config as config_mod


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ntw", description="NeverTwice: every class of agent mistake at most once.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    # Plane 1: Client lifecycle hooks + contract probe
    h = sub.add_parser("hook", help="run as a client hook (reads payload JSON on stdin)")
    h.add_argument("--client", required=True)
    h.add_argument("--event", default="PreToolUse", choices=["PreToolUse", "Stop"])
    h.add_argument("--config")

    pr = sub.add_parser("probe", help="record sanitized JSON payload shape from any client hook")
    pr.add_argument("--client", required=True)
    pr.add_argument("--event", default="PreToolUse")
    pr.add_argument("--out", default="./probes")
    pr.add_argument("--neutral", default="", help="neutral stdout string required by the client (e.g. '{}')")

    i = sub.add_parser("install", help="print (or apply) hook / MCP config for a client")
    i.add_argument("--client", required=True, help="antigravity|codex|claude-code|zcode|cursor|gemini-cli|copilot|mcp")
    i.add_argument("--config", required=True)
    i.add_argument("--target", help="client config file to merge into (omit = print snippet only)")
    i.add_argument("--apply", action="store_true", help="write the merge (a timestamped backup is made first)")

    ui = sub.add_parser("uninstall", help="remove only NeverTwice-managed hooks / MCP config while keeping third-party hooks")
    ui.add_argument("--client", required=True, help="antigravity|codex|claude-code|zcode|cursor|gemini-cli|copilot|mcp")
    ui.add_argument("--target", required=True, help="client config file to remove NeverTwice entries from")
    ui_mode = ui.add_mutually_exclusive_group()
    ui_mode.add_argument("--dry-run", action="store_true", help="preview resulting config without modifying disk (default)")
    ui_mode.add_argument("--apply", action="store_true", help="write the removal (creates backup before writing)")

    # Plane 2: MCP server (for Cline / Roo / Continue / Trae / Zed / etc.)
    mc = sub.add_parser("mcp", help="run zero-dependency stdio MCP guardrail server")
    mc.add_argument("--config")

    # Plane 3: CLI / Shell / Git wrappers (for Aider / OpenCode / scripts / terminals)
    ex = sub.add_parser("exec", help="check a command against NeverTwice rules and run it if allowed")
    ex.add_argument("--config")
    ex.add_argument("--cwd")
    ex.add_argument("command", nargs=argparse.REMAINDER, help="command after `--`")

    wr = sub.add_parser("wrap", help="run a CLI agent command and enforce Stop/evidence rules on its output")
    wr.add_argument("--config")
    wr.add_argument("--cwd")
    wr.add_argument("--session", default="cli-wrap")
    wr.add_argument("command", nargs=argparse.REMAINDER, help="agent command after `--`")

    sh = sub.add_parser("shim", help="create PATH-prependable wrapper shims for git/cut/head/tail/...")
    sh.add_argument("--dir", required=True, help="target directory for shims")
    sh.add_argument("--tools", default="git,cut,head,tail")
    sh.add_argument("--config")

    gh = sub.add_parser("git-hook", help="install or run git pre-commit file-safety guard")
    gh.add_argument("action", choices=["install", "check-staged"])
    gh.add_argument("--repo", default=".")
    gh.add_argument("--config")

    # Plane 4: Local OpenAI-compatible API reverse proxy
    px = sub.add_parser("proxy", help="start local OpenAI-compatible HTTP guardrail proxy")
    px.add_argument("--listen", default="127.0.0.1:18787")
    px.add_argument("--upstream", default="https://api.openai.com")
    px.add_argument("--mode", default="enforce", choices=["enforce", "audit"])
    px.add_argument("--no-retry", action="store_true", help="do not auto-retry upstream when blocked")
    px.add_argument("--cwd", default="")
    px.add_argument("--config")

    # Plane 5 + Governance: compile, check, selftest, inventory, report
    s = sub.add_parser("selftest", help="replay every rule example + all adapter contracts")
    s.add_argument("--config")

    c = sub.add_parser("check", help="test a command, file write, or final message against active rules")
    c.add_argument("text", help="command text, final reply text, or 'path::content' when --file-write")
    c.add_argument("--client", default="codex")
    c.add_argument("--event", default="PreToolUse", choices=["PreToolUse", "Stop"])
    c.add_argument("--file-write", action="store_true", help="treat text as 'path::content' file write")
    c.add_argument("--cwd", default="")
    c.add_argument("--lang", default=None, choices=["auto", "zh", "en"])
    c.add_argument("--config")

    r = sub.add_parser("report", help="summarize the hit ledger + hook errors (rule x model x workspace + triage signals)")
    r.add_argument("--config")
    r.add_argument("--days", type=int, default=7)
    r.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    r.add_argument("--strict", action="store_true", help="exit 1 if any read-only triage signals are present")

    au = sub.add_parser("audit-ttl", help="audit rule genealogy, TTL expiration, regex latency, and de-scaffolding candidates")
    au.add_argument("--config")
    au.add_argument("--today", help="reference ISO date YYYY-MM-DD (default: today)")
    au.add_argument("--days", type=int, default=90, help="hit-ledger lookback window in days")
    au.add_argument("--latency-ms", type=float, default=50.0, help="per-rule regex latency budget in ms")
    au.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    au.add_argument("--strict", action="store_true", help="exit 1 if any rule is overdue, missing metadata, or slow")

    pa = sub.add_parser("policy-audit", help="audit effective rules, config SHA-256, and mounted client hook configs")
    pa.add_argument("--config")
    pa.add_argument("--expected-rule", action="append", default=[], help="rule ID that must be active (repeatable)")
    pa.add_argument("--expected-file", help="JSON or line-delimited manifest of expected rule IDs")
    pa.add_argument("--hook", action="append", default=[], help="client hook JSON file to verify against --config (repeatable)")
    pa.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    pa.add_argument("--strict", action="store_true", help="exit 1 on any missing rule, broken hook, or shadow config mismatch")

    rs = sub.add_parser("raw-slice", help="deterministic >64KB raw-file slicer, JSON Schema Key Census, and parity verifier")
    rs.add_argument("path", help="target file path")
    rs.add_argument("--start", type=int, default=0, help="slice start byte offset")
    rs.add_argument("--end", type=int, default=None, help="slice end byte offset (exclusive)")
    rs.add_argument("--max-inline-bytes", type=int, default=65536, help="refuse full inline read above this byte size")
    rs.add_argument("--max-slice-bytes", type=int, default=4096, help="maximum explicit slice byte length")
    rs.add_argument("--allow-derived", action="store_true", help="allow full read of a registered derived bundle >64KB")
    rs.add_argument("--allowlist", action="append", default=[], help="explicitly exempted derived-bundle filename/path")
    rs.add_argument("--schema-census", action="store_true", help="run recursive JSON Schema Key Census")
    rs.add_argument("--verify-parity", dest="verify_copy", help="verify byte-for-byte parity against a copy/transcript path")
    rs.add_argument("--expected-sha256", help="verify full 64-hex SHA-256 of path")
    rs.add_argument("--json", action="store_true", default=True, help="emit machine-readable JSON (default)")
    rs.add_argument("--text", action="store_true", help="emit compact one-line status text")

    inv = sub.add_parser("inventory", help="extract pitfall ledgers into an index + matrix report")
    inv.add_argument("--config", required=True)

    cp = sub.add_parser("compile", help="adopt / build / check agent entry files (AGENTS.md, .mdc, system-prompt)")
    cp.add_argument("action", choices=["adopt", "build", "check"])
    cp.add_argument("--config", required=True)
    cp.add_argument("--apply", action="store_true", help="build: write targets (default = dry run to staging)")

    pm = sub.add_parser("promote", help="audit, sanitize-check, and promote a local rule into a shared rulepack / PR card")
    pm.add_argument("--rule", required=True, help="rule ID in your local rules file")
    pm.add_argument("--from", dest="from_file", help="path to local rules TOML (defaults to first [rules].extra)")
    pm.add_argument("--pack", default="core-shell", help="target rulepack name (e.g. core-shell, file-safety, unity)")
    pm.add_argument("--config", help="optional nevertwice.toml for workspace PII check & anonymous hit stats")
    pm.add_argument("--allow-monolingual", action="store_true", help="allow promoting without title_en/fix_en")
    pm.add_argument("--apply", action="store_true", help="append into nevertwice/rulepacks/<pack>.toml if all gates pass")

    a = ap.parse_args(argv)
    if a.cmd == "hook":
        from .engine import hook_main
        return hook_main(a.client, a.event, a.config)
    if a.cmd == "probe":
        from . import probe
        return probe.run(a.client, a.event, a.out, a.neutral)
    if a.cmd == "install":
        from . import install
        return install.run(a.client, a.config, a.target, a.apply)
    if a.cmd == "uninstall":
        from . import install
        return install.uninstall(a.client, a.target, apply=bool(a.apply) and not bool(a.dry_run))
    if a.cmd == "mcp":
        from . import mcp_server
        return mcp_server.serve_stdio(a.config)
    if a.cmd == "exec":
        from . import cli_plane
        return cli_plane.run_exec(a.command, config_path=a.config, cwd=a.cwd)
    if a.cmd == "wrap":
        from . import cli_plane
        return cli_plane.run_wrap(a.command, config_path=a.config, cwd=a.cwd, session=a.session)
    if a.cmd == "shim":
        from . import cli_plane
        return cli_plane.install_shims(a.dir, tools_csv=a.tools, config_path=a.config)
    if a.cmd == "git-hook":
        from . import cli_plane
        if a.action == "install":
            return cli_plane.install_git_hook(a.repo, config_path=a.config)
        return cli_plane.run_git_check_staged(a.repo, config_path=a.config)
    if a.cmd == "proxy":
        from . import proxy
        return proxy.run(listen=a.listen, upstream=a.upstream, config_path=a.config,
                         mode=a.mode, cwd=a.cwd, auto_retry=not a.no_retry)
    if a.cmd == "selftest":
        from . import selftest
        return selftest.run(config_mod.load(a.config) if a.config else None)
    if a.cmd == "check":
        from . import adapters, engine, rules as rules_mod
        cfg = config_mod.load(a.config)
        rules = rules_mod.load_files(cfg.pack_paths(), cfg.disabled)
        fp, fc, cmd, pairs = "", "", "", []
        if a.file_write:
            fp, fc = a.text.split("::", 1) if "::" in a.text else (a.text, "")
            pairs = [(fp, fc)]
        elif a.event == "PreToolUse":
            cmd = a.text
            pairs = [(t, "") for t in adapters.shell_write_targets(cmd)]
        ev = adapters.Event(a.client, a.event, command=cmd, file_path=(fp or (pairs[0][0] if pairs else "")),
                            file_content=fc, file_paths=[p for p, _ in pairs if p], file_writes=pairs,
                            final_text=a.text if a.event == "Stop" else "", cwd=a.cwd)
        d, hits = engine.evaluate(rules, ev, lang=a.lang or cfg.lang)
        print(d.kind, [r.id for r in hits])
        print(d.text)
        return 0
    if a.cmd == "report":
        from . import report
        return report.run(config_mod.load(a.config), a.days, as_json=a.json, strict=a.strict)
    if a.cmd == "audit-ttl":
        from . import audit_ttl
        return audit_ttl.run(
            config_mod.load(a.config),
            today_str=a.today,
            window_days=a.days,
            as_json=a.json,
            strict=a.strict,
            latency_budget_ms=a.latency_ms,
        )
    if a.cmd == "policy-audit":
        from . import audit_ttl
        return audit_ttl.run_policy_audit(
            config_mod.load(a.config),
            expected_rules=a.expected_rule,
            expected_file=a.expected_file,
            hook_files=a.hook,
            as_json=a.json,
            strict=a.strict,
        )
    if a.cmd == "raw-slice":
        from . import raw_slice
        return raw_slice.run(
            a.path,
            start_byte=a.start,
            end_byte=a.end,
            max_inline_bytes=a.max_inline_bytes,
            max_slice_bytes=a.max_slice_bytes,
            allow_derived=a.allow_derived,
            allowlist_paths=a.allowlist,
            schema_census=a.schema_census,
            verify_copy=a.verify_copy,
            expected_sha256=a.expected_sha256,
            as_json=not a.text,
        )
    if a.cmd == "inventory":
        from . import inventory
        return inventory.run(config_mod.load(a.config))
    if a.cmd == "compile":
        from . import compiler
        return compiler.run(config_mod.load(a.config), a.action, a.apply)
    if a.cmd == "promote":
        from . import promote
        cfg = config_mod.load(a.config) if a.config else None
        return promote.run(a.rule, cfg=cfg, from_file=a.from_file, pack_name=a.pack,
                           apply=a.apply, allow_monolingual=a.allow_monolingual)
    return 2


if __name__ == "__main__":
    sys.exit(main())
