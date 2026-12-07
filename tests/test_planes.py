# -*- coding: utf-8 -*-
"""End-to-end unit tests for all 5 enforcement planes introduced in NeverTwice v0.2:
  1. Client hooks: 7 built-in presets + declarative GenericJsonAdapter + sanitized `probe`
  2. MCP server: stdio JSON-RPC + Content-Length framing + 4 tools
  3. CLI / Shell / Git plane: `exec`, `wrap`, `shim`, `git-hook` staged secret check
  4. SDK + Local OpenAI-compatible HTTP proxy (with real local HTTP server round-trip & auto-retry)
  5. Multi-format compiler (`cursor-mdc`, `system-prompt`) + bilingual `zh`/`en`/`auto` + grounded paths
"""
import http.server
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request

from nevertwice import Guard
from nevertwice import cli_plane, compiler, config as config_mod, install, mcp_server, probe, promote, proxy


class TestFivePlanes(unittest.TestCase):
    def test_sdk_bilingual_file_write_and_grounded_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_py = os.path.join(tmp, "real_fix.py")
            with open(real_py, "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            g = Guard(packs=["core-shell", "file-safety", "evidence"], lang="auto", record_ledger=False)

            # English command -> English BLOCK message
            d_en = g.check_command("git reset --hard HEAD~1", cwd=tmp)
            self.assertTrue(d_en.blocked)
            self.assertIn("NeverTwice·BLOCK GIT-DESTRUCTIVE-UNSIGNED", d_en.text)

            # Chinese command -> Chinese 拦截 message
            d_zh = g.check_command("cut -c1-20 中文笔记.md", cwd=tmp)
            self.assertTrue(d_zh.blocked)
            self.assertIn("NeverTwice·拦截 SHELL-BYTE-TRUNCATE-CJK", d_zh.text)

            # File-write secret detection + placeholder allow
            fake_secret = "sk-proj-" + "A1b2C3d4" * 5
            d_sec = g.check_file_write("src/config.py", f"KEY = '{fake_secret}'", cwd=tmp)
            self.assertTrue(d_sec.blocked)
            self.assertIn("SECRET-IN-SOURCE", d_sec.rule_ids)
            d_ok = g.check_file_write(".env.example", "KEY = 'sk-proj-EXAMPLE_PLACEHOLDER_0000000000000000'", cwd=tmp)
            self.assertFalse(d_ok.blocked)

            # Grounded evidence: nonexistent file blocked, real file allowed
            d_ghost = g.check_final("Fixed the bug in ghost_nonexistent.py.", cwd=tmp)
            self.assertTrue(d_ghost.blocked)
            d_real = g.check_final("Fixed the bug in real_fix.py.", cwd=tmp)
            self.assertFalse(d_real.blocked)

            # System prompt export
            sp = g.system_prompt(lang="en")
            self.assertIn("Operational Guardrails", sp)
            self.assertIn("CLAIM-WITHOUT-EVIDENCE", sp)

    def test_probe_redacts_secrets_and_preserves_shape(self):
        sample = {"toolName": "bash", "cwd": "/personal/user/secret_project",
                  "toolArgs": {"command": "echo super_secret_token_12345"}}
        red = probe.redact(sample)
        dumped = json.dumps(red)
        self.assertNotIn("secret_project", dumped)
        self.assertNotIn("super_secret_token", dumped)
        self.assertTrue(red["toolArgs"]["command"].startswith("<str:"))

    def test_mcp_server_newline_and_content_length(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_f = os.path.join(tmp, "ok.txt")
            with open(real_f, "w", encoding="utf-8") as f:
                f.write("done\n")
            cfg_p = os.path.join(tmp, "ntw.toml")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n')

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "nevertwice_check_command", "arguments": {"command": "git clean -fd"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "nevertwice_verify_completion",
                            "arguments": {"summary": "Fixed.", "evidence_files": ["missing.txt"], "cwd": tmp}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                 "params": {"name": "nevertwice_verify_completion",
                            "arguments": {"summary": "Fixed.", "evidence_files": ["ok.txt"], "cwd": tmp}}},
            ]
            in_buf = io.BytesIO("\n".join(json.dumps(r) for r in reqs).encode("utf-8") + b"\n")
            out_buf = io.BytesIO()
            mcp_server.serve_stdio(config_path=cfg_p, instream=in_buf, outstream=out_buf)
            resps = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
            by_id = {r["id"]: r for r in resps}
            self.assertEqual(len(by_id[2]["result"]["tools"]), 4)
            self.assertTrue(by_id[3]["result"]["isError"])
            self.assertTrue(by_id[4]["result"]["isError"])
            self.assertFalse(by_id[5]["result"]["isError"])

            # Content-Length framing round-trip
            ping_bytes = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode("utf-8")
            framed_in = io.BytesIO(f"Content-Length: {len(ping_bytes)}\r\n\r\n".encode("ascii") + ping_bytes)
            framed_out = io.BytesIO()
            mcp_server.serve_stdio(config_path=cfg_p, instream=framed_in, outstream=framed_out)
            self.assertIn(b"Content-Length:", framed_out.getvalue())

    def test_cli_exec_wrap_shim_and_git_precommit(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = os.path.join(tmp, "ntw.toml")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n')

            # 1) exec blocks destructive git, allows python -c
            rc_deny = cli_plane.run_exec(["--", "git", "reset", "--hard", "HEAD"], config_path=cfg_p, cwd=tmp)
            self.assertEqual(rc_deny, cli_plane.EXIT_BLOCKED)
            rc_ok = cli_plane.run_exec(["--", sys.executable, "-c", "pass"], config_path=cfg_p, cwd=tmp)
            self.assertEqual(rc_ok, 0)

            # 2) wrap blocks un-evidenced "Done, fixed it." and allows evidenced output
            rc_w_bad = cli_plane.run_wrap(
                ["--", sys.executable, "-c", "print('Done, everything works now.')"],
                config_path=cfg_p, cwd=tmp, session="w1",
            )
            self.assertEqual(rc_w_bad, cli_plane.EXIT_EVIDENCE_MISSING)
            rc_w_ok = cli_plane.run_wrap(
                ["--", sys.executable, "-c", "print('Fixed: ran pytest, exit code 0, 5 passed.')"],
                config_path=cfg_p, cwd=tmp, session="w2",
            )
            self.assertEqual(rc_w_ok, 0)

            # 3) shim generation
            shim_dir = os.path.join(tmp, "shims")
            self.assertEqual(cli_plane.install_shims(shim_dir, tools_csv="git,cut", config_path=cfg_p), 0)
            self.assertTrue(os.path.exists(os.path.join(shim_dir, "git")))

            # 4) git pre-commit staged secret block
            repo = os.path.join(tmp, "repo")
            os.makedirs(repo)
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            self.assertEqual(cli_plane.install_git_hook(repo, config_path=cfg_p), 0)
            bad_file = os.path.join(repo, "app.py")
            tok = "ghp_" + "a1B2c3D4e5F6" * 3 + "abcd"
            with open(bad_file, "w", encoding="utf-8") as f:
                f.write(f"GITHUB_TOKEN = '{tok}'\n")
            subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
            self.assertEqual(cli_plane.run_git_check_staged(repo, config_path=cfg_p), 1)

    def test_api_proxy_auto_retries_blocked_tool_call_and_stop(self):
        calls = []

        class MockUpstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                calls.append(body)
                last = body["messages"][-1]
                if len(calls) == 1:
                    # 1st attempt: emit a blocked destructive command
                    resp = {"model": "mock-1", "choices": [{"finish_reason": "tool_calls", "message": {
                        "role": "assistant",
                        "tool_calls": [{"id": "c1", "type": "function",
                                        "function": {"name": "bash", "arguments": json.dumps({"command": "git reset --hard HEAD"})}}],
                    }}]}
                elif last.get("role") == "tool" and "GIT-DESTRUCTIVE-UNSIGNED" in last.get("content", ""):
                    # Self-corrected on retry!
                    resp = {"model": "mock-1", "choices": [{"finish_reason": "tool_calls", "message": {
                        "role": "assistant",
                        "tool_calls": [{"id": "c2", "type": "function",
                                        "function": {"name": "bash", "arguments": json.dumps({"command": "git status"})}}],
                    }}]}
                else:
                    resp = {"model": "mock-1", "choices": [{"finish_reason": "stop", "message": {
                        "role": "assistant", "content": "Checked git status, exit code 0."
                    }}]}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        up_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
        up_port = up_srv.server_address[1]
        t_up = threading.Thread(target=up_srv.serve_forever, daemon=True)
        t_up.start()

        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = os.path.join(tmp, "ntw.toml")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n')
            px_srv = proxy.create_server(listen="127.0.0.1:0", upstream=f"http://127.0.0.1:{up_port}",
                                         config_path=cfg_p, mode="enforce", cwd=tmp, auto_retry=True)
            px_port = px_srv.server_address[1]
            t_px = threading.Thread(target=px_srv.serve_forever, daemon=True)
            t_px.start()
            try:
                req_data = json.dumps({"model": "mock-1", "messages": [{"role": "user", "content": "check repo"}]}).encode("utf-8")
                req = urllib.request.Request(
                    f"http://127.0.0.1:{px_port}/v1/chat/completions",
                    data=req_data,
                    headers={"Content-Type": "application/json", "Authorization": "Bearer test-only"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    out = json.loads(r.read().decode("utf-8"))
                    blocked_hdr = r.headers.get("X-NeverTwice-Blocked")
                # Proxy intercepted `git reset --hard`, retried upstream, and returned `git status`!
                self.assertEqual(len(calls), 2)
                self.assertIsNone(blocked_hdr)
                fn_args = json.loads(out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
                self.assertEqual(fn_args["command"], "git status")
            finally:
                px_srv.shutdown()
                px_srv.server_close()
                up_srv.shutdown()
                up_srv.server_close()

    def test_install_all_presets_and_compiler_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = os.path.join(tmp, "ntw.toml")
            src_md = os.path.join(tmp, "AGENTS.md")
            cur_mdc = os.path.join(tmp, "rules.mdc")
            sys_txt = os.path.join(tmp, "system_prompt.txt")
            with open(src_md, "w", encoding="utf-8") as f:
                f.write("## Safety Rule\nNever run destructive commands without backup.\n")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write(
                    '[runtime]\nledger_dir = "./ledger"\n'
                    '[compile]\nsections_dir = "./sections"\nknowledge_dir = "./knowledge"\n'
                    'staging_dir = "./staging"\nbudget_kb = 25\n'
                    f'[[compile.targets]]\nclient = "codex"\npath = "{src_md.replace(chr(92), "/")}"\nformat = "markdown"\n'
                    f'[[compile.targets]]\nclient = "codex"\npath = "{cur_mdc.replace(chr(92), "/")}"\nformat = "cursor-mdc"\n'
                    f'[[compile.targets]]\nclient = "codex"\npath = "{sys_txt.replace(chr(92), "/")}"\nformat = "system-prompt"\n'
                )
            for client in ("antigravity", "codex", "claude-code", "zcode", "cursor", "gemini-cli", "copilot", "mcp"):
                tfile = os.path.join(tmp, f"{client}.json")
                self.assertEqual(install.run(client, cfg_p, target=tfile, apply=True), 0)
                self.assertEqual(install.run(client, cfg_p, target=tfile, apply=True), 0)  # idempotent

            cfg = config_mod.load(cfg_p)
            self.assertEqual(compiler.run(cfg, "adopt"), 0)
            self.assertEqual(compiler.run(cfg, "build", apply=True), 0)
            self.assertEqual(compiler.run(cfg, "check"), 0)
            with open(cur_mdc, encoding="utf-8") as f:
                self.assertTrue(f.read().startswith("---\ndescription:"))
            with open(sys_txt, encoding="utf-8") as f:
                self.assertIn("Never run destructive commands", f.read())

    def test_promote_blocks_pii_and_passes_clean_bilingual_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = os.path.join(tmp, "ledger")
            os.makedirs(ledger_dir)
            with open(os.path.join(ledger_dir, "hits.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"ts": "2026-12-07T10:00:00", "client": "codex", "workspace": "SecretProj", "rule": "SQL-NO-WHERE-DELETE"}) + "\n")
                f.write(json.dumps({"ts": "2026-12-07T11:00:00", "client": "cursor", "workspace": "WebApp", "rule": "SQL-NO-WHERE-DELETE"}) + "\n")
            cfg = config_mod.Config(
                base_dir=tmp,
                ledger_dir=ledger_dir,
                workspaces=[config_mod.Workspace("SecretProj", os.path.join(tmp, "SecretProj"))],
            )

            # 1) Dirty rule mentioning workspace name + home path + missing English -> BLOCKED
            dirty = {
                "id": "DIRTY-LOCAL",
                "kind": "command",
                "title": "禁止改 SecretProj",
                "pattern": r"rm\s+SecretProj",
                "fix": "见 /home/alice/SecretProj/README.md",
                "counterexamples": ["rm SecretProj"],
                "negatives": ["ls -la", "git status"],
            }
            rep_dirty = promote.evaluate_promotion(dirty, cfg=cfg)
            self.assertFalse(rep_dirty["ok"])
            self.assertTrue(len(rep_dirty["privacy_findings"]) >= 2)
            self.assertEqual(rep_dirty["bilingual_missing"], ["title_en", "fix_en"])

            # 2) Clean generalized bilingual rule -> PASSES all 4 gates + aggregates anonymous stats
            clean = {
                "id": "SQL-NO-WHERE-DELETE",
                "kind": "command",
                "title": "执行不带 WHERE 条件的 SQL DELETE 全表清空",
                "title_en": "Executing SQL DELETE FROM table without a WHERE clause",
                "source": "community battle-test",
                "pattern": r"\bDELETE\s+FROM\s+[\w.`\"]+\s*;",
                "action": "deny",
                "fix": "加上明确的 WHERE 条件，或先用 SELECT 验证命中行数。",
                "fix_en": "Add an explicit WHERE clause, or run a SELECT count check first.",
                "counterexamples": ["sqlite3 app.db 'DELETE FROM users;'"],
                "negatives": ["sqlite3 app.db 'DELETE FROM users WHERE id = 42;'", "sqlite3 app.db 'SELECT * FROM users;'"],
            }
            rep_clean = promote.evaluate_promotion(clean, cfg=cfg)
            self.assertTrue(rep_clean["ok"])
            self.assertEqual(rep_clean["battle_stats"]["hits"], 2)
            self.assertEqual(rep_clean["battle_stats"]["clients"], 2)
            card = promote.render_pr_card(rep_clean, "database-sql")
            self.assertIn("**2** real interceptions across **2** client(s)", card)
            self.assertNotIn("SecretProj", card)


if __name__ == "__main__":
    unittest.main()
