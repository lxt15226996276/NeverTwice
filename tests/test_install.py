# -*- coding: utf-8 -*-
import contextlib
import copy
import glob
import io
import json
import os
import tempfile
import unittest

from nevertwice import install


class TestInstall(unittest.TestCase):
    def test_merge_idempotent_across_all_clients(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "nevertwice.toml")
            for client in ("codex", "claude-code", "zcode", "antigravity"):
                with self.subTest(client=client):
                    snip = install.snippet(client, cfg_path)
                    if client == "antigravity":
                        doc = {
                            "user_group": {
                                "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "echo user"}]}]
                            }
                        }
                    elif client == "zcode":
                        doc = {
                            "theme": "dark",
                            "hooks": {
                                "enabled": True,
                                "events": {
                                    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user"}]}],
                                    "Stop": [],
                                },
                            },
                        }
                    else:
                        doc = {
                            "model": "default",
                            "hooks": {
                                "PreToolUse": [{"hooks": [{"type": "command", "command": "echo user"}]}],
                            },
                        }

                    first = install.merge(client, doc, copy.deepcopy(snip))
                    snapshot = copy.deepcopy(first)
                    second = install.merge(client, first, copy.deepcopy(snip))
                    self.assertEqual(second, snapshot)

                    # Existing user hooks and fields are preserved.
                    serialized = json.dumps(second, ensure_ascii=False)
                    self.assertIn("echo user", serialized)
                    self.assertEqual(serialized.count(install.MARK), 2)

    def test_run_apply_idempotent_and_preserves_bom_crlf(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "nevertwice.toml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write("[runtime]\nledger_dir = './ledger'\n")

            for client, filename in (
                ("codex", "codex-hooks.json"),
                ("claude-code", "claude-settings.json"),
                ("zcode", "zcode-config.json"),
                ("antigravity", "ag-hooks.json"),
            ):
                with self.subTest(client=client):
                    target = os.path.join(tmp, filename)
                    seed = {"custom": {"keep": True}}
                    raw_seed = ("\ufeff" + json.dumps(seed, indent=2).replace("\n", "\r\n")).encode("utf-8")
                    with open(target, "wb") as f:
                        f.write(raw_seed)

                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc1 = install.run(client, cfg_path, target=target, apply=True)
                    self.assertEqual(rc1, 0)
                    with open(target, "rb") as f:
                        raw1 = f.read()
                    self.assertTrue(raw1.startswith(b"\xef\xbb\xbf"))
                    self.assertIn(b"\r\n", raw1)
                    doc1 = json.loads(raw1.decode("utf-8-sig"))

                    with contextlib.redirect_stdout(buf):
                        rc2 = install.run(client, cfg_path, target=target, apply=True)
                    self.assertEqual(rc2, 0)
                    with open(target, "rb") as f:
                        raw2 = f.read()
                    doc2 = json.loads(raw2.decode("utf-8-sig"))

                    self.assertEqual(doc2, doc1)
                    self.assertEqual(doc2["custom"], {"keep": True})
                    self.assertEqual(json.dumps(doc2).count(install.MARK), 2)
                    baks = glob.glob(f"{target}.bak-nevertwice-*")
                    self.assertGreaterEqual(len(baks), 1)

    def test_reconfigure_replaces_old_config_path_across_all_clients(self):
        for client in ("codex", "claude-code", "zcode", "copilot", "cursor", "gemini-cli", "antigravity", "mcp"):
            with self.subTest(client=client):
                doc = {}
                if client == "codex":
                    doc = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "echo keep-third-party"}]}]}}
                d1 = install.merge(client, doc, install.snippet(client, "first.toml"))
                d2 = install.merge(client, d1, install.snippet(client, "second.toml"))
                raw = json.dumps(d2, ensure_ascii=False)
                self.assertNotIn("first.toml", raw)
                self.assertIn("second.toml", raw)
                if client == "codex":
                    self.assertIn("keep-third-party", raw)

    def test_cogrouped_third_party_hook_preserved_and_bytecode_flag_emitted(self):
        snip = install.snippet("zcode", "ntw.toml")
        self.assertEqual(snip["PreToolUse"][0]["matcher"], ".*")
        self.assertIn(" -B ", snip["PreToolUse"][0]["hooks"][0]["command"])

        cogrouped = {
            "hooks": {
                "PreToolUse": [
                    {
                        "hooks": [
                            {"type": "command", "command": "echo co-grouped-sibling"},
                            {"type": "command", "command": "python ntw.py hook --client codex --event PreToolUse --config old.toml"},
                        ]
                    }
                ]
            }
        }
        merged = install.merge("codex", cogrouped, install.snippet("codex", "new.toml"))
        dumped = json.dumps(merged, ensure_ascii=False)
        self.assertIn("co-grouped-sibling", dumped)
        self.assertNotIn("old.toml", dumped)
        self.assertIn("new.toml", dumped)
        self.assertEqual(dumped.count(install.MARK), 2)

    def test_uninstall_strips_only_managed_hooks_and_preserves_third_party_bom_crlf(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "ntw.toml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n')
            for client, seed in (
                ("codex", {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "echo keep-third-party"}]}]}}),
                ("zcode", {"theme": "dark", "hooks": {"enabled": True, "events": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-zcode"}]}]}}}),
                ("antigravity", {"user_group": {"PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "echo keep-ag"}]}]}}),
                ("mcp", {"mcpServers": {"other_mcp": {"command": "node", "args": ["other.js"]}}}),
            ):
                with self.subTest(client=client):
                    target = os.path.join(tmp, f"{client}.json")
                    raw_seed = ("\ufeff" + json.dumps(seed, indent=2).replace("\n", "\r\n")).encode("utf-8")
                    with open(target, "wb") as f:
                        f.write(raw_seed)
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(install.run(client, cfg_path, target=target, apply=True), 0)
                    # Dry-run uninstall must not modify disk
                    with open(target, "rb") as bf:
                        before_bytes = bf.read()
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(install.uninstall(client, target, apply=False), 0)
                    with open(target, "rb") as bf2:
                        self.assertEqual(bf2.read(), before_bytes)
                    # Apply uninstall removes all NeverTwice entries while keeping third-party + BOM + CRLF
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(install.uninstall(client, target, apply=True), 0)
                    with open(target, "rb") as af:
                        after_bytes = af.read()
                    self.assertTrue(after_bytes.startswith(b"\xef\xbb\xbf"))
                    self.assertIn(b"\r\n", after_bytes)
                    after_txt = after_bytes.decode("utf-8-sig")
                    self.assertNotIn(install.MARK, after_txt)
                    self.assertNotIn('"nevertwice"', after_txt)
                    if client == "mcp":
                        self.assertIn("other_mcp", after_txt)
                    else:
                        self.assertIn("echo keep-", after_txt)

    def test_uninstall_does_not_delete_unowned_lookalike_hooks_and_cli_dry_run(self):
        # P1-03: Third-party commands with lookalike launcher substrings MUST NOT be removed
        doc_codex = {
            "hooks": {
                "PreToolUse": [
                    {"hooks": [
                        {"type": "command", "command": "other-tool hook --client custom --config x.toml"},
                        {"type": "command", "command": "python printw.py hook --client custom --config x.toml"},
                        {"type": "command", "command": "python /tools/my_ntw.py hook --client custom --config x.toml"},
                    ]}
                ]
            }
        }
        out_codex = install.unmerge("codex", copy.deepcopy(doc_codex))
        out_codex_s = json.dumps(out_codex)
        self.assertIn("other-tool hook --client custom", out_codex_s)
        self.assertIn("printw.py hook --client custom", out_codex_s)
        self.assertIn("my_ntw.py hook --client custom", out_codex_s)

        # Antigravity group containing a third-party hook inside "nevertwice" preserves the third-party hook
        doc_ag = {
            "nevertwice": {
                "PreToolUse": [
                    {"matcher": "run_command", "hooks": [
                        {"type": "command", "command": "echo keep-third-party-inside-group"},
                        {"type": "command", "command": "python -B /path/ntw.py hook --client antigravity --event PreToolUse --config a.toml"},
                    ]}
                ]
            }
        }
        out_ag = install.unmerge("antigravity", copy.deepcopy(doc_ag))
        self.assertIn("keep-third-party-inside-group", json.dumps(out_ag))
        self.assertNotIn("ntw.py", json.dumps(out_ag))

        # Unowned MCP entries named "nevertwice" with lookalike scripts/launchers are preserved
        for fake_mcp in (
            {"command": "node", "args": ["unrelated-server.js"]},
            {"command": "node", "args": ["nevertwice-mcp-bridge.js"]},
            {"command": "python", "args": ["/tools/my_ntw.py", "mcp", "--config", "a.toml"]},
        ):
            doc_mcp = {"mcpServers": {"nevertwice": fake_mcp}}
            out_mcp = install.unmerge("mcp", copy.deepcopy(doc_mcp))
            self.assertIn("nevertwice", out_mcp["mcpServers"], fake_mcp)

        # Genuine NeverTwice MCP entries (script or -m module) ARE removed
        for real_mcp in (
            {"command": "python", "args": ["-B", "/opt/NeverTwice/ntw.py", "mcp", "--config", "a.toml"]},
            {"command": "python3", "args": ["-B", "-m", "nevertwice", "mcp", "--config", "a.toml"]},
            {"command": "/usr/local/bin/nevertwice", "args": ["mcp", "--config", "a.toml"]},
        ):
            doc_mcp_real = {"mcpServers": {"nevertwice": real_mcp}}
            out_mcp_real = install.unmerge("mcp", copy.deepcopy(doc_mcp_real))
            self.assertNotIn("nevertwice", out_mcp_real["mcpServers"], real_mcp)

        # P2-03: CLI `ntw uninstall --dry-run` works cleanly without modifying target
        import subprocess, sys
        from nevertwice import config as config_mod
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "hooks.json")
            with open(target, "w", encoding="utf-8") as f:
                json.dump(doc_codex, f)
            p = subprocess.run(
                [sys.executable, "-B", os.path.join(config_mod.REPO_DIR, "ntw.py"),
                 "uninstall", "--client", "codex", "--target", target, "--dry-run"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            self.assertIn("other-tool hook --client custom", p.stdout)


if __name__ == "__main__":
    unittest.main()
