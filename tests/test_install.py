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


if __name__ == "__main__":
    unittest.main()
