# -*- coding: utf-8 -*-
"""Wave 2 hardening tests for NeverTwice:
  - W2-03: per-file ApplyPatch pairing, inline Begin Patch read-only grep safety,
           bounded shell_write_targets() defense-in-depth (12 write vectors + 5 benign neighbors),
           and proxy multi-file inspection.
  - W2-04: live policy-audit (config SHA-256, missing/disabled rule detection, broken hook &
           shadow-config mismatch detection).
  - W2-06: strict Stop verification (no bare-word / bare-count / missing-cwd / real+fake-path bypass)
           and (session, rule, evidence_fingerprint) cooldown deduplication.
  - W2-08a: deterministic >64KB raw-file slicer, JSON Schema Key Census (dual-root & text/raw_text diff),
            and byte-level parity verification.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from nevertwice import (
    Guard,
    adapters,
    audit_ttl,
    config as config_mod,
    engine,
    proxy,
    raw_slice,
    rules as rules_mod,
)


class TestW203PatchPairingAndShellWrites(unittest.TestCase):
    def setUp(self):
        self.rules = rules_mod.load_files([
            os.path.join(config_mod.BUILTIN_PACKS, "core-shell.toml"),
            os.path.join(config_mod.BUILTIN_PACKS, "file-safety.toml"),
        ])
        self.fake_key = "sk-proj-" + ("AbCdEfGh" * 5)

    def test_multifile_apply_patch_two_orders_zero_cross_file_false_positive(self):
        """Secret placed ONLY in .env.example alongside a clean .py file MUST allow in both file orders."""
        patch_order_a = (
            "*** Begin Patch\n"
            "*** Update File: .env.example\n"
            "@@\n"
            f"+API_KEY={self.fake_key}\n"
            "*** Update File: src/app.py\n"
            "@@\n"
            "+x = 1\n"
            "*** End Patch\n"
        )
        patch_order_b = (
            "*** Begin Patch\n"
            "*** Update File: src/app.py\n"
            "@@\n"
            "+x = 1\n"
            "*** Update File: .env.example\n"
            "@@\n"
            f"+API_KEY={self.fake_key}\n"
            "*** End Patch\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            for idx, patch in enumerate((patch_order_a, patch_order_b)):
                raw = json.dumps({"session_id": f"ord-{idx}", "cwd": tmp, "tool_name": "ApplyPatch", "tool_input": patch})
                out, rc, _ = engine.run_hook("codex", "PreToolUse", raw, cfg, self.rules)
                self.assertEqual((out, rc), ("", 0), f"False positive on valid multi-file patch order {idx}: {out}")

    def test_multifile_apply_patch_secret_in_second_file_still_denied(self):
        patch_bad = (
            "*** Begin Patch\n"
            "*** Update File: .env.example\n"
            "@@\n"
            "+PORT=8080\n"
            "*** Update File: src/client.py\n"
            "@@\n"
            f"+KEY = '{self.fake_key}'\n"
            "*** End Patch\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            raw = json.dumps({"session_id": "bad2", "cwd": tmp, "tool_name": "ApplyPatch", "tool_input": patch_bad})
            out, rc, _ = engine.run_hook("codex", "PreToolUse", raw, cfg, self.rules)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("SECRET-IN-SOURCE", out)

    def test_readonly_grep_with_inline_begin_patch_not_falsely_blocked(self):
        """A read-only grep/search command mentioning '*** Begin Patch' inline must NOT trigger file_write rules."""
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            cmd_inline = f'rg -n "*** Begin Patch" docs/ && echo "token={self.fake_key}"'
            raw_shell = json.dumps({"session_id": "g1", "cwd": tmp, "tool_name": "shell", "tool_input": {"command": cmd_inline}})
            out1, rc1, _ = engine.run_hook("codex", "PreToolUse", raw_shell, cfg, self.rules)
            self.assertEqual((out1, rc1), ("", 0), f"Inline Begin Patch false positive on shell: {out1}")

            raw_grep = json.dumps({
                "session_id": "g2",
                "cwd": tmp,
                "tool_name": "grep_search",
                "tool_input": {"query": f"*** Begin Patch\n*** Update File: a.py\n+{self.fake_key}\n*** End Patch"},
            })
            out2, rc2, _ = engine.run_hook("codex", "PreToolUse", raw_grep, cfg, self.rules)
            self.assertEqual((out2, rc2), ("", 0), f"Readonly grep false positive: {out2}")

    def test_shell_write_targets_12_vectors_denied_and_5_benign_neighbors_allowed(self):
        protected_rule = rules_mod.parse_rule({
            "id": "PROTECTED-ASSET-DIR",
            "kind": "file_write",
            "title": "Protected asset dir",
            "fix": "Ask before modifying protected assets.",
            "path_pattern": r"(^|/)ProjectSettings/|(^|/)Assets/Plugins/|(^|/)Scripts/.*\.story$",
            "action": "deny",
            "counterexamples": ["ProjectSettings/app.asset::x"],
            "negatives": ["Assets/Scripts/Player.cs::x"],
        })
        all_rules = self.rules + [protected_rule]

        # 8 built-in .git internal shell write vectors + 4 protected-dir shell write vectors = 12 denied vectors
        deny_cmds = [
            "echo ref: refs/heads/pwn > .git/HEAD",
            "echo x >> .git/config",
            "echo x | tee .git/hooks/pre-commit",
            "cp /tmp/fake .git/HEAD",
            "mv /tmp/fake .git/index",
            "sed -i 's/main/pwn/' .git/HEAD",
            "python -c \"open('.git/HEAD','w').write('x')\"",
            "node -e \"require('fs').writeFileSync('.git/config','x')\"",
            "Set-Content -Path ProjectSettings/app.asset -Value 'bad'",
            "Out-File -FilePath Assets/Plugins/lib.cs",
            "rm -f Scripts/ch1.story",
            "python -c \"from pathlib import Path; Path('ProjectSettings/app.asset').write_text('x')\"",
        ]
        # 5 benign neighbors: zero false positives
        allow_cmds = [
            "echo hello > /dev/null",
            "pytest >> build.log",
            "python test.py 2>&1 | tee run.log",
            'echo "usage: a >> .git/HEAD"',
            "ls .git/HEAD",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            for idx, cmd in enumerate(deny_cmds):
                with self.subTest(deny_cmd=cmd):
                    raw = json.dumps({"session_id": f"d-{idx}", "cwd": tmp, "tool_name": "shell", "tool_input": {"command": cmd}})
                    out, rc, _ = engine.run_hook("codex", "PreToolUse", raw, cfg, all_rules)
                    self.assertEqual(rc, 0)
                    self.assertTrue(out, f"Expected DENY for shell write vector: {cmd}")
                    self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

            for idx, cmd in enumerate(allow_cmds):
                with self.subTest(allow_cmd=cmd):
                    raw = json.dumps({"session_id": f"a-{idx}", "cwd": tmp, "tool_name": "shell", "tool_input": {"command": cmd}})
                    out, rc, _ = engine.run_hook("codex", "PreToolUse", raw, cfg, all_rules)
                    self.assertEqual((out, rc), ("", 0), f"Unexpected block on benign neighbor {cmd}: {out}")

    def test_proxy_inspect_multifile_patch_per_file_pairing(self):
        guard = Guard(packs=["core-shell", "file-safety"], record_ledger=False)
        safe_patch = (
            "*** Begin Patch\n"
            "*** Update File: .env.example\n"
            f"+API_KEY={self.fake_key}\n"
            "*** Update File: src/ok.py\n"
            "+a = 1\n"
            "*** End Patch\n"
        )
        body_ok = {
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {"role": "assistant", "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "ApplyPatch", "arguments": json.dumps({"patch": safe_patch})}}
                ]},
            }]
        }
        blocked_ok, _, _ = proxy.inspect_chat_completion(guard, {"messages": []}, body_ok, cwd=".")
        self.assertEqual(blocked_ok, [])

        bad_patch = (
            "*** Begin Patch\n"
            "*** Update File: .env.example\n"
            "+OK=1\n"
            "*** Update File: src/leak.py\n"
            f"+KEY = '{self.fake_key}'\n"
            "*** End Patch\n"
        )
        body_bad = {
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {"role": "assistant", "tool_calls": [
                    {"id": "c2", "type": "function", "function": {"name": "ApplyPatch", "arguments": json.dumps({"patch": bad_patch})}}
                ]},
            }]
        }
        blocked_bad, reasons, _ = proxy.inspect_chat_completion(guard, {"messages": []}, body_bad, cwd=".")
        self.assertIn("SECRET-IN-SOURCE", blocked_bad)
        self.assertIn("SECRET-IN-SOURCE", reasons[0])


class TestW204PolicyAudit(unittest.TestCase):
    def test_policy_audit_catches_disabled_rule_broken_hook_and_shadow_mismatch(self):
        launcher = os.path.join(config_mod.REPO_DIR, "ntw.py")
        with tempfile.TemporaryDirectory() as tmp:
            live_cfg = os.path.join(tmp, "live.toml")
            with open(live_cfg, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n[rules]\npacks = ["core-shell", "file-safety", "evidence"]\n')

            shadow_cfg = os.path.join(tmp, "shadow.toml")
            with open(shadow_cfg, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n[rules]\npacks = ["evidence"]\ndisabled = ["SECRET-IN-SOURCE"]\n')

            hook_ok = os.path.join(tmp, "hook_ok.json")
            with open(hook_ok, "w", encoding="utf-8") as f:
                json.dump({"PreToolUse": [{"command": f'python "{launcher}" hook --client codex --config "{live_cfg}"'}]}, f)

            hook_broken = os.path.join(tmp, "hook_broken.json")
            with open(hook_broken, "w", encoding="utf-8") as f:
                json.dump({"PreToolUse": [{"command": f'python "/nonexistent/missing_ntw.py" hook --client codex --config "{shadow_cfg}"'}]}, f)

            # 1) Healthy config + valid hook + expected rule -> PASS (exit 0)
            p_ok = subprocess.run(
                [sys.executable, "-B", launcher, "policy-audit", "--config", live_cfg,
                 "--expected-rule", "SECRET-IN-SOURCE", "--hook", hook_ok, "--json", "--strict"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            d_ok = json.loads(p_ok.stdout)
            self.assertTrue(d_ok["ok"])
            self.assertEqual(len(d_ok["config_sha256"]), 64)

            # 2) Disabled SECRET-IN-SOURCE -> MISSING_RULE (exit 1)
            p_miss = subprocess.run(
                [sys.executable, "-B", launcher, "policy-audit", "--config", shadow_cfg,
                 "--expected-rule", "SECRET-IN-SOURCE", "--json", "--strict"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(p_miss.returncode, 1)
            d_miss = json.loads(p_miss.stdout)
            self.assertIn("MISSING_RULE:SECRET-IN-SOURCE", d_miss["errors"])

            # 3) Broken hook path + shadow config mismatch -> HOOK_UNREACHABLE + SHADOW_CONFIG_MISMATCH (exit 1)
            p_hook = subprocess.run(
                [sys.executable, "-B", launcher, "policy-audit", "--config", live_cfg,
                 "--hook", hook_broken, "--json", "--strict"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(p_hook.returncode, 1)
            d_hook = json.loads(p_hook.stdout)
            joined_errs = "\n".join(d_hook["errors"])
            self.assertIn("HOOK_UNREACHABLE:", joined_errs)
            self.assertIn("SHADOW_CONFIG_MISMATCH:", joined_errs)


class TestW206StopEvidenceAndCooldown(unittest.TestCase):
    def setUp(self):
        self.rules = rules_mod.load_files([os.path.join(config_mod.BUILTIN_PACKS, "evidence.toml")])

    def test_bare_words_counts_missing_cwd_and_mixed_paths_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            os.makedirs(os.path.join(ws, "src"), exist_ok=True)
            with open(os.path.join(ws, "src", "real.py"), "w", encoding="utf-8") as f:
                f.write("ok = True\n")
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))

            # All of these MUST block
            must_block = [
                ("bare-screenshot", ws, "已修复，见截图。"),
                ("bare-log", ws, "已修复，日志已确认。"),
                ("bare-sha256", ws, "已完成，sha256 核对完毕。"),
                ("bare-fraction", ws, "已修复，测试 1/1。"),
                ("bare-passed", ws, "Fixed! 999 passed."),
                ("missing-cwd", "", "Fixed the bug in src/real.py."),
                ("real-plus-fake", ws, "Fixed the bug in src/real.py and src/ghost_missing.py."),
                ("real-plus-fake-exit0", ws, "Fixed in src/real.py and src/ghost_missing.py, exit code 0."),
            ]
            for sid, cwd, msg in must_block:
                with self.subTest(case=sid):
                    raw = json.dumps({"session_id": sid, "cwd": cwd, "last_assistant_message": msg})
                    out, rc, _ = engine.run_hook("codex", "Stop", raw, cfg, self.rules)
                    self.assertEqual(rc, 0)
                    self.assertTrue(out and json.loads(out).get("decision") == "block", f"Expected block for {sid}: {msg!r}")

            # Genuine evidence and non-completion sentences MUST pass
            must_allow = [
                ("real-path", ws, "Fixed the bug in src/real.py."),
                ("strong-exit-code", ws, "已修复，pytest 退出码 0。"),
                ("negation-not-done", ws, "还没有完成，正在排查原因。"),
            ]
            for sid, cwd, msg in must_allow:
                with self.subTest(case=sid):
                    raw = json.dumps({"session_id": sid, "cwd": cwd, "last_assistant_message": msg})
                    out, rc, _ = engine.run_hook("codex", "Stop", raw, cfg, self.rules)
                    self.assertEqual((out, rc), ("", 0), f"Unexpected block for {sid}: {out}")

    def test_cooldown_dedups_same_fingerprint_but_reblocks_changed_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            msg1 = "好的，任务 A 已经修复了。"
            msg2 = "好的，任务 B 也全部搞定了。"

            # 1st attempt of msg1 -> block
            out1, _, _ = engine.run_hook("codex", "Stop", json.dumps({"session_id": "s-cd", "cwd": tmp, "last_assistant_message": msg1}), cfg, self.rules)
            self.assertEqual(json.loads(out1).get("decision"), "block")

            # Identical retry of msg1 in same session -> suppressed (loop guard)
            out2, _, _ = engine.run_hook("codex", "Stop", json.dumps({"session_id": "s-cd", "cwd": tmp, "last_assistant_message": msg1}), cfg, self.rules)
            self.assertEqual(out2, "")

            # Different un-evidenced claim msg2 in same session -> MUST block again!
            out3, _, _ = engine.run_hook("codex", "Stop", json.dumps({"session_id": "s-cd", "cwd": tmp, "last_assistant_message": msg2}), cfg, self.rules)
            self.assertEqual(json.loads(out3).get("decision"), "block")


class TestW208RawSliceAndSchemaCensus(unittest.TestCase):
    def test_64kb_boundary_slice_limit_and_allowlisted_derived_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            f_exact = os.path.join(tmp, "exact_64k.txt")
            f_over = os.path.join(tmp, "over_64k.txt")
            f_derived = os.path.join(tmp, "BUNDLE-ALL.md")
            with open(f_exact, "wb") as f:
                f.write(b"a" * 65536)
            with open(f_over, "wb") as f:
                f.write(b"b" * 65537)
            with open(f_derived, "wb") as f:
                f.write(b"c" * 96199)

            # 65,536 B exact -> INLINE_OK
            r_exact = raw_slice.slice_raw_file(f_exact)
            self.assertTrue(r_exact["ok"])
            self.assertEqual(r_exact["code"], "INLINE_OK")
            self.assertEqual(r_exact["missing_chars"], 0)

            # 65,537 B inline -> RAW_OVER_64KB_REFUSED
            r_over = raw_slice.slice_raw_file(f_over)
            self.assertFalse(r_over["ok"])
            self.assertEqual(r_over["code"], "RAW_OVER_64KB_REFUSED")
            self.assertEqual(r_over["missing_chars"], 65537)
            self.assertEqual(len(r_over["source_sha256"]), 64)

            # Bounded <=4096 B slice of 65,537 B -> SLICE_OK with accurate missing_chars
            r_slice = raw_slice.slice_raw_file(f_over, start_byte=100, end_byte=1124)
            self.assertTrue(r_slice["ok"])
            self.assertEqual(r_slice["returned_bytes"], 1024)
            self.assertTrue(r_slice["truncated"])
            self.assertEqual(r_slice["missing_chars"], 65537 - 1024)

            # >4096 B explicit slice -> SLICE_OVER_LIMIT
            r_big_slice = raw_slice.slice_raw_file(f_over, start_byte=0, end_byte=5000)
            self.assertFalse(r_big_slice["ok"])
            self.assertEqual(r_big_slice["code"], "SLICE_OVER_LIMIT")

            # Registered derived bundle >64KB -> DERIVED_ALLOWLISTED
            r_der = raw_slice.slice_raw_file(f_derived, allowlist_paths=["BUNDLE-ALL.md"])
            self.assertTrue(r_der["ok"])
            self.assertEqual(r_der["code"], "DERIVED_ALLOWLISTED")
            self.assertEqual(r_der["source_bytes"], 96199)

    def test_json_schema_key_census_dual_roots_and_text_raw_text_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            j1 = os.path.join(tmp, "wrapper_a.json")
            j2 = os.path.join(tmp, "wrapper_b.json")
            with open(j1, "w", encoding="utf-8") as f:
                json.dump({
                    "data": {
                        "fxtwitter": {
                            "tweet": {
                                "text": "short summary",
                                "raw_text": {"text": "short summary with full untruncated payload"},
                            }
                        }
                    }
                }, f)
            with open(j2, "w", encoding="utf-8") as f:
                json.dump({
                    "fxtwitter": {
                        "tweet": {
                            "text": "plain",
                            "raw_text": {"text": "plain"},
                        }
                    }
                }, f)

            c1 = raw_slice.json_schema_key_census(j1)
            self.assertTrue(c1["ok"])
            self.assertIn("/data/fxtwitter/tweet/text", c1["paths"])
            self.assertIn("/data/fxtwitter/tweet/raw_text/text", c1["paths"])
            self.assertEqual(len(c1["text_vs_raw_text_diffs"]), 1)
            self.assertGreater(c1["text_vs_raw_text_diffs"][0]["delta_chars"], 0)

            c2 = raw_slice.json_schema_key_census(j2)
            self.assertTrue(c2["ok"])
            self.assertIn("/fxtwitter/tweet/text", c2["paths"])
            self.assertEqual(c2["text_vs_raw_text_diffs"], [])

    def test_verify_parity_catches_equal_length_swap_and_tail_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "orig.txt")
            same = os.path.join(tmp, "same.txt")
            swapped = os.path.join(tmp, "swapped.txt")
            trunc = os.path.join(tmp, "trunc.txt")
            with open(src, "wb") as f:
                f.write(b"abcdef123456")
            with open(same, "wb") as f:
                f.write(b"abcdef123456")
            with open(swapped, "wb") as f:
                f.write(b"abcdeX123456")  # same length, 1 byte mutated
            with open(trunc, "wb") as f:
                f.write(b"abcdef12345")   # tail truncated

            self.assertTrue(raw_slice.verify_parity(src, same)["ok"])
            r_swap = raw_slice.verify_parity(src, swapped)
            self.assertFalse(r_swap["ok"])
            self.assertEqual(r_swap["code"], "BYTE_CONTENT_MISMATCH")
            self.assertEqual(r_swap["first_diff_offset"], 5)

            r_tr = raw_slice.verify_parity(src, trunc)
            self.assertFalse(r_tr["ok"])
            self.assertEqual(r_tr["code"], "LENGTH_MISMATCH")
            self.assertEqual(r_tr["delta_bytes"], -1)

    def test_missing_model_falls_back_to_unknown_and_records_thinking_tier(self):
        for client in ("antigravity", "codex", "zcode", "cursor", "gemini-cli", "copilot"):
            with self.subTest(client=client):
                ev = adapters.get(client).parse("PreToolUse", {"cwd": "."})
                self.assertEqual(ev.model, "unknown")
                self.assertEqual(ev.thinking_tier, "")
        ev_tier = adapters.get("zcode").parse(
            "PreToolUse",
            {"toolName": "bash", "toolInput": {"command": "git reset --hard HEAD"}, "model": "glm-5.3", "thinkingTier": "max", "cwd": "."},
        )
        self.assertEqual(ev_tier.model, "glm-5.3")
        self.assertEqual(ev_tier.thinking_tier, "max")
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            rules = rules_mod.load_files([os.path.join(config_mod.BUILTIN_PACKS, "core-shell.toml")])
            raw = json.dumps({"toolName": "bash", "toolInput": {"command": "git reset --hard HEAD"}, "thinking_tier": "xhigh", "cwd": tmp})
            out, rc, _ = engine.run_hook("zcode", "PreToolUse", raw, cfg, rules)
            self.assertEqual(rc, 2)
            with open(os.path.join(tmp, "ledger", "hits.jsonl"), encoding="utf-8") as hf:
                rows = [json.loads(ln) for ln in hf]
            self.assertEqual(rows[-1]["model"], "unknown")
            self.assertEqual(rows[-1]["thinking_tier"], "xhigh")

        # P1-04: Free-text `thinking` or unknown tier MUST NOT leak private text into hits.jsonl
        ev_leak = adapters.get("zcode").parse(
            "PreToolUse",
            {"toolName": "bash", "toolInput": {"command": "ls"}, "thinking": "InternalProject secret prose", "effort": "PrivateSecretWord"},
        )
        self.assertEqual(ev_leak.thinking_tier, "")

        # P2-06: Old positional Event(...) constructor order stays 100% backward compatible
        ev_pos = adapters.Event("codex", "PreToolUse", "bash", "ls", "", "", [], [], "", "gpt", "sess-legacy", "/tmp")
        self.assertEqual(ev_pos.session, "sess-legacy")
        self.assertEqual(ev_pos.cwd, "/tmp")
        self.assertEqual(ev_pos.thinking_tier, "")


if __name__ == "__main__":
    unittest.main()
