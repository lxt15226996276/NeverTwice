# -*- coding: utf-8 -*-
"""Regression tests for grounded evidence path parsing, file:/// URIs, CJK punctuation,
prefix-truncation resistance, closed-set diagnostic codes, and read-only report triage."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

from nevertwice import config as config_mod, engine, report as report_mod, rules as rules_mod


def _to_file_uri(abs_path):
    p = abs_path.replace("\\", "/")
    if not p.startswith("/"):
        return f"file:///{p}"
    return f"file://{p}"


class TestEvidencePathParsingAndDiagCodes(unittest.TestCase):
    def setUp(self):
        self.rules = rules_mod.load_files([os.path.join(config_mod.BUILTIN_PACKS, "evidence.toml")])
        self.stop_rule = self.rules[0]

    def test_file_uri_and_cjk_punctuation_real_paths_allowed_while_fake_and_truncated_paths_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            a_path = os.path.join(tmp, "alpha.md")
            b_path = os.path.join(tmp, "beta.md")
            paren_path = os.path.join(tmp, "name(1).md")
            ghost_path = os.path.join(tmp, "does_not_exist_999.md")
            os.makedirs(os.path.join(tmp, "tests"), exist_ok=True)
            with open(a_path, "w", encoding="utf-8") as f:
                f.write("# alpha\n")
            with open(b_path, "w", encoding="utf-8") as f:
                f.write("# beta\n")
            with open(paren_path, "w", encoding="utf-8") as f:
                f.write("# paren\n")
            with open(os.path.join(tmp, "tests", "test_real.py"), "w", encoding="utf-8") as f:
                f.write("ok = True\n")

            a_uri = _to_file_uri(a_path)
            b_uri = _to_file_uri(b_path)
            paren_uri = _to_file_uri(paren_path)
            ghost_uri = _to_file_uri(ghost_path)
            a_fwd = a_path.replace("\\", "/")
            b_fwd = b_path.replace("\\", "/")
            ghost_fwd = ghost_path.replace("\\", "/")
            encoded_space_fake_uri = a_uri + "%20copy"
            encoded_paren_fake_uri = _to_file_uri(os.path.join(tmp, "tests")) + "/%28ghost%29.md"
            bare_paren_fake = a_fwd + "(ghost).md"

            # Positive cases: real paths via file:/// URI, balanced parens in filename, wrapped parens, CJK punctuation MUST pass
            allowed = [
                ("single-file-uri", f"已修复，见 [文档]({a_uri})，退出码 0。"),
                ("file-uri-with-line-range", f"已修复，见 [文档]({a_uri}#L1-L2)，退出码 0。"),
                ("dual-file-uri-cjk-comma", f"已完成：[文档一]({a_uri})、[文档二]({b_uri})（exit=0）。"),
                ("balanced-paren-filename-md-link", f"已修复，见 [报告]({paren_uri})，exit=0。"),
                ("wrapped-relative-parens", "Fixed in (tests/test_real.py) exit=0."),
                ("bare-path-cjk-parens", f"已完成，产物见 {a_fwd}（说明）与 {b_fwd}，exit=0。"),
                ("bare-path-close-paren-cjk", f"已修复（见 {a_fwd}）并验证 {b_fwd}，退出码 0。"),
                ("bare-path-unmatched-close-paren", f"已修复，见 {a_fwd})（说明：exit=0）。"),
            ]
            for label, msg in allowed:
                with self.subTest(allow=label):
                    matched, code = self.stop_rule.diagnose_stop(msg, cwd=tmp)
                    self.assertFalse(matched, f"False positive on {label}: extracted={rules_mod.extract_cited_paths(msg)!r}")
                    self.assertEqual(code, "")

            # Negative cases: fake URIs, encoded space/paren, relative MD fake, bare right-paren suffix, URI paren suffix MUST block
            blocked = [
                ("fake-file-uri", f"已修复，见 [伪造]({ghost_uri})，退出码 0。"),
                ("fake-path-cjk-parens", f"已完成，见 {ghost_fwd}（说明），exit=0。"),
                ("real-plus-fake-dual-uri", f"已完成：[真]({a_uri})、[假]({ghost_uri})，退出码 0。"),
                ("encoded-space-prefix-bypass", f"已修复，见 [甲]({encoded_space_fake_uri})。"),
                ("encoded-paren-dir-bypass", f"已修复，见 [甲]({encoded_paren_fake_uri})。"),
                ("real-plus-encoded-fake-dual", f"已完成：[真]({a_uri})、[假]({encoded_space_fake_uri})，退出码 0。"),
                ("relative-md-real-plus-encoded-fake", "已修复，见 [真](alpha.md)、[假](alpha.md%20copy)。"),
                ("bare-relative-encoded-space", "已修复，见 alpha.md%20copy，exit=0。"),
                ("bare-relative-encoded-paren", "已修复，见 tests/%28ghost%29.md，exit=0。"),
                ("bare-relative-right-paren-suffix", "已修复，见 alpha.md)ghost，exit=0。"),
                ("uri-right-paren-suffix", f"已修复，见 {a_uri})ghost，exit=0。"),
                ("uri-paren-ghost-suffix", f"已修复，见 {a_uri}(ghost)，exit=0。"),
                ("uri-dir-paren-ghost", f"已修复，见 {_to_file_uri(os.path.join(tmp, 'tests'))}/(ghost)，exit=0。"),
                ("bare-paren-suffix-bypass", f"已完成，见 {bare_paren_fake}，exit=0。"),
                ("no-evidence-at-all", "好的，全部已经修复完成了。"),
            ]
            for label, msg in blocked:
                with self.subTest(block=label):
                    matched, code = self.stop_rule.diagnose_stop(msg, cwd=tmp)
                    self.assertTrue(matched, f"Failed to block {label}: extracted={rules_mod.extract_cited_paths(msg)!r}")
                    self.assertIn(code, rules_mod.VALID_DIAG_CODES)
                    self.assertNotEqual(code, "")

            # Explicit regression for the `file:` -> `e:///` phantom-drive bug on Windows URIs
            extracted = rules_mod.extract_cited_paths("[a](file:///D:/real/a.md)、[b](file:///D:/real/b.md)（说明）")
            self.assertEqual(extracted, ["D:/real/a.md", "D:/real/b.md"])
            self.assertFalse(any(p.lower().startswith("e:") for p in extracted))

    def test_ledger_records_closed_set_diag_code_with_zero_raw_text_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"))
            sensitive_marker = "SENSITIVE_PRIVATE_MARKER_9876543210"
            msg = f"已修复，见 missing_ghost.py，marker={sensitive_marker}，exit=0。"
            raw = json.dumps({"session_id": "s-diag-1", "cwd": tmp, "last_assistant_message": msg})
            out, rc, _ = engine.run_hook("codex", "Stop", raw, cfg, self.rules)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out).get("decision"), "block")

            hits_path = os.path.join(cfg.ledger_dir, "hits.jsonl")
            with open(hits_path, encoding="utf-8") as f:
                content = f.read()
            self.assertNotIn(sensitive_marker, content)
            self.assertNotIn("missing_ghost.py", content)
            row = json.loads(content.strip().splitlines()[-1])
            self.assertEqual(row["diag_code"], rules_mod.DIAG_MISSING_CITED_PATH)

            # End-to-end run_hook: arbitrary non-keyword session/model markers & opaque tokens must NEVER leak
            non_kw_sess = "SENSITIVE_PRIVATE_MARKER_9876543210"
            hex_model = "0123456789abcdef0123456789abcdef"
            low_alnum_model = "g7k9m2p4q8r3t5v6w1x0z2ab"
            alpha_model = "aBcDeFgHiJkLmNoPqRsTuVwX"
            marker_model = "SYNTHETIC_PRIVATE_MARKER_9876"

            # Pre-seed a legacy plaintext cooldown entry in stop-state.json to verify migration + zero plaintext on rewrite
            ledger = engine.Ledger(cfg.ledger_dir)
            os.makedirs(cfg.ledger_dir, exist_ok=True)
            legacy_sess = "LEGACY_PLAINTEXT_SESS_777"
            legacy_colon_sess = "desktop::SECRET_SESSION_COLON_888"
            legacy_msg = "已修复，见 legacy_ghost.py，exit=0。"
            legacy_fp = engine.stop_evidence_fingerprint(legacy_msg)
            stop_state_path = os.path.join(cfg.ledger_dir, "stop-state.json")
            with open(stop_state_path, "w", encoding="utf-8") as f:
                json.dump({
                    f"{legacy_sess}::{self.stop_rule.id}::{legacy_fp}": 9999999999.0,
                    f"{legacy_colon_sess}::{self.stop_rule.id}::{legacy_fp}": 9999999999.0,
                    f"{legacy_colon_sess}::{legacy_fp}": 9999999999.0,
                }, f)
            # Legacy plaintext cooldown keys (both 3-part and 2-part with `::` inside session) MUST be recognized on read
            self.assertTrue(ledger.stop_recently_blocked(legacy_sess, rule_id=self.stop_rule.id, fingerprint=legacy_fp))
            self.assertTrue(ledger.stop_recently_blocked(legacy_colon_sess, rule_id=self.stop_rule.id, fingerprint=legacy_fp))
            self.assertTrue(ledger.stop_recently_blocked(legacy_colon_sess, rule_id="", fingerprint=legacy_fp))

            for idx, (s_val, m_val) in enumerate((
                (non_kw_sess, hex_model),
                ("s-op-1", low_alnum_model),
                ("s-op-2", alpha_model),
            )):
                raw_e2e = json.dumps({
                    "session_id": s_val,
                    "model": m_val,
                    "cwd": tmp,
                    "last_assistant_message": f"已修复，见 ghost_e2e_{idx}.py，exit=0。",
                })
                out_e2e, rc_e2e, _ = engine.run_hook("codex", "Stop", raw_e2e, cfg, self.rules)
                self.assertEqual(rc_e2e, 0)
                self.assertEqual(json.loads(out_e2e).get("decision"), "block")

            ev = engine.adapters.Event(
                "codex", "Stop", final_text=sensitive_marker,
                session="SECRET_SESSION_ABC_123", model=marker_model,
            )
            ledger.record(ev, self.stop_rule, "block", "other", diag_code=f"RAW:{sensitive_marker}")

            # Verify standard model slugs remain readable while opaque/secret markers are redacted
            for real_slug in ("gpt-6.3-astra", "gemini-4-neon-xhigh", "deepseek-account/deepseek-flash", "account:bigmodel-individual-coding-plan/GLM-5.4"):
                self.assertEqual(engine.sanitize_meta_field(real_slug), real_slug)

            with open(hits_path, encoding="utf-8") as f:
                hits_txt = f.read()
            with open(stop_state_path, encoding="utf-8") as f:
                stop_txt = f.read()
            rep_txt = json.dumps(report_mod.build_report(cfg, days=7), ensure_ascii=False)

            for leaked in (sensitive_marker, non_kw_sess, legacy_sess, legacy_colon_sess, "SECRET_SESSION_COLON_888", hex_model, low_alnum_model, alpha_model, marker_model, "SECRET_SESSION_ABC_123"):
                self.assertNotIn(leaked, hits_txt)
                self.assertNotIn(leaked, stop_txt)
                self.assertNotIn(leaked, rep_txt)

            row2 = json.loads(hits_txt.strip().splitlines()[-1])
            self.assertEqual(row2["diag_code"], "UNKNOWN")
            self.assertTrue(row2["session"].startswith("s_"))
            self.assertTrue(row2["model"].startswith("redacted_"))


class TestReportJsonTriageAndErrorsLog(unittest.TestCase):
    def test_three_identical_warns_never_recommend_promote_to_deny(self):
        with tempfile.TemporaryDirectory() as tmp:
            ldir = os.path.join(tmp, "ledger")
            os.makedirs(ldir, exist_ok=True)
            now = datetime.datetime(2026, 12, 22, 12, 0, 0)
            with open(os.path.join(ldir, "hits.jsonl"), "w", encoding="utf-8") as f:
                for i in range(3):
                    f.write(json.dumps({
                        "ts": (now - datetime.timedelta(minutes=i)).isoformat(timespec="seconds"),
                        "client": "antigravity", "event": "PreToolUse", "model": "m",
                        "workspace": "other", "rule": "DEMO-WARN", "action": "warn",
                        "session": "s1", "sample_sha1": "aaaaaaaaaaaa", "sample_len": 40,
                    }) + "\n")
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=ldir)
            rep = report_mod.build_report(cfg, days=7, now=now)
            self.assertEqual(rep["denominator"], "unobserved")
            self.assertEqual(rep["triage_signals"], [])
            md = report_mod.render_markdown(rep)
            self.assertNotIn("PROMOTE?", md)
            self.assertNotIn('action = "deny"', md)

    def test_mixed_action_buckets_never_suppress_warn_cluster_or_fabricate_carry_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            ldir = os.path.join(tmp, "ledger")
            os.makedirs(ldir, exist_ok=True)
            now = datetime.datetime(2026, 12, 22, 12, 0, 0)
            with open(os.path.join(ldir, "hits.jsonl"), "w", encoding="utf-8") as f:
                # 20 warn hits across 5 sessions (including 10 in s0) + 1 trailing deny + 1 tampered diag_code + 1 future row
                for i in range(10):
                    f.write(json.dumps({
                        "ts": (now - datetime.timedelta(minutes=30 + i)).isoformat(timespec="seconds"),
                        "client": "antigravity", "event": "PreToolUse", "model": "m",
                        "workspace": "other", "rule": "MIXED-RULE", "action": "warn",
                        "session": "s0", "sample_sha1": f"{i:012x}", "sample_len": 40,
                        "diag_code": "LEAKED_SECRET_DIAG_TEXT",
                    }) + "\n")
                for i in range(10):
                    f.write(json.dumps({
                        "ts": (now - datetime.timedelta(minutes=10 + i)).isoformat(timespec="seconds"),
                        "client": "antigravity", "event": "PreToolUse", "model": "m",
                        "workspace": "other", "rule": "MIXED-RULE", "action": "warn",
                        "session": f"s{(i % 4) + 1}", "sample_sha1": f"{100 + i:012x}", "sample_len": 40,
                    }) + "\n")
                f.write(json.dumps({
                    "ts": (now - datetime.timedelta(minutes=1)).isoformat(timespec="seconds"),
                    "client": "antigravity", "event": "PreToolUse", "model": "m",
                    "workspace": "other", "rule": "MIXED-RULE", "action": "deny",
                    "session": "s0", "sample_sha1": "ffffffffffff", "sample_len": 40,
                }) + "\n")
                # Future-dated row must be ignored
                f.write(json.dumps({
                    "ts": (now + datetime.timedelta(days=2)).isoformat(timespec="seconds"),
                    "client": "antigravity", "event": "PreToolUse", "model": "m",
                    "workspace": "other", "rule": "FUTURE-RULE", "action": "deny",
                    "session": "sf", "sample_sha1": "eeeeeeeeeeee", "sample_len": 40,
                }) + "\n")

            cfg = config_mod.Config(base_dir=tmp, ledger_dir=ldir)
            rep = report_mod.build_report(cfg, days=7, now=now)
            self.assertEqual(rep["total_hits"], 21)
            kinds = {s["kind"] for s in rep["triage_signals"]}
            # Trailing deny must NOT suppress WARN_CLUSTER and 20 warn + 1 deny must NOT fabricate CARRY_GAP
            self.assertEqual(kinds, {"WARN_CLUSTER"})
            # Historical arbitrary diag_code must be sanitized to UNKNOWN (zero raw leak)
            dumped = json.dumps(rep, ensure_ascii=False)
            self.assertNotIn("LEAKED_SECRET_DIAG_TEXT", dumped)
            self.assertEqual(rep["by_diag_code"], {"UNKNOWN": 21})

    def test_report_json_detects_warn_cluster_carry_gap_and_hook_timeout_and_strict_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            ldir = os.path.join(tmp, "ledger")
            os.makedirs(ldir, exist_ok=True)
            # Use dynamic current time so CI remains green across all future dates (no 30-day expiry bomb)
            now = datetime.datetime.now().replace(microsecond=0)
            with open(os.path.join(ldir, "hits.jsonl"), "w", encoding="utf-8") as f:
                for i in range(12):
                    f.write(json.dumps({
                        "ts": (now - datetime.timedelta(minutes=i + 1)).isoformat(timespec="seconds"),
                        "client": "antigravity", "event": "PreToolUse", "model": "m",
                        "workspace": "other", "rule": "UNITY-WARN", "action": "warn",
                        "session": "s-burst", "sample_sha1": f"{i:012x}", "sample_len": 50,
                    }) + "\n")
                for i in range(20):
                    f.write(json.dumps({
                        "ts": (now - datetime.timedelta(hours=i + 1)).isoformat(timespec="seconds"),
                        "client": "zcode", "event": "PreToolUse", "model": "zcode",
                        "workspace": "other", "rule": "SHELL-BYTE", "action": "deny",
                        "session": f"s-zc-{i % 5}", "sample_sha1": f"{i:012x}", "sample_len": 40,
                        "diag_code": "command_match",
                    }) + "\n")
            # Include tz-aware ISO timestamp in errors.log to verify no TypeError
            tz_now = datetime.datetime.now().astimezone() - datetime.timedelta(minutes=5)
            with open(os.path.join(ldir, "errors.log"), "w", encoding="utf-8") as f:
                f.write(f"{tz_now.isoformat(timespec='seconds')} TIMEOUT_FAIL_OPEN client=antigravity event=PreToolUse budget_ms=500 elapsed_ms=518.27\n")

            cfg_path = os.path.join(tmp, "nevertwice.toml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\n[rules]\npacks = ["core-shell"]\n')

            launcher = os.path.join(config_mod.REPO_DIR, "ntw.py")
            p = subprocess.run(
                [sys.executable, "-B", launcher, "report", "--config", cfg_path, "--days", "30", "--json", "--strict"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(p.returncode, 1, p.stderr + p.stdout)
            data = json.loads(p.stdout)
            kinds = {s["kind"] for s in data["triage_signals"]}
            self.assertEqual(kinds, {"WARN_CLUSTER", "CARRY_GAP", "HOOK_TIMEOUT"})
            for sig in data["triage_signals"]:
                self.assertEqual(sig["label"], "unlabelled")
                self.assertEqual(sig["auto_action"], "none")
            self.assertEqual(data["hook_errors"]["timeout_fail_open"], 1)

    def test_bare_file_extension_tokens_do_not_false_positive_missing_path(self):
        rule = rules_mod.load_files([os.path.join(config_mod.BUILTIN_PACKS, "evidence.toml")])[0]
        with tempfile.TemporaryDirectory() as tmp:
            scripts_dir = os.path.join(tmp, "scripts")
            os.makedirs(scripts_dir, exist_ok=True)
            real_mjs = os.path.join(scripts_dir, "guard.mjs")
            with open(real_mjs, "w", encoding="utf-8") as f:
                f.write("export const ok = true;\n")

            # Discussing bare extensions like `.unity` and `.json` alongside a real `.mjs` artifact must NOT block
            msg_ok = (
                f"已完成脚本升级，见 [guard.mjs](file:///{real_mjs.replace(os.sep, '/')})，"
                "支持检查 `.unity` 场景与 `.json` 配置（exit=0）。"
            )
            matched, diag = rule.diagnose_stop(msg_ok, cwd=tmp)
            self.assertFalse(matched, f"unexpected block diag={diag}")

            # Citing an actual nonexistent filename `ghost.unity` alongside a real `.mjs` MUST still block
            msg_bad = (
                f"已完成脚本升级，见 [guard.mjs](file:///{real_mjs.replace(os.sep, '/')}) 与 scenes/ghost.unity（exit=0）。"
            )
            matched_bad, diag_bad = rule.diagnose_stop(msg_bad, cwd=tmp)
            self.assertTrue(matched_bad)
            self.assertEqual(diag_bad, rules_mod.DIAG_MISSING_CITED_PATH)


if __name__ == "__main__":
    unittest.main()
