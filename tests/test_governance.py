# -*- coding: utf-8 -*-
"""Unit & CLI tests for rule genealogy / TTL audit (#64) and <=500ms hook timeout / SAFE_MODE (#76)."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

from nevertwice import audit_ttl, config as config_mod, engine, rules as rules_mod, selftest


def _sample_rule(**overrides):
    d = {
        "id": "GOV-TEST-1",
        "kind": "command",
        "title": "Block bad cmd",
        "fix": "Use safe cmd",
        "pattern": r"\bbad-cmd\b",
        "born_from_case": "CASE-GOV-01",
        "target_weakness": "shell-misuse",
        "review_ttl_days": 90,
        "last_reviewed": "2026-01-01",
        "counterexamples": ["bad-cmd --now"],
        "negatives": ["good-cmd --now"],
    }
    d.update(overrides)
    return d


class TestRuleGenealogyAndTtlAudit(unittest.TestCase):
    def test_invalid_ttl_or_date_raises_rule_error(self):
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_sample_rule(review_ttl_days=-1))
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_sample_rule(review_ttl_days=True))
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_sample_rule(last_reviewed="2026-13-99"))
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_sample_rule(last_reviewed="not-a-date"))

    def test_audit_ttl_classifies_fresh_due_soon_overdue_missing_and_descaffolding(self):
        r_fresh = rules_mod.parse_rule(_sample_rule(id="R-FRESH", last_reviewed="2026-12-01", review_ttl_days=90))
        r_soon = rules_mod.parse_rule(_sample_rule(id="R-SOON", last_reviewed="2026-10-01", review_ttl_days=90))
        r_over_zero = rules_mod.parse_rule(_sample_rule(id="R-OVER-ZERO", last_reviewed="2026-01-01", review_ttl_days=90))
        r_over_active = rules_mod.parse_rule(_sample_rule(id="R-OVER-ACTIVE", last_reviewed="2026-01-01", review_ttl_days=90))
        r_missing = rules_mod.parse_rule(_sample_rule(id="R-MISSING", review_ttl_days=0, last_reviewed=""))

        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = os.path.join(tmp, "ledger")
            os.makedirs(ledger_dir, exist_ok=True)
            with open(os.path.join(ledger_dir, "hits.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"ts": "2026-12-15T10:00:00", "rule": "R-OVER-ACTIVE"}) + "\n")

            rep = audit_ttl.audit_rules(
                [r_fresh, r_soon, r_over_zero, r_over_active, r_missing],
                ledger_dir=ledger_dir,
                today=datetime.date(2026, 12, 21),
                window_days=90,
            )
            by_id = {x["id"]: x for x in rep["rules"]}
            self.assertEqual(by_id["R-FRESH"]["status"], "FRESH")
            self.assertEqual(by_id["R-SOON"]["status"], "DUE_SOON")
            self.assertEqual(by_id["R-OVER-ZERO"]["status"], "OVERDUE")
            self.assertTrue(by_id["R-OVER-ZERO"]["de_scaffolding_candidate"])
            self.assertEqual(by_id["R-OVER-ACTIVE"]["status"], "OVERDUE")
            self.assertEqual(by_id["R-OVER-ACTIVE"]["hits_in_window"], 1)
            self.assertFalse(by_id["R-OVER-ACTIVE"]["de_scaffolding_candidate"])
            self.assertEqual(by_id["R-MISSING"]["status"], "MISSING_METADATA")
            self.assertFalse(rep["ok_strict"])
            self.assertEqual(rep["ledger_status"], "OBSERVED")
            self.assertEqual(rep["de_scaffolding_candidates"], ["R-OVER-ZERO"])

    def test_audit_ttl_missing_or_empty_ledger_never_flags_descaffolding(self):
        r_over = rules_mod.parse_rule(_sample_rule(id="R-OVER-NO-LOG", last_reviewed="2026-01-01", review_ttl_days=90))
        with tempfile.TemporaryDirectory() as tmp:
            # Missing hits.jsonl -> MISSING_LEDGER, NOT a retirement candidate
            rep_missing = audit_ttl.audit_rules(
                [r_over], ledger_dir=os.path.join(tmp, "absent"), today=datetime.date(2026, 12, 21), window_days=90,
            )
            self.assertEqual(rep_missing["ledger_status"], "MISSING_LEDGER")
            self.assertEqual(rep_missing["de_scaffolding_candidates"], [])
            self.assertFalse(rep_missing["rules"][0]["de_scaffolding_candidate"])

            # Existing empty hits.jsonl -> EMPTY_LEDGER, NOT a retirement candidate
            empty_dir = os.path.join(tmp, "empty")
            os.makedirs(empty_dir, exist_ok=True)
            with open(os.path.join(empty_dir, "hits.jsonl"), "w", encoding="utf-8") as f:
                f.write("")
            rep_empty = audit_ttl.audit_rules(
                [r_over], ledger_dir=empty_dir, today=datetime.date(2026, 12, 21), window_days=90,
            )
            self.assertEqual(rep_empty["ledger_status"], "EMPTY_LEDGER")
            self.assertEqual(rep_empty["de_scaffolding_candidates"], [])
            self.assertFalse(rep_empty["rules"][0]["de_scaffolding_candidate"])

            # P2-04: Future-dated 2099 log entry MUST NOT mark ledger as OBSERVED on today=2026-12-21
            fut_dir = os.path.join(tmp, "future")
            os.makedirs(fut_dir, exist_ok=True)
            with open(os.path.join(fut_dir, "hits.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"ts": "2099-01-01T00:00:00", "rule": "OTHER-RULE"}) + "\n")
            rep_fut = audit_ttl.audit_rules(
                [r_over], ledger_dir=fut_dir, today=datetime.date(2026, 12, 21), window_days=90,
            )
            self.assertEqual(rep_fut["ledger_status"], "EMPTY_LEDGER")
            self.assertEqual(rep_fut["de_scaffolding_candidates"], [])

    def test_regex_latency_gate_catches_catastrophic_backtracking(self):
        # Deliberately catastrophic nested-quantifier regex `(a+)+$`
        r_redos = rules_mod.parse_rule(_sample_rule(
            id="R-REDOS",
            pattern=r"(a+)+$",
            counterexamples=["aaaa"],
            negatives=["bbbb"],
        ))
        max_ms, exceeded, worst = rules_mod.benchmark_rule_latency(r_redos, budget_ms=10.0)
        self.assertTrue(exceeded, f"Expected ReDoS rule to exceed 10ms, got {max_ms}ms ({worst})")
        self.assertEqual(worst, "pad_redos_a")

        # Built-in rules must stay far below 50ms
        builtin = rules_mod.load_files([os.path.join(config_mod.BUILTIN_PACKS, "core-shell.toml")])
        for r in builtin:
            ms, slow, _ = rules_mod.benchmark_rule_latency(r, budget_ms=50.0)
            self.assertFalse(slow, f"Built-in rule {r.id} too slow: {ms}ms")

    def test_cli_audit_ttl_strict_pass_and_fail_exit_codes(self):
        launcher = os.path.join(config_mod.REPO_DIR, "ntw.py")
        # Built-in packs are fresh on 2026-12-21 -> strict exit 0
        p_ok = subprocess.run(
            [sys.executable, "-B", launcher, "audit-ttl", "--today", "2026-12-21", "--strict", "--json"],
            capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr + p_ok.stdout)
        data_ok = json.loads(p_ok.stdout)
        self.assertTrue(data_ok["ok_strict"])
        self.assertEqual(data_ok["overdue"], [])
        self.assertEqual(data_ok["missing_metadata"], [])
        self.assertEqual(data_ok["slow_rules"], [])

        # On 2028-01-01 (>365 days later), built-in rules become OVERDUE -> strict exit 1
        p_fail = subprocess.run(
            [sys.executable, "-B", launcher, "audit-ttl", "--today", "2028-01-01", "--strict", "--json"],
            capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(p_fail.returncode, 1)
        data_fail = json.loads(p_fail.stdout)
        self.assertFalse(data_fail["ok_strict"])
        self.assertGreaterEqual(len(data_fail["overdue"]), 1)


class TestHookTimeoutAndSafeMode(unittest.TestCase):
    def test_timeout_fails_open_with_exact_neutral_wire_for_all_clients(self):
        def slow_runner(client, event, raw, cfg, rules):
            time.sleep(1.5)
            return "SHOULD_NEVER_RETURN", 2, ""

        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"), hook_timeout_ms=100)
            for client in selftest.CLIENTS:
                t0 = time.perf_counter()
                out, code, err, timed_out, elapsed_ms = engine.run_hook_with_timeout(
                    client, "PreToolUse", "{}", cfg, timeout_ms=80, _runner=slow_runner,
                )
                wall_ms = (time.perf_counter() - t0) * 1000.0
                expected_out = selftest._expected_neutral_pre(client)
                self.assertTrue(timed_out, f"{client}: expected timeout")
                self.assertEqual((out, code, err), (expected_out, 0, ""))
                self.assertLess(wall_ms, 500.0, f"{client}: timeout handler took {wall_ms:.1f}ms")

            err_log = os.path.join(cfg.ledger_dir, "errors.log")
            self.assertTrue(os.path.exists(err_log))
            with open(err_log, encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("TIMEOUT_FAIL_OPEN", txt)

    def test_fast_runner_returns_deny_normally_within_budget(self):
        packs = [os.path.join(config_mod.BUILTIN_PACKS, "core-shell.toml")]
        loaded = rules_mod.load_files(packs)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"), hook_timeout_ms=500)
            raw = json.dumps(selftest.PAYLOADS["codex"]("git reset --hard HEAD~1"))
            out, code, err, timed_out, elapsed_ms = engine.run_hook_with_timeout(
                "codex", "PreToolUse", raw, cfg, rules=loaded,
            )
            self.assertFalse(timed_out)
            self.assertEqual(code, 0)
            self.assertIn("GIT-DESTRUCTIVE-UNSIGNED", out)
            self.assertLess(elapsed_ms, 500.0)

    def test_safe_mode_bypasses_all_rules_in_subprocess(self):
        launcher = os.path.join(config_mod.REPO_DIR, "ntw.py")
        with tempfile.TemporaryDirectory() as tmp:
            cfgp = os.path.join(tmp, "nevertwice.toml")
            with open(cfgp, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\nhook_timeout_ms = 500\n')
            payload = json.dumps(selftest.PAYLOADS["cursor"]("git reset --hard HEAD~1")).encode("utf-8")
            env_safe = {**os.environ, "NEVERTWICE_SAFE_MODE": "1"}
            p = subprocess.run(
                [sys.executable, "-B", launcher, "hook", "--client", "cursor", "--event", "PreToolUse", "--config", cfgp],
                input=payload, capture_output=True, env=env_safe,
            )
            self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, b'{"permission": "allow"}')

    def test_config_loads_hook_timeout_ms(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgp = os.path.join(tmp, "nevertwice.toml")
            with open(cfgp, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\nhook_timeout_ms = 350\n')
            cfg = config_mod.load(cfgp)
            self.assertEqual(cfg.hook_timeout_ms, 350)

    def test_hook_main_subprocess_hard_exit_terminates_hung_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgp = os.path.join(tmp, "nevertwice.toml")
            with open(cfgp, "w", encoding="utf-8") as f:
                f.write('[runtime]\nledger_dir = "./ledger"\nhook_timeout_ms = 120\n')
            driver = (
                "import sys, time; "
                f"sys.path.insert(0, {config_mod.REPO_DIR!r}); "
                "from nevertwice import engine; "
                "engine.run_hook = lambda *a, **k: (time.sleep(5.0), ('DENY', 2, ''))[1]; "
                f"sys.exit(engine.hook_main('gemini-cli', 'PreToolUse', {cfgp!r}, hard_exit=True))"
            )
            t0 = time.perf_counter()
            p = subprocess.run(
                [sys.executable, "-B", "-c", driver],
                input=b"{}",
                capture_output=True,
                timeout=4.0,
            )
            wall = time.perf_counter() - t0
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout, b"{}")
            self.assertLess(wall, 2.5, f"hung worker was not hard-exited in time: {wall:.2f}s")
            err_log = os.path.join(tmp, "ledger", "errors.log")
            self.assertTrue(os.path.exists(err_log))
            with open(err_log, encoding="utf-8") as f:
                self.assertIn("TIMEOUT_FAIL_OPEN", f.read())


if __name__ == "__main__":
    unittest.main()
