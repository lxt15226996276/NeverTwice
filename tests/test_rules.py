# -*- coding: utf-8 -*-
import os
import tempfile
import unittest

from nevertwice import config as config_mod, rules as rules_mod


def _base_command_rule(**overrides):
    data = {
        "id": "TEST-CMD",
        "kind": "command",
        "title": "Disallow destructive command",
        "fix": "Use a safe alternative.",
        "pattern": r"\brm\s+-rf\b",
        "counterexamples": ["rm -rf ./tmp"],
        "negatives": ["rm ./tmp/file.txt"],
    }
    data.update(overrides)
    return data


def _base_stop_rule(**overrides):
    data = {
        "id": "TEST-STOP",
        "kind": "stop",
        "title": "Completion claim without evidence",
        "fix": "Include file paths or exit codes.",
        "claim": r"(已|已经)?(完成|修复)|\b(done|fixed)\b",
        "negation": r"(未|没有|没|尚未|还没)(完成|修复)|not\s+(yet\s+)?(done|fixed)|(完成|修复)后",
        "evidence": r"exit\s*code\s*\d|退出码\s*\d|\b[\w-]+\.py\b",
        "min_chars": 4,
        "counterexamples": ["已经完成了。"],
        "negatives": ["还没有完成。", "已修复，见 app.py。"],
    }
    data.update(overrides)
    return data


class TestRules(unittest.TestCase):
    def test_missing_counterexamples_or_negatives_raises_rule_error(self):
        for field in ("counterexamples", "negatives"):
            bad_missing = _base_command_rule()
            del bad_missing[field]
            with self.subTest(case=f"missing_{field}"):
                with self.assertRaises(rules_mod.RuleError):
                    rules_mod.parse_rule(bad_missing)

            bad_empty = _base_command_rule(**{field: []})
            with self.subTest(case=f"empty_{field}"):
                with self.assertRaises(rules_mod.RuleError):
                    rules_mod.parse_rule(bad_empty)

    def test_load_files_missing_examples_raises_rule_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "bad.toml")
            with open(p, "w", encoding="utf-8") as f:
                f.write(
                    '[[rule]]\n'
                    'id = "NO-EX"\n'
                    'kind = "command"\n'
                    'title = "Missing examples"\n'
                    'fix = "Add examples"\n'
                    'pattern = "foo"\n'
                    'counterexamples = ["foo"]\n'
                )
            with self.assertRaises(rules_mod.RuleError):
                rules_mod.load_files([p])

    def test_load_files_duplicate_id_and_disabled(self):
        toml_body = (
            '[[rule]]\n'
            'id = "DUP-1"\n'
            'kind = "command"\n'
            'title = "Dup"\n'
            'fix = "Fix"\n'
            'pattern = "foo"\n'
            'counterexamples = ["foo"]\n'
            'negatives = ["bar"]\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p1 = os.path.join(tmp, "a.toml")
            p2 = os.path.join(tmp, "b.toml")
            for p in (p1, p2):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(toml_body)
            with self.assertRaises(rules_mod.RuleError):
                rules_mod.load_files([p1, p2])
            loaded = rules_mod.load_files([p1], disabled=("DUP-1",))
            self.assertEqual(loaded, [])

    def test_invalid_kind_action_and_regex_raise_rule_error(self):
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_base_command_rule(kind="unknown"))
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_base_command_rule(action="block"))
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_base_stop_rule(action="deny"))
        with self.assertRaises(rules_mod.RuleError):
            rules_mod.parse_rule(_base_command_rule(pattern="[unclosed"))

    def test_command_matching_unless_and_strip_quotes(self):
        rule_raw = rules_mod.parse_rule(_base_command_rule(
            pattern=r"\bgit\s+reset\s+--hard\b",
            unless=r"--dry-run",
            clients=["codex"],
            strip_quotes=False,
        ))
        self.assertTrue(rule_raw.applies_to("codex"))
        self.assertFalse(rule_raw.applies_to("zcode"))
        self.assertTrue(rule_raw.match_command("git reset --hard HEAD"))
        self.assertTrue(rule_raw.match_command('echo "git reset --hard"'))
        self.assertFalse(rule_raw.match_command("git reset --hard --dry-run"))

        rule_stripped = rules_mod.parse_rule(_base_command_rule(
            pattern=r"&&",
            unless=r"allow-chain",
            strip_quotes=True,
        ))
        self.assertFalse(rule_stripped.match_command('echo "a && b"'))
        self.assertTrue(rule_stripped.match_command("echo a && echo b"))
        self.assertFalse(rule_stripped.match_command('echo a && echo "allow-chain"'))

    def test_stop_matching_with_negations_and_evidence(self):
        rule = rules_mod.parse_rule(_base_stop_rule())
        self.assertFalse(rule.match_stop("好"))  # below min_chars
        self.assertTrue(rule.match_stop("已经修复好了。"))
        self.assertTrue(rule.match_stop("Done! Everything works."))
        self.assertFalse(rule.match_stop("还没有完成，需要进一步排查。"))
        self.assertFalse(rule.match_stop("This is not yet done."))
        self.assertFalse(rule.match_stop("完成后我会再通知你。"))
        self.assertFalse(rule.match_stop("已修复，改了 main.py，exit code 0。"))
        # Negation strips only the negated phrase; an independent un-evidenced claim still matches.
        self.assertTrue(rule.match_stop("还没有完成 A，但 B 已经完成了。"))

    def test_builtin_evidence_pack_negations(self):
        path = os.path.join(config_mod.BUILTIN_PACKS, "evidence.toml")
        loaded = rules_mod.load_files([path])
        self.assertEqual(len(loaded), 1)
        rule = loaded[0]
        self.assertTrue(rule.match_stop("好的，已经修复了。"))
        self.assertFalse(rule.match_stop("还没有完成，卡在依赖这一步。"))
        self.assertFalse(rule.match_stop("Not yet fixed, still investigating."))
        self.assertFalse(rule.match_stop("已完成，pytest 退出码 0，见 test_rules.py。"))


if __name__ == "__main__":
    unittest.main()
