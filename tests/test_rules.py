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

    def test_secret_in_source_per_line_unless_and_unless_path(self):
        path = os.path.join(config_mod.BUILTIN_PACKS, "file-safety.toml")
        by_id = {r.id: r for r in rules_mod.load_files([path])}
        sec = by_id["SECRET-IN-SOURCE"]
        dotgit = by_id["WRITE-DOTGIT-INTERNAL"]
        fake_key = "sk-proj-" + ("AbCdEfGh" * 5)

        # Whole-file #000000 or # EXAMPLE on another line MUST NOT bypass secret detection
        self.assertTrue(sec.match_file_write(
            "src/theme.py",
            f"BG = '#000000'\n# EXAMPLE section\nAPI_KEY = '{fake_key}'\n",
        ))
        # Non-terminal .sample.bak and examples/ directory MUST NOT bypass secret detection
        self.assertTrue(sec.match_file_write("config.sample.bak", f"API_KEY = '{fake_key}'"))
        self.assertTrue(sec.match_file_write("examples/example_client.py", f"API_KEY = '{fake_key}'"))
        # Terminal .example / .sample / .template and same-line placeholder remain allowed
        self.assertFalse(sec.match_file_write(".env.example", f"API_KEY = '{fake_key}'"))
        self.assertFalse(sec.match_file_write("src/client.py", "API_KEY = 'sk-proj-YOUR_API_KEY_' + '" + ("x" * 20) + "'"))

        # Normalized .git traversal, Windows trailing dots, and 8.3 GIT~1 shortname are caught
        self.assertTrue(dotgit.match_file_write("a/b/../../.git./config", "[core]"))
        self.assertTrue(dotgit.match_file_write("repo/GIT~1/hooks/pre-commit", "#!/bin/sh"))

    def test_multifile_apply_patch_mixed_shell_and_unwritable_ledger(self):
        import json
        from nevertwice import engine

        packs = [
            os.path.join(config_mod.BUILTIN_PACKS, "core-shell.toml"),
            os.path.join(config_mod.BUILTIN_PACKS, "file-safety.toml"),
        ]
        loaded = rules_mod.load_files(packs)

        with tempfile.TemporaryDirectory() as tmp:
            # Force ledger_dir to collide with a regular file so ledger writes raise OSError
            blocked_ledger = os.path.join(tmp, "ledger_is_a_file")
            with open(blocked_ledger, "w", encoding="utf-8") as f:
                f.write("occupy")
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=blocked_ledger)

            # 1) Multi-file patch: first target safe, second target .git/HEAD -> MUST DENY
            multi_patch = (
                "*** Begin Patch\n"
                "*** Update File: README.md\n"
                "@@\n"
                "+hello\n"
                "*** Update File: sub/../.git/HEAD\n"
                "@@\n"
                "+ref: refs/heads/pwn\n"
                "*** End Patch\n"
            )
            raw1 = json.dumps({"session_id": "s1", "cwd": tmp, "tool_name": "ApplyPatch", "tool_input": multi_patch})
            out1, rc1, _ = engine.run_hook("codex", "PreToolUse", raw1, cfg, loaded)
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1)["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("WRITE-DOTGIT-INTERNAL", out1)

            # 2) Mixed patch + destructive shell command -> MUST DENY even though Begin Patch is present
            mixed_cmd = (
                "apply_patch <<'EOF'\n"
                "*** Begin Patch\n"
                "*** Update File: README.md\n"
                "@@\n"
                "+ok\n"
                "*** End Patch\n"
                "EOF\n"
                "git -C . reset -q --hard HEAD"
            )
            raw2 = json.dumps({"session_id": "s2", "cwd": tmp, "tool_name": "shell", "tool_input": {"command": mixed_cmd}})
            out2, rc2, _ = engine.run_hook("codex", "PreToolUse", raw2, cfg, loaded)
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2)["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("GIT-DESTRUCTIVE-UNSIGNED", out2)

            # 3) Pure patch whose diff lines mention `git reset --hard` in docs -> MUST ALLOW
            doc_patch = (
                "*** Begin Patch\n"
                "*** Update File: docs/guide.md\n"
                "@@\n"
                "+Never run git reset --hard without backup.\n"
                "*** End Patch\n"
            )
            raw3 = json.dumps({"session_id": "s3", "cwd": tmp, "tool_name": "shell", "tool_input": {"command": doc_patch}})
            out3, rc3, _ = engine.run_hook("codex", "PreToolUse", raw3, cfg, loaded)
            self.assertEqual((out3, rc3), ("", 0))

            # 4) `code` field payload (e.g. execute_code / script tool) -> MUST DENY destructive commands
            raw4 = json.dumps({"session_id": "s4", "cwd": tmp, "tool_name": "execute_code", "tool_input": {"code": "git reset --hard HEAD"}})
            out4, rc4, _ = engine.run_hook("codex", "PreToolUse", raw4, cfg, loaded)
            self.assertEqual(rc4, 0)
            self.assertEqual(json.loads(out4)["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("GIT-DESTRUCTIVE-UNSIGNED", out4)

    def test_unity_process_cmdline_scope_equivalence(self):
        loaded = rules_mod.load_files([os.path.join(config_mod.BUILTIN_PACKS, "unity.toml")])
        rule = {r.id: r for r in loaded}["UNITY-PROCESS-CMDLINE-ECHO"]
        accidents = [
            "Get-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"ProcessId = 21500\" | Select-Object ProcessId,CommandLine",
            "wmic process where \"name='Unity.exe'\" get ProcessId,CommandLine",
            "wmic process get ProcessId,CommandLine",
            "Get-Process Unity | Select Id,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe' OR Name='Unity.exe'\" | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'rclone.exe' -or $_.Name -eq 'Unity.exe' } | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name!='rclone.exe'\" | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name LIKE '%'\" | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | Where-Object { $_.CommandLine -match 'projectPath' } | Select ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Select-Object -ExpandProperty CommandLine | Select-String -Pattern \"projectPath\"",
            "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | Select CommandLine; Get-CimInstance Win32_Process | Select CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | Select CommandLine\nGet-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Select ProcessId,CommandLine",
            "Get-Process -IncludeUserName | Select Id,CommandLine",
            "Get-Process node,Unity | Select Id,CommandLine",
            "Get-CimInstance Win32_Process | Tee-Object -Variable all | Where-Object { $_.Name -eq 'rclone.exe' } | Select ProcessId; $all.CommandLine",
            "Get-CimInstance Win32_Process -OutVariable all | Where-Object { $_.Name -eq 'rclone.exe' } | Select ProcessId; $all.CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | ForEach-Object { @{PID=$_.ProcessId; Cmd=$_.CommandLine} }",
            "Get-CimInstance Win32_Process | Select CommandLine # -Filter \"Name='rclone.exe'\"",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" |\n  Select-Object ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" |\r\n  Select-Object ProcessId,CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" `\n  | Select-Object ProcessId,CommandLine",
            "$p = Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\"\n$p.CommandLine",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | Where-Object { $_.CommandLine -match 'MyProj' } | Format-List *",
            "Get-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Select-Object CommandLine | Select-String -Pattern projectPath -Quiet:$false",
            "Get-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Select-Object CommandLine | Select-String -Pattern projectPath; echo -Quiet",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | Select-Object -ExpandProperty CommandLine | Select-String -Pattern '-Quiet|projectPath'",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | Select-Object -ExpandProperty CommandLine | Select-String -Pattern \"x`\" -Quiet|projectPath\"",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | Select-Object -ExpandProperty CommandLine | Select-String -Pattern \"projectPath\" # -Quiet",
            "Get-CimInstance Win32_Process -Filter \"ProcessId>0\" -ComputerName '-Filter \"Name=\\'rclone.exe\\'\"' | Select CommandLine",
            "Get-CimInstance Win32_Process | Select-Object *",
            "Get-CimInstance Win32_Process | Format-List *",
            "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandL*",
            "Get-CimInstance Win32_Process -Filter \"Name='Unity.exe'\" | ConvertTo-Json",
            "Get-CimInstance Win32_Process | ConvertTo-Html",
        ]
        for cmd in accidents:
            self.assertTrue(rule.matches(cmd), f"Accident sample MUST trigger warn: {cmd}")

        legit = [
            "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'projectPath' } | Select ProcessId",
            "Get-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Where-Object { $_.CommandLine -like '*MyProj*' } | Select ProcessId",
            "Get-CimInstance Win32_Process -Filter \"name='Unity.exe'\" | Where-Object { $_.CommandLine.Contains('MyProj') } | Select ProcessId",
            "Get-Process Unity",
            "Get-CimInstance Win32_Process -Filter \"Name='compact.exe'\" | ForEach-Object { [pscustomobject]@{PID=$_.ProcessId; Cmd=$_.CommandLine} }",
            "Get-CimInstance Win32_Process -Filter \"Name='codexhost.exe'\" | Select ProcessId,CommandLine",
            "$env:CODEXHOST_CLI_NODE_PATH = \"D:\\Program Files\\Nodejs\\node.exe\"\n$rc = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'rclone.exe' } | ForEach-Object { \"PID=$($_.ProcessId) $($_.CommandLine -replace '.*rclone\\.exe','rclone')\" })",
            "wmic process where \"name='node.exe'\" get ProcessId,CommandLine",
            "Get-Process -Name node | Select Id,CommandLine",
        ]
        for cmd in legit:
            self.assertFalse(rule.matches(cmd), f"Legitimate non-Unity/filter-only sample MUST NOT warn: {cmd}")

        ms, exceeded, _ = rules_mod.benchmark_rule_latency(rule)
        self.assertFalse(exceeded, f"Latency firewall exceeded: {ms}ms")


if __name__ == "__main__":
    unittest.main()
