# -*- coding: utf-8 -*-
import contextlib
import io
import json
import os
import re
import tempfile
import unittest

from nevertwice import compiler, config as config_mod


def _make_config(tmp, budget_kb=2, core_max_bytes=1200):
    codex_path = os.path.join(tmp, "targets", "codex-AGENTS.md")
    zcode_path = os.path.join(tmp, "targets", "zcode-AGENTS.md")
    os.makedirs(os.path.dirname(codex_path), exist_ok=True)
    c = {
        "sections_dir": "./sources/sections",
        "knowledge_dir": "./knowledge",
        "staging_dir": "./staging",
        "tiers_file": "./sources/tiers.toml",
        "budget_kb": budget_kb,
        "core_max_bytes": core_max_bytes,
        "targets": [
            {"client": "codex", "path": codex_path},
            {"client": "zcode", "path": zcode_path},
        ],
    }
    cfg = config_mod.Config(
        base_dir=tmp,
        ledger_dir=os.path.join(tmp, "ledger"),
        compile=c,
    )
    return cfg, c, codex_path, zcode_path


def _quiet(fn, *args, **kwargs):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


class TestCompiler(unittest.TestCase):
    def test_adopt_build_check_budget_markers_zero_loss_and_outside_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp, budget_kb=2, core_max_bytes=1200)

            medium_a = "\n".join(f"- Core guardrail line {i}: verify command exit status and paths." for i in range(12))
            medium_b = "\n".join(f"- Secondary checklist item {i}: check logs before reporting." for i in range(14))
            large_sec = "\n".join(f"- Long reference entry {i}: detailed protocol specification note." for i in range(30))

            codex_raw = (
                "# Global Entry\n\n"
                "## Core Guard\n\n"
                "Never skip tests or fabricate outputs.\n\n"
                "## Workflow\n\n"
                f"{medium_a}\n\n"
                "Extra workflow step only in codex superset.\n\n"
                "## Secondary Checklist\n\n"
                f"{medium_b}\n\n"
                "## Long Reference\n\n"
                f"{large_sec}\n\n"
                "## Tooling\n\n"
                "Use codex native tools.\n"
            )
            zcode_raw = (
                "# Global Entry\n\n"
                "## Core Guard\n\n"
                "Never skip tests or fabricate outputs.\n\n"
                "## Workflow\n\n"
                f"{medium_a}\n\n"
                "## Secondary Checklist\n\n"
                f"{medium_b}\n\n"
                "## Long Reference\n\n"
                f"{large_sec}\n\n"
                "## Tooling\n\n"
                "Use zcode bash wrapper.\n"
            )
            with open(codex_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(codex_raw)
            with open(zcode_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(zcode_raw)

            os.makedirs(os.path.join(tmp, "sources"), exist_ok=True)
            with open(os.path.join(tmp, "sources", "tiers.toml"), "w", encoding="utf-8") as f:
                f.write('core = ["core-guard"]\n')

            rc, adopt_out = _quiet(compiler.adopt, cfg, c)
            self.assertEqual(rc, 0)
            self.assertIn("divergent", adopt_out)
            with open(os.path.join(tmp, "sources", "adopt-manifest.json"), encoding="utf-8") as f:
                manifest = json.load(f)
            self.assertEqual(manifest["divergent"], ["tooling"])

            # Dry run build writes staging without mutating targets
            rc, dry_out = _quiet(compiler.build, cfg, c, apply=False)
            self.assertEqual(rc, 0)
            self.assertIn("lost=0", dry_out)
            self.assertTrue(os.path.exists(os.path.join(tmp, "staging", "codex-codex-AGENTS.md")))
            with open(codex_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), codex_raw)

            # Apply build writes markers, enforces budget, emits knowledge files with zero loss
            rc, build_out = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 0)
            self.assertIn("lost=0", build_out)
            self.assertIn("demoted=", build_out)

            budget_bytes = c["budget_kb"] * 1024
            secs = compiler.resolve_tiers(
                compiler.read_sections(os.path.join(tmp, "sources", "sections")),
                c,
                tmp,
            )
            kdir = os.path.join(tmp, "knowledge")

            for client, tpath in (("codex", codex_path), ("zcode", zcode_path)):
                with open(tpath, encoding="utf-8") as f:
                    built = f.read()
                self.assertIn(compiler.BEGIN, built)
                self.assertIn(compiler.END, built)
                self.assertLessEqual(len(built.encode("utf-8")), budget_bytes)
                self.assertIn("Never skip tests or fabricate outputs.", built)

                linked_files = set(re.findall(r"\| `([^`/\\]+\.md)` \|", built))
                # Zero-loss check: every section visible to this client appears verbatim either
                # in the target file or in a linked knowledge file.
                for sec in secs:
                    if sec["clients"] and client not in sec["clients"]:
                        continue
                    body = sec["body"].strip()
                    if body in built:
                        continue
                    kname = f"{sec['id']}.md"
                    self.assertIn(kname, linked_files, f"Section {sec['id']} missing from target and index")
                    with open(os.path.join(kdir, kname), encoding="utf-8") as f:
                        kcontent = f.read()
                    self.assertIn(body, kcontent)

            rc, _ = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 0)

            # Append text outside managed markers; verify rebuild preserves it and check passes.
            outside_note = "## Appended Note\n\nKeep this text outside managed markers.\n"
            with open(codex_path, "a", encoding="utf-8", newline="\n") as f:
                f.write("\n" + outside_note)

            rc, check_out = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 0)
            self.assertIn("run adopt to absorb", check_out)

            rc, _ = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 0)
            with open(codex_path, encoding="utf-8") as f:
                after_rebuild = f.read()
            self.assertIn(outside_note.strip(), after_rebuild)
            _, tail = after_rebuild.split(compiler.END, 1)
            self.assertIn("Keep this text outside managed markers.", tail)

            # Re-running adopt enters absorb mode and folds outside text into the section library.
            rc, absorb_out = _quiet(compiler.adopt, cfg, c)
            self.assertEqual(rc, 0)
            self.assertIn("absorbed 1 new section", absorb_out)
            rc, _ = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 0)
            with open(codex_path, encoding="utf-8") as f:
                after_absorb = f.read()
            _, tail_after = after_absorb.split(compiler.END, 1)
            self.assertEqual(tail_after.strip(), "")

    def test_check_rejects_empty_inverted_duplicate_markers_and_ledger_privacy(self):
        from types import SimpleNamespace
        from nevertwice import adapters, engine

        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "AGENTS.md")
            cfg = config_mod.Config(base_dir=tmp, ledger_dir=os.path.join(tmp, "ledger"), compile={})
            c = {"targets": [{"client": "codex", "path": tpath}], "budget_kb": 4}
            for bad_content in (
                f"{compiler.BEGIN}\n{compiler.END}\n",
                f"{compiler.END}\n{compiler.BEGIN}\n",
                f"{compiler.BEGIN}\nA\n{compiler.END}\n{compiler.BEGIN}\nB\n{compiler.END}\n",
                "no markers here\n",
            ):
                with open(tpath, "w", encoding="utf-8") as f:
                    f.write(bad_content)
                rc, _ = _quiet(compiler.check, cfg, c)
                self.assertEqual(rc, 1, f"expected check=1 for {bad_content!r}")

            # W11: Ledger.record must not store raw command canary; Copilot PreToolUse neutral must be empty
            ev = adapters.Event("codex", "PreToolUse", command="echo SECRET_CANARY_TOKEN_999")
            led = engine.Ledger(os.path.join(tmp, "ledger"))
            led.record(ev, SimpleNamespace(id="demo"), "warn", "ws")
            with open(led.hits, encoding="utf-8") as f:
                hits_raw = f.read()
            self.assertNotIn("SECRET_CANARY_TOKEN_999", hits_raw)
            self.assertIn('"sample_len"', hits_raw)
            out, code, _ = engine.neutral_render("copilot", "PreToolUse")
            self.assertEqual((out, code), ("", 0))
            with open(tpath, "w", encoding="utf-8") as f:
                f.write(f"{compiler.BEGIN}\n## Ok\n\nValid.\n{compiler.END}\n")
            rc, _ = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 0)

    def test_build_aborts_before_writing_when_over_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp)
            c["budget_kb"] = 0.05  # 51 bytes - impossible to fit even minimal header
            sdir = os.path.join(tmp, "sources", "sections")
            os.makedirs(sdir, exist_ok=True)
            compiler.write_section(sdir, {
                "id": "big", "title": "Big", "tier": "core",
                "clients": ["codex", "zcode"], "summary": "Big core",
                "order": 10, "origin": ["codex", "zcode"],
                "body": "## Big\n\n" + ("X" * 300) + "\n",
            })
            compiler.write_section(sdir, {
                "id": "kb-item", "title": "KB Item", "tier": "knowledge",
                "clients": ["codex", "zcode"], "summary": "KB note",
                "order": 20, "origin": ["codex", "zcode"],
                "body": "## KB Item\n\nDetails.\n",
            })
            with open(os.path.join(tmp, "sources", "tiers.toml"), "w", encoding="utf-8") as f:
                f.write('core = ["big"]\nknowledge = ["kb-item"]\ndrop = []\n')
            rc, out = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 1)
            self.assertIn("OVER BUDGET", out)
            self.assertFalse(os.path.exists(codex_path))
            self.assertFalse(os.path.exists(os.path.join(tmp, "knowledge")))

    def test_build_refuses_external_edit_before_first_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp)
            with open(codex_path, "w", encoding="utf-8") as f:
                f.write("## Rule\n\nAlpha.\n")
            with open(zcode_path, "w", encoding="utf-8") as f:
                f.write("## Rule\n\nAlpha.\n")

            rc, _ = _quiet(compiler.adopt, cfg, c)
            self.assertEqual(rc, 0)

            with open(codex_path, "a", encoding="utf-8") as f:
                f.write("\n## Unadopted Edit\n\nBeta.\n")

            rc, out = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 3)
            self.assertIn("REFUSED", out)

    def test_check_reports_missing_markers_and_dangling_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp)
            with open(codex_path, "w", encoding="utf-8") as f:
                f.write("## Plain\n\nNo markers.\n")
            with open(zcode_path, "w", encoding="utf-8") as f:
                f.write(
                    f"{compiler.BEGIN}\n\n"
                    "## 按需知识库\n\n"
                    "| 主题 | 要点 | 文件 |\n|---|---|---|\n"
                    "| Missing | note | `does-not-exist.md` |\n\n"
                    f"{compiler.END}\n"
                )
            rc, out = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 1)
            self.assertIn("NO MARKERS", out)
            self.assertIn("DANGLING 1", out)

    def test_adopt_backs_up_existing_section_markdown_files(self):
        import glob
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp)
            sdir = os.path.join(tmp, "sources", "sections")
            os.makedirs(sdir, exist_ok=True)
            hand_note = os.path.join(sdir, "0005-legacy-hand-note.md")
            with open(hand_note, "w", encoding="utf-8") as f:
                f.write("## Legacy Hand Note\n\nDo not lose me.\n")
            with open(codex_path, "w", encoding="utf-8") as f:
                f.write("## Fresh Rule\n\nNew body.\n")
            with open(zcode_path, "w", encoding="utf-8") as f:
                f.write("## Fresh Rule\n\nNew body.\n")

            rc, _ = _quiet(compiler.adopt, cfg, c)
            self.assertEqual(rc, 0)
            baks = glob.glob(os.path.join(tmp, "sources", "backups", "adopt-*", "0005-legacy-hand-note.md"))
            self.assertEqual(len(baks), 1)

    def test_c0_live_knowledge_drift_refused_before_first_write_and_caught_by_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp, budget_kb=4, core_max_bytes=200)
            sdir = os.path.join(tmp, "sources", "sections")
            os.makedirs(sdir, exist_ok=True)
            compiler.write_section(sdir, {
                "id": "core-one", "title": "Core One", "tier": "core",
                "clients": ["codex", "zcode"], "summary": "Short core",
                "order": 10, "origin": ["codex", "zcode"],
                "body": "## Core One\n\nKeep checks green.\n",
            })
            compiler.write_section(sdir, {
                "id": "pitfalls", "title": "Pitfalls", "tier": "knowledge",
                "clients": ["codex", "zcode"], "summary": "Pitfall catalog",
                "order": 20, "origin": ["codex", "zcode"],
                "body": "## Pitfalls\n\n- K-001 original line.\n",
            })
            with open(os.path.join(tmp, "sources", "tiers.toml"), "w", encoding="utf-8") as f:
                f.write('core = ["core-one"]\nknowledge = ["pitfalls"]\ndrop = []\nallow_demote = []\n')

            rc, _ = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 0)
            rc, _ = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 0)

            kfile = os.path.join(tmp, "knowledge", "pitfalls.md")
            with open(kfile, "a", encoding="utf-8", newline="\n") as f:
                f.write("- K-1221 unmerged live tail line.\n")
            k_sha_before = compiler._sha(compiler._read_bytes(kfile))
            codex_sha_before = compiler._sha(compiler._read_bytes(codex_path))

            # C0 check must fail on unmerged knowledge drift
            rc, chk_out = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 1)
            self.assertIn("KNOWLEDGE_DRIFT", chk_out)

            # C0 apply must refuse BEFORE writing a single byte, preserving all old hashes
            rc, app_out = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 4)
            self.assertIn("LIVE KNOWLEDGE DRIFT", app_out)
            self.assertEqual(compiler._sha(compiler._read_bytes(kfile)), k_sha_before)
            self.assertEqual(compiler._sha(compiler._read_bytes(codex_path)), codex_sha_before)

            # After merging tail into source, apply and check succeed cleanly
            src_file = os.path.join(sdir, "0020-pitfalls.md")
            with open(src_file, "a", encoding="utf-8", newline="\n") as f:
                f.write("- K-1221 unmerged live tail line.\n")
            rc, _ = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 0)
            rc, _ = _quiet(compiler.check, cfg, c)
            self.assertEqual(rc, 0)

    def test_unapproved_auto_demotion_aborts_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, c, codex_path, zcode_path = _make_config(tmp, budget_kb=0.6, core_max_bytes=1200)
            sdir = os.path.join(tmp, "sources", "sections")
            os.makedirs(sdir, exist_ok=True)
            compiler.write_section(sdir, {
                "id": "pinned-a", "title": "Pinned A", "tier": "core",
                "clients": ["codex", "zcode"], "summary": "Pinned",
                "order": 10, "origin": ["codex", "zcode"],
                "body": "## Pinned A\n\n" + ("A" * 200) + "\n",
            })
            compiler.write_section(sdir, {
                "id": "auto-b", "title": "Auto B", "tier": "auto",
                "clients": ["codex", "zcode"], "summary": "Auto B",
                "order": 20, "origin": ["codex", "zcode"],
                "body": "## Auto B\n\n" + ("B" * 350) + "\n",
            })
            with open(os.path.join(tmp, "sources", "tiers.toml"), "w", encoding="utf-8") as f:
                f.write('core = ["pinned-a"]\nknowledge = []\ndrop = []\nallow_demote = []\n')
            rc, out = _quiet(compiler.build, cfg, c, apply=True)
            self.assertEqual(rc, 5)
            self.assertIn("UNAPPROVED AUTO-DEMOTION", out)
            self.assertFalse(os.path.exists(codex_path))


if __name__ == "__main__":
    unittest.main()
