# -*- coding: utf-8 -*-
"""Embeddable Python SDK (`from nevertwice import Guard`).

For developers who talk directly to LLM APIs (OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter,
LiteLLM, LangGraph, Agents SDK, etc.) without any IDE/CLI client.

Example:
    from nevertwice import Guard
    guard = Guard()

    # 1) Before executing a shell tool call emitted by the model:
    d = guard.check_command(cmd, cwd=project_dir)
    if d.blocked:
        messages.append({"role": "tool", "tool_call_id": call.id, "content": d.text})
        continue

    # 2) Before executing a file-write tool call:
    d = guard.check_file_write(path, content, cwd=project_dir)
    if d.blocked:
        messages.append({"role": "tool", "tool_call_id": call.id, "content": d.text})
        continue

    # 3) When finish_reason == "stop":
    d = guard.check_final(reply_text, cwd=project_dir, session=run_id)
    if d.blocked:
        messages.append({"role": "assistant", "content": reply_text})
        messages.append({"role": "user", "content": d.text})
        continue  # ask the model one more turn to supply verifiable evidence
"""
import os

from . import adapters, config as config_mod, engine, rules as rules_mod


class Guard:
    def __init__(self, config_path=None, packs=None, extra_rule_files=None, disabled=None,
                 lang=None, client="sdk", model="", record_ledger=True):
        self.cfg = config_mod.load(config_path)
        if packs is not None:
            self.cfg.packs = list(packs)
        if extra_rule_files is not None:
            self.cfg.extra_rule_files = [config_mod.expand(p, self.cfg.base_dir) for p in extra_rule_files]
        if disabled is not None:
            self.cfg.disabled = list(disabled)
        if lang is not None:
            self.cfg.lang = lang
        self.client = client
        self.model = model or client
        self.record_ledger = record_ledger
        self.rules = rules_mod.load_files(self.cfg.pack_paths(), self.cfg.disabled)
        self.ledger = engine.Ledger(self.cfg.ledger_dir) if record_ledger else None

    def _eval(self, ev):
        stop_fp = ""
        eval_rules = self.rules
        if ev.event == "Stop" and ev.session and ev.final_text and self.ledger and not ev.continuation:
            stop_fp = engine.stop_evidence_fingerprint(ev.final_text)
            eval_rules = [
                r for r in self.rules
                if not (r.kind == "stop" and self.ledger.stop_recently_blocked(ev.session, rule_id=r.id, fingerprint=stop_fp))
            ]
        d, hits = engine.evaluate(eval_rules, ev, lang=self.cfg.lang)
        if self.ledger and hits:
            ws = self.cfg.workspace_of(ev.cwd)
            for r in hits:
                try:
                    self.ledger.record(ev, r, d.kind if r.action in ("deny", "block") else "warn", ws)
                except Exception as le:
                    self.ledger.error(f"sdk-ledger {type(le).__name__}: {le}")
            if d.kind == "block" and ev.session:
                for r in hits:
                    if r.kind == "stop" and r.action == "block":
                        try:
                            self.ledger.mark_stop_blocked(ev.session, rule_id=r.id, fingerprint=stop_fp)
                        except Exception as le:
                            self.ledger.error(f"sdk-stop-state {type(le).__name__}: {le}")
        return d

    def check_command(self, command, cwd="", session="", model=""):
        ev = adapters.Event(self.client, "PreToolUse", tool="shell", command=command,
                            model=model or self.model, session=session, cwd=cwd or os.getcwd())
        return self._eval(ev)

    def check_file_write(self, file_path, content="", cwd="", session="", model=""):
        ev = adapters.Event(self.client, "PreToolUse", tool="write_file", file_path=file_path,
                            file_content=content, model=model or self.model, session=session,
                            cwd=cwd or os.getcwd())
        return self._eval(ev)

    def check_final(self, reply_text, cwd="", session="", continuation=False, model=""):
        ev = adapters.Event(self.client, "Stop", final_text=reply_text, model=model or self.model,
                            session=session, cwd=cwd or os.getcwd(), continuation=continuation)
        return self._eval(ev)

    def system_prompt(self, lang="en"):
        """Compact rule summary suitable for prepending/appending to an API `system` message."""
        en = (lang == "en")
        head = (
            "## Operational Guardrails (enforced by NeverTwice)"
            if en else
            "## 运行护栏（由 NeverTwice 强制校验）"
        )
        lines = [head]
        for r in self.rules:
            if not r.applies_to(self.client):
                continue
            title, fix, _ = r.localized("en" if en else "zh")
            lines.append(f"- [{r.id}] ({r.kind}/{r.action}) {title} -> {fix}")
        return "\n".join(lines)
