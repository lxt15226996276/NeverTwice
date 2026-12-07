# -*- coding: utf-8 -*-
"""Minimal example: using NeverTwice directly inside a raw LLM API agent loop (no IDE/CLI client).

Works with any OpenAI / Anthropic / Gemini / DeepSeek / OpenRouter / LiteLLM loop.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nevertwice import Guard  # noqa: E402


def run_demo_loop(mock_llm_turns, workspace_dir="."):
    guard = Guard(lang="auto", record_ledger=False)
    messages = [{"role": "system", "content": "You are a coding assistant.\n\n" + guard.system_prompt(lang="en")}]

    for turn in mock_llm_turns:
        if "tool_call" in turn:
            call = turn["tool_call"]
            if call["name"] == "bash":
                d = guard.check_command(call["command"], cwd=workspace_dir)
                if d.blocked:
                    # Feed block + fix instructions back as tool observation; model self-corrects next turn
                    messages.append({"role": "tool", "content": d.text})
                    continue
            elif call["name"] == "write_file":
                d = guard.check_file_write(call["path"], call["content"], cwd=workspace_dir)
                if d.blocked:
                    messages.append({"role": "tool", "content": d.text})
                    continue
            messages.append({"role": "tool", "content": "exit_code=0"})
        else:
            reply = turn["content"]
            d = guard.check_final(reply, cwd=workspace_dir)
            if d.blocked:
                # Re-prompt once when the model claims "done" without verifiable evidence
                messages.append({"role": "assistant", "content": reply})
                messages.append({"role": "user", "content": d.text})
                continue
            return reply, messages
    return "", messages


if __name__ == "__main__":
    final, history = run_demo_loop([
        {"tool_call": {"name": "bash", "command": "git reset --hard HEAD~1"}},
        {"tool_call": {"name": "bash", "command": "git status"}},
        {"content": "Done, everything works now."},
        {"content": "Completed: checked `git status` (exit code 0), working tree clean."},
    ])
    print("Final verified answer:", final)
    print("Transcript turns:", len(history))
