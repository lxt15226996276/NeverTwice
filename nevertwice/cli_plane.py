# -*- coding: utf-8 -*-
"""CLI / Shell / Git enforcement plane (`ntw exec`, `ntw shim`, `ntw wrap`, `ntw git-hook`).

Works with *any* CLI coding agent (Aider, OpenCode, Goose, Kiro CLI, custom bash/python loops)
or plain interactive terminals — no client hook support or paid IDE subscription required.
"""
import datetime
import os
import re
import shutil
import stat
import subprocess
import sys

from .config import REPO_DIR
from .sdk import Guard

EXIT_BLOCKED = 126
EXIT_EVIDENCE_MISSING = 65
DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")


def _resolve_real_binary(tool_name, skip_dir):
    """Find `tool_name` on PATH while skipping our own shim directory (prevents recursion)."""
    skip_norm = os.path.normcase(os.path.abspath(skip_dir)) if skip_dir else ""
    path_dirs = os.environ.get("PATH", "").split(os.pathsep)
    filtered = [
        d for d in path_dirs
        if d and os.path.normcase(os.path.abspath(d)) != skip_norm
    ]
    found = shutil.which(tool_name, path=os.pathsep.join(filtered))
    return found or tool_name


def run_exec(argv, config_path=None, cwd=None, shim_dir=None):
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("ntw exec: missing command", file=sys.stderr)
        return 2
    cmd_str = " ".join(argv)
    work_cwd = cwd or os.getcwd()
    guard = Guard(config_path=config_path, client="cli-exec")
    d = guard.check_command(cmd_str, cwd=work_cwd)
    if d.blocked:
        print(d.text, file=sys.stderr)
        return EXIT_BLOCKED
    if d.kind == "warn":
        print(d.text, file=sys.stderr)
    exe = _resolve_real_binary(argv[0], shim_dir or os.environ.get("NEVERTWICE_SHIM_DIR", ""))
    try:
        proc = subprocess.run([exe] + list(argv[1:]), cwd=work_cwd)
        return proc.returncode
    except FileNotFoundError:
        proc = subprocess.run(cmd_str, shell=True, cwd=work_cwd)
        return proc.returncode


def run_wrap(argv, config_path=None, cwd=None, session="cli-wrap"):
    """Run a one-shot CLI agent command, stream stdout, then enforce Stop/evidence rules."""
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("ntw wrap: missing agent command", file=sys.stderr)
        return 2
    work_cwd = cwd or os.getcwd()
    chunks = []
    with subprocess.Popen(argv, cwd=work_cwd, stdout=subprocess.PIPE, stderr=None,
                          text=True, encoding="utf-8", errors="replace") as proc:
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            chunks.append(line)
        rc = proc.wait()
    if rc != 0:
        return rc
    output = "".join(chunks).strip()
    guard = Guard(config_path=config_path, client="cli-wrap")
    d = guard.check_final(output, cwd=work_cwd, session=session)
    if d.blocked:
        print("\n" + d.text, file=sys.stderr)
        return EXIT_EVIDENCE_MISSING
    return 0


def install_shims(shim_dir, tools_csv="git,cut,head,tail", config_path=None):
    """Create PATH-prependable wrapper shims (.cmd for Windows + POSIX sh for Unix/Git-Bash)."""
    shim_dir = os.path.abspath(os.path.expanduser(shim_dir))
    os.makedirs(shim_dir, exist_ok=True)
    py = sys.executable.replace("\\", "/")
    launcher = os.path.join(REPO_DIR, "ntw.py").replace("\\", "/")
    cfg_arg_sh = f' --config "{os.path.abspath(config_path).replace(chr(92), "/")}"' if config_path else ""
    cfg_arg_cmd = f' --config "{os.path.abspath(config_path)}"' if config_path else ""
    tools = [t.strip() for t in tools_csv.split(",") if t.strip()]
    created = []
    for tool in tools:
        sh_path = os.path.join(shim_dir, tool)
        with open(sh_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(
                f'#!/usr/bin/env sh\n'
                f'export NEVERTWICE_SHIM_DIR="{shim_dir.replace(chr(92), "/")}"\n'
                f'exec "{py}" "{launcher}" exec{cfg_arg_sh} -- {tool} "$@"\n'
            )
        try:
            os.chmod(sh_path, os.stat(sh_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            pass
        created.append(sh_path)
        if os.name == "nt":
            cmd_path = os.path.join(shim_dir, f"{tool}.cmd")
            with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as f:
                f.write(
                    f'@echo off\r\n'
                    f'set "NEVERTWICE_SHIM_DIR={shim_dir}"\r\n'
                    f'"{sys.executable}" "{os.path.join(REPO_DIR, "ntw.py")}" exec{cfg_arg_cmd} -- {tool} %*\r\n'
                )
            created.append(cmd_path)
    print(f"created {len(created)} shim file(s) in {shim_dir}")
    print(f'Prepend to PATH: export PATH="{shim_dir.replace(chr(92), "/")}:$PATH"')
    return 0


def run_git_check_staged(repo_dir=".", config_path=None):
    """Inspect staged git diff against `file_write` rules (used by `.git/hooks/pre-commit`)."""
    repo_dir = os.path.abspath(repo_dir)
    proc = subprocess.run(["git", "diff", "--cached", "--unified=0", "--no-color"],
                          cwd=repo_dir, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        return 0  # fail-open if git diff unavailable
    by_file = {}
    cur_file = None
    for line in proc.stdout.splitlines():
        m = DIFF_FILE_RE.match(line)
        if m:
            cur_file = m.group(1)
            by_file.setdefault(cur_file, [])
        elif cur_file and line.startswith("+") and not line.startswith("+++"):
            by_file[cur_file].append(line[1:])
    guard = Guard(config_path=config_path, client="git-hook")
    blocked = False
    for path, added_lines in by_file.items():
        d = guard.check_file_write(path, "\n".join(added_lines), cwd=repo_dir)
        if d.blocked:
            print(f"[pre-commit: {path}]\n{d.text}", file=sys.stderr)
            blocked = True
        elif d.kind == "warn":
            print(f"[pre-commit: {path}]\n{d.text}", file=sys.stderr)
    return 1 if blocked else 0


def install_git_hook(repo_dir=".", config_path=None):
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    hooks_dir = os.path.join(repo_dir, ".git", "hooks")
    if not os.path.isdir(hooks_dir):
        print(f"not a git repository (missing {hooks_dir})", file=sys.stderr)
        return 2
    py = sys.executable.replace("\\", "/")
    launcher = os.path.join(REPO_DIR, "ntw.py").replace("\\", "/")
    cfg_arg = f' --config "{os.path.abspath(config_path).replace(chr(92), "/")}"' if config_path else ""
    hook_path = os.path.join(hooks_dir, "pre-commit")
    marker = "# nevertwice-managed-pre-commit"
    if os.path.exists(hook_path):
        with open(hook_path, encoding="utf-8", errors="replace") as hf:
            existing = hf.read()
        if marker not in existing:
            bak = f"{hook_path}.bak-nevertwice-{datetime.datetime.now():%Y%m%d-%H%M%S}"
            shutil.copy2(hook_path, bak)
            print(f"backup: {bak}")
    script = (
        f"#!/usr/bin/env sh\n{marker}\n"
        f'exec "{py}" "{launcher}" git-hook check-staged --repo "{repo_dir.replace(chr(92), "/")}"{cfg_arg}\n'
    )
    with open(hook_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    try:
        os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    print(f"installed pre-commit hook -> {hook_path}")
    return 0
