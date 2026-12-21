# -*- coding: utf-8 -*-
"""Configuration loading (nevertwice.toml).

All relative paths inside a config file resolve against the config file's directory.
`~` and environment variables are expanded. Missing config = built-in defaults.
"""
import os
import tomllib
from dataclasses import dataclass, field

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(PKG_DIR)
BUILTIN_PACKS = os.path.join(PKG_DIR, "rulepacks")
DEFAULT_PACKS = ["core-shell", "file-safety", "evidence"]
DEFAULT_HOOK_TIMEOUT_MS = 500


def expand(path, base):
    if not path:
        return path
    p = os.path.expandvars(os.path.expanduser(str(path)))
    if not os.path.isabs(p):
        p = os.path.join(base, p)
    return os.path.normpath(p)


@dataclass
class Workspace:
    name: str
    path: str


@dataclass
class Config:
    base_dir: str
    ledger_dir: str
    workspaces: list = field(default_factory=list)
    packs: list = field(default_factory=lambda: list(DEFAULT_PACKS))
    extra_rule_files: list = field(default_factory=list)
    disabled: list = field(default_factory=list)
    compile: dict = field(default_factory=dict)
    inventory: dict = field(default_factory=dict)
    custom_adapters: dict = field(default_factory=dict)
    lang: str = "auto"   # "auto" | "zh" | "en"
    debug: bool = False
    hook_timeout_ms: int = DEFAULT_HOOK_TIMEOUT_MS
    source: str = ""

    def workspace_of(self, cwd):
        norm = (cwd or "").replace("\\", "/").lower().rstrip("/")
        best = None
        for ws in self.workspaces:
            pre = ws.path.replace("\\", "/").lower().rstrip("/")
            if norm == pre or norm.startswith(pre + "/"):
                if best is None or len(pre) > len(best[0]):
                    best = (pre, ws.name)
        return best[1] if best else "other"

    def pack_paths(self):
        out = []
        for p in self.packs:
            if p.endswith(".toml") or "/" in p or "\\" in p:
                out.append(expand(p, self.base_dir))
            else:
                out.append(os.path.join(BUILTIN_PACKS, p + ".toml"))
        return out + list(self.extra_rule_files)


def load(path=None):
    """Load config from explicit path, $NEVERTWICE_CONFIG, or return defaults."""
    path = path or os.environ.get("NEVERTWICE_CONFIG")
    if not path:
        base = os.getcwd()
        return Config(base_dir=base, ledger_dir=os.path.join(base, ".nevertwice", "ledger"))
    path = os.path.abspath(os.path.expanduser(path))
    base = os.path.dirname(path)
    with open(path, "rb") as f:
        data = tomllib.load(f)
    rt = data.get("runtime", {})
    rules = data.get("rules", {})
    lang = str(rt.get("lang", "auto")).lower()
    if lang not in ("auto", "zh", "en"):
        lang = "auto"
    raw_timeout = rt.get("hook_timeout_ms", DEFAULT_HOOK_TIMEOUT_MS)
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int) or raw_timeout < 0:
        raw_timeout = DEFAULT_HOOK_TIMEOUT_MS
    cfg = Config(
        base_dir=base,
        ledger_dir=expand(rt.get("ledger_dir", "./ledger"), base),
        workspaces=[Workspace(w["name"], expand(w["path"], base)) for w in data.get("workspaces", [])],
        packs=rules.get("packs", list(DEFAULT_PACKS)),
        extra_rule_files=[expand(p, base) for p in rules.get("extra", [])],
        disabled=list(rules.get("disabled", [])),
        compile=data.get("compile", {}),
        inventory=data.get("inventory", {}),
        custom_adapters=dict(data.get("adapters", {})),
        lang=lang,
        debug=bool(rt.get("debug", False)),
        hook_timeout_ms=raw_timeout,
        source=path,
    )
    return cfg
