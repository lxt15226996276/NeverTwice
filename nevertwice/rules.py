# -*- coding: utf-8 -*-
"""Rule loading and matching.

Three rule kinds:
  kind = "command"     - checked on PreToolUse / CLI / SDK / MCP against shell command text.
  kind = "file_write"  - checked on PreToolUse / Git pre-commit / SDK / MCP against target path + content.
  kind = "stop"        - checked when the agent ends its turn, against its final message (+ grounded paths).

Every rule MUST ship `counterexamples` (must trigger) and `negatives` (must not trigger);
`nevertwice selftest` replays all of them. A rule without examples fails to load.
"""
import datetime
import os
import posixpath
import re
import time
import tomllib
from dataclasses import dataclass, field

QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
DOTGIT_SHORTNAME_RE = re.compile(r"^git~\d+$", re.I)
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
VALID_KINDS = {"command", "file_write", "stop"}
VALID_ACTIONS = {
    "command": {"deny", "warn"},
    "file_write": {"deny", "warn"},
    "stop": {"block", "warn"},
}

# W2-06: Only strong verifiable non-path evidence (explicit exit code with numeric status or >=7-hex hash)
# may bypass path verification; bare words ("截图"/"日志"/"sha256") and bare counts ("1/1"/"999 passed") do NOT.
NON_PATH_EVIDENCE_RE = re.compile(
    r"exit\s*(?:code)?\s*[=:]?\s*-?\d|退出码\s*[=:]?\s*-?\d|Command exited with code\s*-?\d|"
    r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,64}\b",
    re.I,
)
_EXT = r"(?:py|cs|md|json|jsonl|log|png|jpg|txt|toml|ya?ml|ts|tsx|js|jsx|html|css|unity|prefab|go|rs|java|cpp|h)"
CITED_PATH_RE = re.compile(
    rf"(?:[A-Za-z]:[\\/][^\s`'\"<>|*?]+|(?:\.{{1,2}}/)?[\w.-]+(?:/[\w.-]+)+\.{_EXT}\b|\b[\w-]+\.{_EXT}\b)",
    re.I,
)


class RuleError(ValueError):
    pass


def prefers_english(lang, sample=""):
    if lang == "en":
        return True
    if lang == "zh":
        return False
    return not bool(CJK_RE.search(sample or ""))


@dataclass
class Rule:
    id: str
    title: str
    kind: str
    action: str
    fix: str
    title_en: str = ""
    fix_en: str = ""
    source: str = ""
    born_from_case: str = ""
    target_weakness: str = ""
    review_ttl_days: int = 0
    last_reviewed: str = ""
    clients: list = field(default_factory=list)
    counterexamples: list = field(default_factory=list)
    negatives: list = field(default_factory=list)
    strip_quotes: bool = False
    pattern: re.Pattern = None
    path_pattern: re.Pattern = None
    content_pattern: re.Pattern = None
    unless: re.Pattern = None
    unless_path: re.Pattern = None
    claim: re.Pattern = None
    negation: re.Pattern = None
    evidence: re.Pattern = None
    verify_paths: bool = False
    min_chars: int = 0
    origin: str = ""

    def applies_to(self, client):
        return not self.clients or client in self.clients

    def localized(self, lang="auto", sample=""):
        if prefers_english(lang, sample) and self.fix_en:
            return (self.title_en or self.title), self.fix_en, True
        return self.title, self.fix, False

    # ---- matching -------------------------------------------------------
    def match_command(self, command):
        if not command or not self.pattern:
            return False
        text = QUOTED.sub("''", command) if self.strip_quotes else command
        if not self.pattern.search(text):
            return False
        return not (self.unless and self.unless.search(command))

    def match_file_write(self, file_path="", content=""):
        norm_path = _normalize_write_path(file_path)
        body = content or ""
        if not norm_path and not body:
            return False
        if self.path_pattern and not self.path_pattern.search(norm_path):
            return False
        if self.unless_path and norm_path and self.unless_path.search(norm_path):
            return False
        if self.content_pattern:
            matched_unexempt = False
            for m in self.content_pattern.finditer(body):
                line_start = body.rfind("\n", 0, m.start()) + 1
                line_end = body.find("\n", m.end())
                if line_end == -1:
                    line_end = len(body)
                line = body[line_start:line_end]
                if not (self.unless and self.unless.search(line)):
                    matched_unexempt = True
                    break
            if not matched_unexempt:
                return False
        elif self.unless and norm_path and self.unless.search(norm_path):
            return False
        return bool(self.path_pattern or self.content_pattern)

    def match_stop(self, message, cwd=None):
        """True = message claims completion without verifiable evidence (or cites missing/unresolvable paths).

        cwd=None: offline static-example check (selftest); cwd="" or str: runtime check where
        missing cwd or any missing cited path blocks unless strong non-path evidence is present.
        """
        if not message or len(message) < self.min_chars:
            return False
        stripped = self.negation.sub(" ", message) if self.negation else message
        if not self.claim.search(stripped):
            return False
        if not self.evidence.search(message):
            return True
        if self.verify_paths and cwd is not None:
            has_strong = bool(NON_PATH_EVIDENCE_RE.search(message))
            cited = [p.rstrip(".,;:)]}，。；：）》") for p in CITED_PATH_RE.findall(message)]
            if cited:
                cwd_valid = bool(cwd and os.path.isdir(cwd))
                if not cwd_valid:
                    # Relative path cannot be grounded without a valid cwd
                    has_rel = any(not os.path.isabs(p) for p in cited)
                    if has_rel and not has_strong:
                        return True
                    # Absolute paths can still be verified directly
                    abs_missing = [p for p in cited if os.path.isabs(p) and not os.path.exists(p)]
                    if abs_missing and not has_strong:
                        return True
                else:
                    missing = [
                        p for p in cited
                        if not os.path.exists(p if os.path.isabs(p) else os.path.join(cwd, p))
                    ]
                    # In a valid workspace, citing ANY nonexistent path blocks (prevents real+fake whitewashing)
                    if missing:
                        return True
            elif not has_strong:
                return True
        return False

    def matches(self, sample):
        if self.kind == "command":
            return self.match_command(sample)
        if self.kind == "file_write":
            path, content = sample.split("::", 1) if "::" in sample else (sample, "")
            return self.match_file_write(path, content)
        return self.match_stop(sample, cwd=None)


def _normalize_write_path(file_path):
    raw = (file_path or "").replace("\\", "/").strip()
    if not raw:
        return ""
    parts = []
    for idx, seg in enumerate(raw.split("/")):
        if seg in ("", ".", ".."):
            parts.append(seg)
            continue
        # Preserve Windows drive letter such as "D:" on first segment
        if idx == 0 and len(seg) == 2 and seg[1] == ":" and seg[0].isalpha():
            parts.append(seg)
            continue
        cleaned = seg.rstrip(". ") or seg
        if DOTGIT_SHORTNAME_RE.match(cleaned):
            cleaned = ".git"
        parts.append(cleaned)
    joined = "/".join(parts)
    norm = posixpath.normpath(joined)
    return "" if norm == "." and not raw.startswith(".") else norm


def _rx(value, flags=re.I | re.M):
    return re.compile(value, flags) if value else None


def parse_rule(d, origin=""):
    rid = d.get("id", "?")
    kind = d.get("kind", "command")
    if kind not in VALID_KINDS:
        raise RuleError(f"{rid}: unknown kind {kind!r}")
    default_action = "block" if kind == "stop" else "deny"
    action = d.get("action", default_action)
    if action not in VALID_ACTIONS[kind]:
        raise RuleError(f"{rid}: action {action!r} invalid for kind {kind}")
    for key in ("id", "title", "fix"):
        if not d.get(key):
            raise RuleError(f"{rid}: missing {key}")
    if not d.get("counterexamples") or not d.get("negatives"):
        raise RuleError(f"{rid}: counterexamples and negatives are mandatory")
    raw_ttl = d.get("review_ttl_days", 0)
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or raw_ttl < 0:
        raise RuleError(f"{rid}: review_ttl_days must be a non-negative integer")
    raw_reviewed = str(d.get("last_reviewed", "") or "").strip()
    if raw_reviewed:
        try:
            datetime.date.fromisoformat(raw_reviewed)
        except ValueError as e:
            raise RuleError(f"{rid}: invalid last_reviewed ISO date {raw_reviewed!r}") from e
    r = Rule(
        id=rid, title=d["title"], kind=kind, action=action, fix=d["fix"],
        title_en=d.get("title_en", ""), fix_en=d.get("fix_en", ""),
        source=d.get("source", ""),
        born_from_case=str(d.get("born_from_case", "") or "").strip(),
        target_weakness=str(d.get("target_weakness", "") or "").strip(),
        review_ttl_days=raw_ttl,
        last_reviewed=raw_reviewed,
        clients=list(d.get("clients", [])),
        counterexamples=list(d["counterexamples"]), negatives=list(d["negatives"]),
        strip_quotes=bool(d.get("strip_quotes", False)),
        verify_paths=bool(d.get("verify_paths", False)),
        min_chars=int(d.get("min_chars", 0)), origin=origin,
    )
    try:
        if kind == "command":
            if not d.get("pattern"):
                raise RuleError(f"{rid}: command rule needs pattern")
            r.pattern, r.unless = _rx(d["pattern"]), _rx(d.get("unless"), re.I)
        elif kind == "file_write":
            if not d.get("path_pattern") and not d.get("content_pattern"):
                raise RuleError(f"{rid}: file_write rule needs path_pattern or content_pattern")
            r.path_pattern = _rx(d.get("path_pattern"))
            r.content_pattern = _rx(d.get("content_pattern"))
            r.unless = _rx(d.get("unless"), re.I)
            r.unless_path = _rx(d.get("unless_path"), re.I)
        else:
            if not d.get("claim") or not d.get("evidence"):
                raise RuleError(f"{rid}: stop rule needs claim and evidence")
            r.claim, r.negation, r.evidence = _rx(d["claim"]), _rx(d.get("negation")), _rx(d["evidence"])
    except re.error as e:
        raise RuleError(f"{rid}: bad regex: {e}") from e
    return r


def benchmark_rule_latency(rule, budget_ms=50.0):
    """Measure worst-case regex evaluation latency (ms) across examples + adversarial padding.

    Catches catastrophic-backtracking (ReDoS) rules upfront in selftest/audit before they
    can hold Python's GIL inside a synchronous hook.
    Returns (max_ms, exceeded_budget, worst_label).
    """
    probes = []
    for idx, ex in enumerate(rule.counterexamples):
        probes.append((f"counterexample[{idx}]", ex))
    for idx, ex in enumerate(rule.negatives):
        probes.append((f"negative[{idx}]", ex))
    # Adversarial padding probes tuned to trigger nested-quantifier blowups without stalling healthy regexes
    if rule.kind == "file_write":
        probes.append(("pad_redos_a", "src/probe.py::" + ("a" * 24) + "!"))
        probes.append(("pad_long_path", ("dir/" * 60) + "file.py::" + ("x" * 4000)))
    elif rule.kind == "command":
        probes.append(("pad_redos_a", ("a" * 24) + "!"))
        probes.append(("pad_git_flags", "git" + (" -C sub" * 80) + " status " + ("x" * 2000)))
    else:
        probes.append(("pad_redos_a", ("a" * 24) + "!"))
        probes.append(("pad_long_stop", ("Done. " * 200) + ("x" * 2000)))

    max_ms = 0.0
    worst_label = ""
    for label, sample in probes:
        t0 = time.perf_counter()
        rule.matches(sample)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt > max_ms:
            max_ms = dt
            worst_label = label
    return round(max_ms, 2), max_ms > float(budget_ms), worst_label


def load_files(paths, disabled=()):
    rules, seen = [], {}
    for p in paths:
        with open(p, "rb") as f:
            data = tomllib.load(f)
        for d in data.get("rule", []):
            r = parse_rule(d, origin=p)
            if r.id in seen:
                raise RuleError(f"duplicate rule id {r.id} in {p} (first in {seen[r.id]})")
            seen[r.id] = p
            if r.id not in disabled:
                rules.append(r)
    return rules
