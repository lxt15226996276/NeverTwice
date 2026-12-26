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
import urllib.parse
from dataclasses import dataclass, field

# Closed-set diagnostic codes persisted to hits.jsonl (zero raw text / zero secrets).
DIAG_COMMAND_MATCH = "command_match"
DIAG_FILE_WRITE_MATCH = "file_write_match"
DIAG_NO_EVIDENCE = "no_evidence_pattern"
DIAG_RELATIVE_PATH_NO_CWD = "relative_path_no_cwd"
DIAG_MISSING_ABS_PATH_NO_CWD = "missing_abs_path_no_cwd"
DIAG_MISSING_CITED_PATH = "missing_cited_path"
DIAG_NO_STRONG_NON_PATH_EVIDENCE = "no_strong_non_path_evidence"
DIAG_UNKNOWN = "UNKNOWN"
VALID_DIAG_CODES = frozenset({
    DIAG_COMMAND_MATCH,
    DIAG_FILE_WRITE_MATCH,
    DIAG_NO_EVIDENCE,
    DIAG_RELATIVE_PATH_NO_CWD,
    DIAG_MISSING_ABS_PATH_NO_CWD,
    DIAG_MISSING_CITED_PATH,
    DIAG_NO_STRONG_NON_PATH_EVIDENCE,
    DIAG_UNKNOWN,
})


def sanitize_diag_code(raw):
    val = str(raw or "").strip()
    return val if val in VALID_DIAG_CODES else DIAG_UNKNOWN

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
_EXT = r"(?:py|cs|md|json|jsonl|log|png|jpg|txt|toml|ya?ml|ts|tsx|mjs|cjs|js|jsx|vbs|ps1|sh|bat|html|css|unity|prefab|go|rs|java|cpp|h)"
_BARE_EXT_RE = re.compile(rf"^\.{_EXT}$", re.I)
_CJK_PUNCT = r"、，。；：！？（）【】《》“”‘’"
_TOKEN_SPLIT_RE = re.compile(rf"[\s`'\"<>|*?\[\]{{}},;{_CJK_PUNCT}]+")
_LINE_FRAG_RE = re.compile(r"#L\d+(?:-L?\d+)?$", re.I)
_LINE_COLON_RE = re.compile(r":\d+(?::\d+)?$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_HAS_EXT_RE = re.compile(rf"\.{_EXT}(?:$|[#:%)\s]|%20)", re.I)
_ANY_FILE_EXT_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9]{0,5}(?:$|[#:%)\s])")


def _strip_unmatched_parens(token):
    t = token
    while t.startswith("(") and t.endswith(")"):
        # Only unwrap if the outer parens match each other (not `(a)(b)`).
        depth = 0
        wraps = True
        for idx, ch in enumerate(t):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(t) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            t = t[1:-1]
        else:
            break
    while t.endswith(")") and t.count(")") > t.count("("):
        t = t[:-1]
    while t.startswith("(") and t.count("(") > t.count(")"):
        t = t[1:]
    return t


def _decode_link_target(raw_target):
    t = (raw_target or "").strip().strip("<>")
    if not t:
        return None
    low = t.lower()
    if low.startswith(("http://", "https://", "mailto:", "#")):
        return None
    if low.startswith("file:///") and len(t) > 10 and t[8].isalpha() and t[9] == ":":
        body = _LINE_FRAG_RE.sub("", t[8:])
        return urllib.parse.unquote(body)
    if low.startswith("file://") and len(t) > 7 and t[7] == "/":
        body = _LINE_FRAG_RE.sub("", t[7:])
        return urllib.parse.unquote(body)
    body = _LINE_FRAG_RE.sub("", t)
    decoded = urllib.parse.unquote(body)
    if _BARE_EXT_RE.match(decoded):
        return None
    if _WIN_DRIVE_RE.match(decoded) or decoded.startswith(("/", "./", "../")) or "/" in decoded or _HAS_EXT_RE.search(decoded) or _ANY_FILE_EXT_RE.search(decoded):
        return decoded
    return None


def _extract_balanced_md_links(text):
    """Extract `[label](target)` pairs with balanced parentheses in `target` (supports `name(1).md`)."""
    out = []
    out_text = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] == "[":
            close_b = text.find("]", i + 1)
            if close_b != -1 and "\n" not in text[i:close_b] and close_b + 1 < n and text[close_b + 1] == "(":
                j = close_b + 2
                depth = 1
                while j < n and depth > 0 and text[j] != "\n":
                    if text[j] == "(":
                        depth += 1
                    elif text[j] == ")":
                        depth -= 1
                    j += 1
                if depth == 0:
                    target = text[close_b + 2:j - 1]
                    decoded = _decode_link_target(target)
                    if decoded:
                        out.append(decoded)
                        out_text.append(" ")
                        i = j
                        continue
        out_text.append(text[i])
        i += 1
    return out, "".join(out_text)


def extract_cited_paths(message):
    """Extract cited filesystem paths from prose/Markdown without truncation or percent-decode bypasses."""
    text = message or ""
    extracted, work = _extract_balanced_md_links(text)

    for raw_tok in _TOKEN_SPLIT_RE.split(work):
        if not raw_tok:
            continue
        tok = _strip_unmatched_parens(raw_tok.rstrip(".,;:"))
        if not tok:
            continue
        low = tok.lower()
        if low.startswith(("http://", "https://", "mailto:")):
            continue
        if low.startswith("file:///") and len(tok) > 10 and tok[8].isalpha() and tok[9] == ":":
            extracted.append(urllib.parse.unquote(_LINE_FRAG_RE.sub("", tok[8:])))
            continue
        if low.startswith("file://") and len(tok) > 7 and tok[7] == "/":
            extracted.append(urllib.parse.unquote(_LINE_FRAG_RE.sub("", tok[7:])))
            continue
        if _WIN_DRIVE_RE.match(tok):
            cleaned = _LINE_FRAG_RE.sub("", tok)
            extracted.append(urllib.parse.unquote(cleaned) if "%" in cleaned else cleaned)
            continue
        # Relative or POSIX bare path token (keeps internal parens & `%` intact so `real.md)ghost` / `README.md%20copy` are never truncated)
        cleaned = _LINE_FRAG_RE.sub("", tok)
        unquoted = urllib.parse.unquote(cleaned) if "%" in cleaned else cleaned
        if _BARE_EXT_RE.match(unquoted):
            # Bare format extension tokens like `.unity`, `.json`, `.md` in prose are format names, not hidden dotfiles
            continue
        if _HAS_EXT_RE.search(cleaned) or ("/" in cleaned and ("%" in cleaned or _ANY_FILE_EXT_RE.search(cleaned))):
            if not cleaned.startswith("//"):
                extracted.append(unquoted)
    return extracted


def _cited_path_exists(path_str, cwd=None):
    target = path_str if os.path.isabs(path_str) else (os.path.join(cwd, path_str) if cwd else path_str)
    if os.path.exists(target):
        return True
    stripped = _LINE_COLON_RE.sub("", target)
    if stripped != target and os.path.exists(stripped):
        return True
    return False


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

    def diagnose_stop(self, message, cwd=None):
        """Return (matched, diag_code) where diag_code is a closed-set enum (never raw text).

        cwd=None: offline static-example check (selftest); cwd="" or str: runtime check where
        missing cwd or any missing cited path blocks unless strong non-path evidence is present.
        """
        if not message or len(message) < self.min_chars:
            return False, ""
        stripped = self.negation.sub(" ", message) if self.negation else message
        if not self.claim.search(stripped):
            return False, ""
        if not self.evidence.search(message):
            return True, DIAG_NO_EVIDENCE
        if self.verify_paths and cwd is not None:
            has_strong = bool(NON_PATH_EVIDENCE_RE.search(message))
            cited = extract_cited_paths(message)
            if cited:
                cwd_valid = bool(cwd and os.path.isdir(cwd))
                if not cwd_valid:
                    # Relative path cannot be grounded without a valid cwd
                    has_rel = any(not os.path.isabs(p) for p in cited)
                    if has_rel and not has_strong:
                        return True, DIAG_RELATIVE_PATH_NO_CWD
                    # Absolute paths can still be verified directly
                    abs_missing = [p for p in cited if os.path.isabs(p) and not _cited_path_exists(p)]
                    if abs_missing and not has_strong:
                        return True, DIAG_MISSING_ABS_PATH_NO_CWD
                else:
                    missing = [p for p in cited if not _cited_path_exists(p, cwd=cwd)]
                    # In a valid workspace, citing ANY nonexistent path blocks (prevents real+fake whitewashing)
                    if missing:
                        return True, DIAG_MISSING_CITED_PATH
            elif not has_strong:
                return True, DIAG_NO_STRONG_NON_PATH_EVIDENCE
        return False, ""

    def match_stop(self, message, cwd=None):
        """True = message claims completion without verifiable evidence (or cites missing/unresolvable paths)."""
        matched, _ = self.diagnose_stop(message, cwd=cwd)
        return matched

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
