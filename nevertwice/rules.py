# -*- coding: utf-8 -*-
"""Rule loading and matching.

Two rule kinds:
  kind = "command"  - checked on PreToolUse against the shell command text.
  kind = "stop"     - checked when the agent tries to end its turn, against its final message.

Every rule MUST ship `counterexamples` (must trigger) and `negatives` (must not trigger);
`nevertwice selftest` replays all of them. A rule without examples fails to load.
"""
import re
import tomllib
from dataclasses import dataclass, field

QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
VALID_KINDS = {"command", "stop"}
VALID_ACTIONS = {"command": {"deny", "warn"}, "stop": {"block", "warn"}}


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    title: str
    kind: str
    action: str
    fix: str
    source: str = ""
    clients: list = field(default_factory=list)
    counterexamples: list = field(default_factory=list)
    negatives: list = field(default_factory=list)
    strip_quotes: bool = False
    pattern: re.Pattern = None
    unless: re.Pattern = None
    claim: re.Pattern = None
    negation: re.Pattern = None
    evidence: re.Pattern = None
    min_chars: int = 0
    origin: str = ""

    def applies_to(self, client):
        return not self.clients or client in self.clients

    # ---- matching -------------------------------------------------------
    def match_command(self, command):
        text = QUOTED.sub("''", command) if self.strip_quotes else command
        if not self.pattern.search(text):
            return False
        return not (self.unless and self.unless.search(command))

    def match_stop(self, message):
        """True = message claims completion without any evidence marker."""
        if not message or len(message) < self.min_chars:
            return False
        stripped = self.negation.sub(" ", message) if self.negation else message
        if not self.claim.search(stripped):
            return False
        return not self.evidence.search(message)

    def matches(self, sample):
        return self.match_command(sample) if self.kind == "command" else self.match_stop(sample)


def _rx(value, flags=re.I | re.M):
    return re.compile(value, flags) if value else None


def parse_rule(d, origin=""):
    rid = d.get("id", "?")
    kind = d.get("kind", "command")
    if kind not in VALID_KINDS:
        raise RuleError(f"{rid}: unknown kind {kind!r}")
    action = d.get("action", "deny" if kind == "command" else "block")
    if action not in VALID_ACTIONS[kind]:
        raise RuleError(f"{rid}: action {action!r} invalid for kind {kind}")
    for key in ("id", "title", "fix"):
        if not d.get(key):
            raise RuleError(f"{rid}: missing {key}")
    if not d.get("counterexamples") or not d.get("negatives"):
        raise RuleError(f"{rid}: counterexamples and negatives are mandatory")
    r = Rule(id=rid, title=d["title"], kind=kind, action=action, fix=d["fix"],
             source=d.get("source", ""), clients=list(d.get("clients", [])),
             counterexamples=list(d["counterexamples"]), negatives=list(d["negatives"]),
             strip_quotes=bool(d.get("strip_quotes", False)), min_chars=int(d.get("min_chars", 0)),
             origin=origin)
    try:
        if kind == "command":
            if not d.get("pattern"):
                raise RuleError(f"{rid}: command rule needs pattern")
            r.pattern, r.unless = _rx(d["pattern"]), _rx(d.get("unless"), re.I)
        else:
            if not d.get("claim") or not d.get("evidence"):
                raise RuleError(f"{rid}: stop rule needs claim and evidence")
            r.claim, r.negation, r.evidence = _rx(d["claim"]), _rx(d.get("negation")), _rx(d["evidence"])
    except re.error as e:
        raise RuleError(f"{rid}: bad regex: {e}") from e
    return r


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
