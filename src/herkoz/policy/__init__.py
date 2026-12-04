"""Policy engine: ordered YAML rules, first match wins, default ask.

An invalid policy refuses to load: a misspelt rule that silently never matches is a hole.
"""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

DEFAULT = Path(__file__).with_name("default.yaml")
DECISIONS = {"allow", "ask", "deny", "pass"}
CHOICES = {"taint": {"secret", "untrusted"}, "sinks": {"egress", "write_outside"}}
FLAGS = {"denied", "degraded", "secret_path", "pin_changed"}


class PolicyError(ValueError):
    """The policy file is missing or invalid."""


@dataclass(frozen=True)
class Call:
    tool: str
    args: str
    taint: set[str]
    sinks: set[str]
    denied: bool
    degraded: bool
    secret_path: bool
    pin_changed: bool = False


@dataclass(frozen=True)
class Rule:
    id: str
    when: dict
    decision: str
    reason: str = ""

    def matches(self, call: Call) -> bool:
        for key, want in self.when.items():
            if key == "tools":
                ok = any(fnmatchcase(call.tool, t) for t in want)
            elif key == "args":
                ok = want.search(call.args) is not None
            elif key in CHOICES:
                ok = not getattr(call, key).isdisjoint(want)
            else:
                ok = getattr(call, key) == want
            if not ok:
                return False
        return True


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    default: str

    def decide(self, call: Call) -> Rule:
        for rule in self.rules:
            if rule.matches(call):
                return rule
        return Rule("default", {}, self.default, "no rule matched")


class _Loader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys (YAML would keep only the last one)."""

    def construct_mapping(self, node, deep=False):
        keys = [repr(self.construct_object(k, deep=True)) for k, _ in node.value]
        _need(len(keys) == len(set(keys)), f"duplicate key near line {node.start_mark.line + 1}")
        return super().construct_mapping(node, deep)


def _need(ok: bool, msg: str) -> None:
    if not ok:
        raise PolicyError(msg)


def _when(rule_id: str, raw) -> dict:
    _need(isinstance(raw, dict) and bool(raw), f"rule {rule_id}: `when` needs a condition")
    out = {}
    for key, v in raw.items():
        where = f"rule {rule_id}: {key}"
        if key in FLAGS:
            _need(isinstance(v, bool), f"{where} must be true or false")
        elif key == "args":
            _need(isinstance(v, str), f"{where} must be a regex string")
            try:
                v = re.compile(v)
            except re.error as e:
                raise PolicyError(f"{where}: {e}") from None
        elif key == "tools" or key in CHOICES:
            _need(isinstance(v, list) and bool(v), f"{where} must be a non-empty list")
            _need(all(isinstance(x, str) for x in v), f"{where} must hold strings")
            _need(key == "tools" or set(v) <= CHOICES[key], f"{where}: unknown value")
        else:
            raise PolicyError(f"{where}: unknown condition")
        out[key] = v
    return out


def load(path: Path) -> Policy:
    try:
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise PolicyError(f"cannot load policy {path}: {e}") from None
    _need(isinstance(doc, dict) and set(doc) <= {"default", "rules"}, "expected default and rules")
    default = doc.get("default", "ask")
    _need(default in ("ask", "deny"), "default must be ask or deny")
    raw_rules = doc.get("rules")
    _need(isinstance(raw_rules, list) and bool(raw_rules), "rules must be a non-empty list")
    rules: list[Rule] = []
    for r in raw_rules:
        _need(isinstance(r, dict) and isinstance(r.get("id"), str), "every rule needs an id")
        rid, reason, decision = r["id"], r.get("reason", ""), r.get("decision")
        _need(set(r) <= {"id", "when", "decision", "reason"}, f"rule {rid}: unknown key")
        _need(isinstance(decision, str) and decision in DECISIONS, f"rule {rid}: bad decision")
        _need(isinstance(reason, str), f"rule {rid}: reason must be a string")
        _need(rid not in {x.id for x in rules}, f"rule {rid}: duplicate id")
        rules.append(Rule(rid, _when(rid, r.get("when")), decision, reason))
    return Policy(tuple(rules), default)
