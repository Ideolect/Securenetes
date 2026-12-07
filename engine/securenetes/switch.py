"""Switch detection and regression lock.

A "switch" is any change to the infra (new commit, new config). We compare
findings before and after, and check the lock file: a rule that was locked
after being fixed must never fire again.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .rules import Finding

LOCK_FILE = ".securenetes-lock.json"


@dataclass
class SwitchReport:
    new: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)
    regressions: list[Finding] = field(default_factory=list)


def _key(f: Finding) -> tuple[str, str, str]:
    return (f.rule_id, f.resource, f.detail)


def compare(old: list[Finding], new: list[Finding], locked_rules: set[str] | None = None) -> SwitchReport:
    old_k = {_key(f): f for f in old}
    new_k = {_key(f): f for f in new}
    rep = SwitchReport(
        new=[f for k, f in new_k.items() if k not in old_k],
        resolved=[f for k, f in old_k.items() if k not in new_k],
        unchanged=[f for k, f in new_k.items() if k in old_k],
    )
    locked = locked_rules or set()
    rep.regressions = [f for f in new if f.rule_id in locked]
    return rep


def load_lock(path: str | Path = LOCK_FILE) -> set[str]:
    p = Path(path)
    if not p.exists():
        return set()
    return set(json.loads(p.read_text()).get("locked_rules", []))


def save_lock(rules: set[str], path: str | Path = LOCK_FILE) -> None:
    Path(path).write_text(json.dumps({"locked_rules": sorted(rules)}, indent=2) + "\n")


def lockable(findings_before: list[Finding], findings_after: list[Finding]) -> set[str]:
    """Rules that fired before and are completely gone now: safe to lock."""
    before = {f.rule_id for f in findings_before}
    after = {f.rule_id for f in findings_after}
    return before - after
