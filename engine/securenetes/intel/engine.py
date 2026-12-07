"""Cyber intelligence: turn findings + attack paths into "how they'd attack, how we heal".

For every ATT&CK technique:
  open    a finding in THIS infra gives the attacker the precondition -> heal list
  closed  Securenetes checks the precondition and found nothing
  gap     no rule checks it yet (shown so coverage is honest)
"""
from __future__ import annotations

from collections import defaultdict

from ..graph import INTERNET
from ..rules import RULES_BY_ID, Finding
from .techniques import TECHNIQUES as TECHNIQUES  # re-exported for the CLI
from .heal import EXTRA_ATTACK_TOOLS, layers_for
from .techniques import BY_ID, TECHNIQUES
from .tools import SOURCE_ENTRIES, TOOLS
from .catalog import CATALOG_TOOLS, PACKS  # noqa: E402  (growing YAML packs: IoT, ...)

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def tools_for(technique_id: str) -> list[str]:
    names = [n for n, (_, _, techs) in TOOLS.items() if technique_id in techs]
    names += [n for n, (_, techs) in EXTRA_ATTACK_TOOLS.items() if technique_id in techs]
    names += [n for n, (_, _, techs, _, _) in CATALOG_TOOLS.items() if technique_id in techs]
    return sorted(set(names), key=str.lower)


def analyze(findings: list[Finding]) -> list[dict]:
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_rule[f.rule_id].append(f)
    out = []
    for t in TECHNIQUES:
        seen, enabling = set(), []
        for f in (f for r in t.blocked_by for f in by_rule.get(r, [])):
            if (f.rule_id, f.resource) not in seen:   # one line per hole, not per detail
                seen.add((f.rule_id, f.resource))
                enabling.append(f)
        status = "gap" if not t.blocked_by else ("open" if enabling else "closed")
        rules_hit = sorted({f.rule_id for f in enabling})
        out.append({
            "id": t.id, "name": t.name, "tactic": t.tactic, "status": status,
            "approach": t.approach,
            "enabled_by": [{"rule": f.rule_id, "resource": f.resource, "detail": f.detail} for f in enabling],
            "heal_auto": [r for r in rules_hit if RULES_BY_ID[r].fix],
            "heal_manual": [{"rule": r, "solution": RULES_BY_ID[r].solution} for r in rules_hit
                            if not RULES_BY_ID[r].fix],
            "detect": t.detect, "gap": t.gap,
            "max_severity": max((f.severity for f in enabling), key=SEV.get, default=""),
            "tools": tools_for(t.id),
            "heal_layers": layers_for(t.id),
        })
    order = {"open": 0, "gap": 1, "closed": 2}
    return sorted(out, key=lambda r: (order[r["status"]], -SEV.get(r["max_severity"], 0), r["id"]))


def explain_path(path: list[str], edge_labels: dict[tuple[str, str], str]) -> list[dict]:
    """Name the ATT&CK technique behind each hop of an attack path."""
    hops = []
    for a, b in zip(path, path[1:]):
        label = edge_labels.get((a, b), "")
        if a == INTERNET and label == "is granted":
            techs = ["T1133", "T1078"]   # anonymous binding: no login needed at all
        else:
            techs = [t.id for t in TECHNIQUES if label in t.hops]
        hops.append({"from": a, "to": b, "edge": label, "techniques": techs})
    return hops


def tool_coverage() -> dict:
    """Every tool: does it have a heal plan (all its techniques have heal layers), and is it detected today
    (all its techniques have Securenetes rules) or does it wait for a domain collector?"""
    scopes: dict[str, int] = defaultdict(int)
    defended, partial, healed, waiting = [], [], [], defaultdict(list)
    for name, (_, scope, techs) in TOOLS.items():
        scopes[scope] += 1
        if techs and all(layers_for(t) for t in techs):
            healed.append(name)
        if not techs:
            continue
        gaps = [t for t in techs if not BY_ID[t].blocked_by or BY_ID[t].gap]
        for t in gaps:
            if BY_ID[t].domain != "kubernetes":
                waiting[BY_ID[t].domain].append(name)
        if scope == "k8s":
            k8s_gaps = [t for t in gaps if BY_ID[t].domain == "kubernetes"]
            (partial if k8s_gaps else defended).append(name)
    return {"source_entries": SOURCE_ENTRIES, "unique_tools": len(TOOLS), "by_scope": dict(scopes),
            "tools_with_heal_plan": len(healed),
            "catalog_packs": {p: i["attack_tools"] for p, i in PACKS.items()},
            "catalog_tools": len(CATALOG_TOOLS),
            "catalog_tools_with_heal_plan": sum(all(layers_for(t) for t in v[2]) for v in CATALOG_TOOLS.values()),
            "k8s_tools_fully_mapped": sorted(defended), "k8s_tools_with_gaps": sorted(partial),
            "detection_waits_for_collector": {d: sorted(set(v)) for d, v in sorted(waiting.items())}}


def tool_report(name: str, findings: list[Finding]) -> dict:
    match = next((n for n in TOOLS if n.lower() == name.lower()), None)
    if match:
        tactic, scope, techs = TOOLS[match]
    else:
        match = next((n for n in EXTRA_ATTACK_TOOLS if n.lower() == name.lower()), None)
        if match:
            scope, techs = EXTRA_ATTACK_TOOLS[match]
            tactic = "Exploit development" if scope == "exploit-dev" else "Reconnaissance / Initial Access"
        else:
            match = next((n for n in CATALOG_TOOLS if n.lower() == name.lower()), None)
            if not match:
                raise KeyError(name)
            tactic, scope, techs, _, _ = CATALOG_TOOLS[match]
    rows = {r["id"]: r for r in analyze(findings)}
    return {"tool": match, "tactic": tactic, "scope": scope,
            "techniques": [rows[t] for t in techs]}
