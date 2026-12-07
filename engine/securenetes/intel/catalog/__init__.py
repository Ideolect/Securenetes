"""Growing tool catalog: packs of techniques, attack tools and heal tools as YAML.

Securenetes' knowledge grows day by day without code changes: drop a pack file in
this folder (or in a folder listed in $SECURENETES_CATALOG) and every attack tool in
it gets techniques, and every technique gets heal layers. A pack is refused if any
tool or technique would be left without a heal plan.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

from ..heal import HEAL_TOOLS, TECH_HEAL, HealTool
from ..techniques import BY_ID, TECHNIQUES, Technique

HERE = Path(__file__).parent

# name -> (tactic, scope, techniques, url, pack)
CATALOG_TOOLS: dict[str, tuple[str, str, tuple[str, ...], str, str]] = {}
PACKS: dict[str, dict] = {}


class CatalogError(ValueError):
    pass


def _dirs() -> list[Path]:
    extra = [Path(p) for p in os.environ.get("SECURENETES_CATALOG", "").split(os.pathsep) if p]
    return [HERE, *extra]


def load_pack(path: Path) -> dict:
    doc = yaml.safe_load(path.read_text()) or {}
    pack, domain = doc.get("pack") or path.stem, doc.get("domain", "kubernetes")
    gap = f"needs the {doc['collector']}" if doc.get("collector") else ""
    new_techs = []
    for t in doc.get("techniques", []):
        if t["id"] in BY_ID:
            continue
        new_techs.append(Technique(t["id"], t["name"], t["tactic"], (), t["approach"], t.get("detect", ""),
                                   gap, domain=domain))
    tools_new = {n: HealTool(n, v["layer"], v.get("url", ""), v.get("note", ""))
                 for n, v in (doc.get("heal_tools") or {}).items() if n not in HEAL_TOOLS}
    known_heal = set(HEAL_TOOLS) | set(tools_new)
    known_tech = set(BY_ID) | {t.id for t in new_techs}
    heal = doc.get("heal") or {}
    for tid, layers in heal.items():
        if tid not in known_tech:
            raise CatalogError(f"SOLUTION: add technique {tid} to the pack {path.name} before healing it.")
        for layer in layers:
            if len(layer) != 4 or layer[0] not in known_heal or layer[1] not in ("prevent", "detect", "respond"):
                raise CatalogError(f"SOLUTION: fix heal layer {layer!r} for {tid} in {path.name} "
                                   "([tool, prevent|detect|respond, auto|audit|approval, what]).")
            if layer[1] == "respond" and layer[2] != "approval":
                raise CatalogError(f"SOLUTION: respond steps need approval ({tid} in {path.name}).")
    for t in new_techs:
        if not any(layer[1] == "prevent" for layer in heal.get(t.id) or []):
            raise CatalogError(f"SOLUTION: give technique {t.id} heal layers in {path.name}, "
                               "at least one that prevents it.")
    tools = {}
    for name, v in (doc.get("attack_tools") or {}).items():
        techs = tuple(v.get("techniques") or ())
        missing = [t for t in techs if t not in known_tech]
        if not techs or missing:
            raise CatalogError(f"SOLUTION: map tool {name} in {path.name} to known techniques "
                               f"(unknown: {', '.join(missing) or 'none given'}).")
        tools[name] = (v.get("tactic", ""), domain, techs, v.get("url", ""), pack)
    # all checks passed: apply
    TECHNIQUES.extend(new_techs)
    BY_ID.update({t.id: t for t in new_techs})
    HEAL_TOOLS.update(tools_new)
    for tid, layers in heal.items():
        TECH_HEAL[tid] = TECH_HEAL.get(tid, []) + [tuple(x) for x in layers]
    CATALOG_TOOLS.update(tools)
    info = {"pack": pack, "domain": domain, "file": str(path), "techniques": len(new_techs),
            "attack_tools": len(tools), "heal_tools": len(tools_new)}
    PACKS[pack] = info
    return info


def load_all() -> dict[str, dict]:
    for d in _dirs():
        for path in sorted(d.glob("*.yaml")):
            if path.stem not in PACKS and (yaml.safe_load(path.read_text()) or {}).get("pack", path.stem) not in PACKS:
                load_pack(path)
    return PACKS


load_all()
