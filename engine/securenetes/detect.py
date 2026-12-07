"""Auto-switch: look at a company's folder, work out which kinds of infrastructure it has,
and switch on the packs that fit. One core, many packs:

    kubernetes  -> K8s rules, attack graph, choke points, mirror
    cicd        -> pipeline rules (OWASP CI/CD Top 10)
    deps        -> JS / PHP / Python dependency advisories and safe bumps
    databases   -> exposed / unauthenticated DB rules (inside the Kubernetes pack)
    containers  -> Dockerfile / image checks (Trivy)
    cloud, windows-ad, hosts, iot -> detected; heal plan ready; detection waits for the collector

A pack that is detected but has no collector yet is reported honestly, with its heal plan.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".terraform", "dist", "build"}
DEP_FILES = {"package-lock.json", "package.json", "composer.lock", "requirements.txt", "poetry.lock", "Pipfile.lock"}
CI_FILES = {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".drone.yml"}

# packs that Securenetes can scan today, and packs that wait for a collector
SCANNABLE = ("kubernetes", "cicd", "deps", "databases", "containers")
COLLECTOR = {
    "cloud": "Cartography import (AWS/GCP/Azure IAM, storage, network)",
    "windows-ad": "PingCastle / ADRecon / BloodHound export import",
    "hosts": "osquery / Wazuh agent inventory",
    "iot": "network asset inventory with default-credential checks",
}


@dataclass
class Profile:
    packs: dict[str, list[str]] = field(default_factory=dict)   # pack -> evidence files

    def add(self, pack: str, path: Path) -> None:
        self.packs.setdefault(pack, [])
        if len(self.packs[pack]) < 5:
            self.packs[pack].append(str(path))

    @property
    def size(self) -> str:
        n = len(self.packs)
        if n >= 5 or "windows-ad" in self.packs:
            return "infra"
        return "business" if n >= 3 else "startup"


def _walk(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if p.is_file() and not (set(p.relative_to(root).parts[:-1]) & SKIP_DIRS):
            yield p


def _head(p: Path, n: int = 4096) -> str:
    try:
        return p.read_text(errors="ignore")[:n]
    except OSError:
        return ""


def classify(p: Path) -> list[str]:
    """Which packs a single file is evidence for."""
    name, suf, parts = p.name, p.suffix.lower(), p.parts
    out = []
    if name in DEP_FILES:
        out.append("deps")
    if name in CI_FILES or (".github" in parts and "workflows" in parts and suf in (".yml", ".yaml")):
        out.append("cicd")
        return out
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name in ("docker-compose.yml", "compose.yaml"):
        out.append("containers")
    if name == "Chart.yaml":
        out.append("kubernetes")
    elif suf in (".yml", ".yaml"):
        head = _head(p)
        if "apiVersion:" in head and "kind:" in head:
            out.append("kubernetes")
        elif "AWSTemplateFormatVersion" in head:
            out.append("cloud")
        elif "hosts:" in head and ("tasks:" in head or "roles:" in head):
            out.append("hosts")                       # Ansible playbook
    if suf in (".tf", ".bicep") or name in ("Pulumi.yaml", "cdk.json"):
        out.append("cloud")
    if name in ("sshd_config", "inventory", "hosts.ini") or name.endswith(".service"):
        out.append("hosts")
    if (name.startswith("ad_hc_") and suf == ".xml") or name.startswith("ADRecon"):
        out.append("windows-ad")
    elif suf == ".json" and name.split("_")[-1] in ("users.json", "computers.json", "groups.json", "domains.json"):
        try:
            if "meta" in json.loads(_head(p, 2_000_000)):
                out.append("windows-ad")                   # BloodHound collection
        except ValueError:
            pass
    if name in ("mosquitto.conf",) or suf in (".nmap",) or "iot" in name.lower() and suf in (".csv", ".json"):
        out.append("iot")
    return out


def detect(paths) -> Profile:
    prof = Profile()
    for root in paths:
        for p in _walk(Path(root)):
            for pack in classify(p):
                prof.add(pack, p)
    if "kubernetes" in prof.packs:
        from .loader import load_docs
        from .rules_db import db_engine
        try:
            for d in load_docs(paths):
                if db_engine(d):
                    prof.add("databases", Path(d.get("metadata", {}).get("name", "db")))
        except Exception:   # noqa: BLE001  (bad YAML is reported by the scan itself)
            pass
    return prof


def run(paths, prof: Profile, online: bool = False) -> dict:
    """Run every scannable pack that fits; list the rest with their heal plan."""
    from .graph import attack_paths, build_graph
    from .intel.heal import layers_for
    from .intel.techniques import TECHNIQUES
    from .loader import load_docs
    from .rules import scan
    out: dict = {"profile": prof.size, "packs": {}}
    if "kubernetes" in prof.packs:
        docs = load_docs(paths)
        out["packs"]["kubernetes"] = {"holes": len(scan(docs)), "attack_paths": len(attack_paths(build_graph(docs)))}
    if "cicd" in prof.packs:
        from . import cicd
        out["packs"]["cicd"] = {"holes": len(cicd.scan_pipelines(cicd.load_pipelines(paths)))}
    if "deps" in prof.packs:
        from . import deps
        found, pkgs, _ = deps.scan_dependencies(paths, lookup=None if online else (lambda p: {}))
        out["packs"]["deps"] = {"packages": len(pkgs), "holes": len(found), "checked_online": online}
    for pack in prof.packs:
        if pack in COLLECTOR:
            techs = [t for t in TECHNIQUES if t.domain == pack]
            out["packs"][pack] = {"status": "collector needed", "collector": COLLECTOR[pack],
                                  "techniques": len(techs),
                                  "heal_steps": sum(len(layers_for(t.id)) for t in techs)}
    return out
