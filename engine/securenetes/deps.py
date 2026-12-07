"""Dependency scan: known-vulnerable packages in JavaScript, PHP and Python projects.

Reads lockfiles (exact versions, so no guessing):
  npm       package-lock.json (v1, v2, v3)
  Packagist composer.lock
  PyPI      requirements.txt (pinned ==), poetry.lock, Pipfile.lock

Advisories come from OSV (osv.dev), the open vulnerability database behind
GitHub, PyPA and others. The lookup is pluggable: tests and air-gapped runs
pass their own function. Only package names and versions leave the machine,
never code.

Heal: pinned requirements.txt lines are bumped to the first fixed version
(auto-fix, verified by re-checking). npm and composer bumps need the package
manager to rewrite the lockfile, so they are given as exact commands.
"""
from __future__ import annotations

import json
import re
import sys
import tomllib
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .rules import SEVERITY_ORDER, Finding

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
SKIP_DIRS = {"node_modules", "vendor", ".git", ".venv", "venv", "__pycache__"}


@dataclass(frozen=True)
class Package:
    ecosystem: str      # npm | Packagist | PyPI
    name: str
    version: str
    source: str         # lockfile path
    line: int = 0       # requirements.txt line (for the auto-fix)


# ---------- lockfile parsers ----------

def _npm(path: Path) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    pkgs = []
    for key, meta in (data.get("packages") or {}).items():       # lockfile v2/v3
        if not key or not isinstance(meta, dict) or meta.get("link"):
            continue
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        if meta.get("version"):
            pkgs.append(Package("npm", name, str(meta["version"]), str(path)))
    if not pkgs:                                                    # lockfile v1

        def walk(deps):
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    pkgs.append(Package("npm", name, str(meta["version"]), str(path)))
                    walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return pkgs


def _composer(path: Path) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [Package("Packagist", p["name"], str(p["version"]).lstrip("v"), str(path))
            for key in ("packages", "packages-dev") for p in data.get(key) or [] if p.get("name") and p.get("version")]


REQ_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+_-]+)\s*(;.*)?(#.*)?$")


def _requirements(path: Path) -> list[Package]:
    out = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = REQ_PIN.match(line)
        if m:
            out.append(Package("PyPI", m.group(1).lower(), m.group(3), str(path), i))
    return out


def _poetry(path: Path) -> list[Package]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return [Package("PyPI", p["name"].lower(), str(p["version"]), str(path))
            for p in data.get("package") or [] if p.get("name") and p.get("version")]


def _pipfile(path: Path) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [Package("PyPI", name.lower(), str(meta.get("version", "")).lstrip("="), str(path))
            for section in ("default", "develop") for name, meta in (data.get(section) or {}).items()
            if isinstance(meta, dict) and str(meta.get("version", "")).startswith("==")]


PARSERS: dict[str, Callable[[Path], list[Package]]] = {
    "package-lock.json": _npm, "composer.lock": _composer, "poetry.lock": _poetry, "Pipfile.lock": _pipfile,
}


def find_packages(paths) -> list[Package]:
    pkgs: list[Package] = []
    for root in map(Path, paths):
        files = [root] if root.is_file() else [f for f in sorted(root.rglob("*"))
                                                if f.is_file() and not SKIP_DIRS & set(f.parts)]
        for f in files:
            parser = PARSERS.get(f.name) or (_requirements if re.fullmatch(r"requirements.*\.txt", f.name) else None)
            if not parser:
                continue
            try:
                pkgs.extend(parser(f))
            except (ValueError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
                print(f"securenetes: skipped {f}: {exc.__class__.__name__}", file=sys.stderr)
    return list(dict.fromkeys(pkgs))


# ---------- advisories ----------

Advisory = dict   # {"id", "summary", "severity", "fixed": [versions], "aliases": [...]}
LOOKUP: Callable[[list[Package]], dict[tuple[str, str, str], list[Advisory]]] | None = None


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.loads(r.read())


def _severity(v: dict) -> str:
    db = (v.get("database_specific") or {}).get("severity", "")
    s = str(db).lower()
    return {"moderate": "medium"}.get(s, s) if s in ("low", "moderate", "medium", "high", "critical") else "high"


def _fixed(v: dict, pkg: Package) -> list[str]:
    out = []
    for aff in v.get("affected") or []:
        p = aff.get("package") or {}
        if p.get("ecosystem") != pkg.ecosystem or p.get("name", "").lower() != pkg.name.lower():
            continue
        for rng in aff.get("ranges") or []:
            out += [e["fixed"] for e in rng.get("events") or [] if "fixed" in e]
    return out


def osv_lookup(pkgs: list[Package], post=_post, get=_get) -> dict:
    results: dict[tuple[str, str, str], list[Advisory]] = {}
    details: dict[str, dict] = {}
    for start in range(0, len(pkgs), 500):   # OSV batch limit
        chunk = pkgs[start:start + 500]
        res = post(OSV_BATCH, {"queries": [{"package": {"ecosystem": p.ecosystem, "name": p.name},
                                            "version": p.version} for p in chunk]})
        for p, r in zip(chunk, res.get("results") or []):
            for v in r.get("vulns") or []:
                vid = v["id"]
                if vid not in details:
                    details[vid] = get(OSV_VULN + vid)
                d = details[vid]
                results.setdefault((p.ecosystem, p.name, p.version), []).append({
                    "id": vid, "aliases": d.get("aliases") or [], "summary": d.get("summary") or vid,
                    "severity": _severity(d), "fixed": _fixed(d, p)})
    return results


# ---------- findings + heal ----------

def _vkey(v: str):
    """Comparable key: numeric parts sort before text parts (1.2.0 < 1.10.0, 2.0.0-rc1 < 2.0.0 is not modelled)."""
    return tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"[.+-]", v) if x)


def _label(a: Advisory) -> str:
    return next((x for x in a["aliases"] if x.startswith("CVE-")), a["id"])


def unique_advisories(advs: list[Advisory]) -> list[Advisory]:
    """OSV lists the same hole under several ids (GHSA, PYSEC, CVE): keep one per hole."""
    seen: set[str] = set()
    out = []
    for a in advs:
        ids = {a["id"], *a["aliases"]}
        if ids & seen:
            continue
        seen |= ids
        out.append(a)
    return out


def version_fixing_all(advs: list[Advisory], current: str) -> str | None:
    """Smallest upgrade that fixes every advisory that has a fix (the max of the per-advisory lowest fixes)."""
    per = [lowest_fix(a["fixed"], current) for a in advs]
    per = [v for v in per if v]
    return max(per, key=_vkey) if per else None


def lowest_fix(fixes: list[str], current: str) -> str | None:
    newer = [f for f in fixes if _safe_cmp(f, current) > 0]
    return min(newer, key=_vkey) if newer else None


def _safe_cmp(a: str, b: str) -> int:
    ka, kb = _vkey(a), _vkey(b)
    return (ka > kb) - (ka < kb)


def same_major(a: str, b: str) -> bool:
    return a.split(".", 1)[0] == b.split(".", 1)[0]


def auto_fixable(pkg: Package, to: str | None) -> bool:
    """Only pinned requirements.txt lines, and only inside the same major version (no breaking upgrades)."""
    return bool(pkg.line and to and same_major(pkg.version, to))


def how_to_fix(pkg: Package, to: str | None) -> str:
    if not to:
        return "No fixed version yet: remove or replace the package, or isolate the code path that uses it."
    warn = "" if same_major(pkg.version, to) else " (MAJOR upgrade: run your tests in the mirror first)"
    return {
        "npm": f"npm install {pkg.name}@{to}{warn} (or bump the parent that pulls it in), then commit package-lock.json",
        "Packagist": f"composer require {pkg.name}:^{to}{warn} (or composer update {pkg.name}), then commit composer.lock",
        "PyPI": f"pin {pkg.name}=={to}{warn}" + (" (auto-fix)" if auto_fixable(pkg, to)
                                                 else "" if pkg.line else " and re-lock (poetry/pipenv lock)"),
    }[pkg.ecosystem]


def scan_dependencies(paths, lookup=None) -> tuple[list[Finding], list[Package], dict]:
    pkgs = find_packages(paths)
    fn = lookup or LOOKUP or osv_lookup
    try:
        hits = fn(pkgs) if pkgs else {}
    except OSError as exc:
        print(f"securenetes: SOLUTION: allow HTTPS to api.osv.dev (or pass --offline).\n"
              f"    problem:  advisory lookup failed: {exc}", file=sys.stderr)
        hits = {}
    findings = []
    for p in pkgs:
        advs = unique_advisories(hits.get((p.ecosystem, p.name, p.version), []))
        if not advs:
            continue
        # One finding per package: how many holes, the worst ones, and the ONE version that closes them all.
        to = version_fixing_all(advs, p.version)
        sev = max((a["severity"] for a in advs), key=SEVERITY_ORDER.get)
        worst = sorted(advs, key=lambda a: -SEVERITY_ORDER[a["severity"]])[:3]
        names = ", ".join(_label(a) for a in worst)
        detail = (f"{len(advs)} known vulnerabilit{'y' if len(advs) == 1 else 'ies'} ({names}"
                  f"{', ...' if len(advs) > 3 else ''}): {worst[0]['summary']}")
        findings.append(Finding("DEP001", "Vulnerable dependency", sev, f"{p.ecosystem}:{p.name}@{p.version}",
                                detail, auto_fixable(p, to), how_to_fix(p, to), p.source))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.resource))
    return findings, pkgs, hits


def fix_requirements(findings: list[Finding], pkgs: list[Package], lookup_hits: dict) -> list[str]:
    """Bump pinned requirements.txt lines to the lowest fixed version. Returns changed files."""
    bumps: dict[str, dict[int, tuple[str, str]]] = {}
    for p in pkgs:
        if not p.line:
            continue
        to = version_fixing_all(unique_advisories(lookup_hits.get((p.ecosystem, p.name, p.version), [])), p.version)
        if auto_fixable(p, to):
            bumps.setdefault(p.source, {})[p.line] = (p.version, to)
    changed = []
    for src, lines in bumps.items():
        text = Path(src).read_text(encoding="utf-8").splitlines(keepends=True)
        for n, (old, new) in lines.items():
            text[n - 1] = re.sub(rf"==\s*{re.escape(old)}", f"=={new}", text[n - 1], count=1)
        Path(src).write_text("".join(text), encoding="utf-8")
        changed.append(src)
    return changed
