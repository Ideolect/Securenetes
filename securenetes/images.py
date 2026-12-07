"""Image CVE lookup for SN019 (OWASP K02 supply chain).

Off by default so scans stay fast and offline. `securenetes scan --cve` turns
on the Trivy backend (needs the `trivy` binary). Any function that takes an
image and returns [{"id", "severity", "pkg", "fixed"}] can be plugged in.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from typing import Callable

Vuln = dict
SCANNER: Callable[[str], list[Vuln]] | None = None
_cache: dict[str, list[Vuln]] = {}


def scan_image(image: str) -> list[Vuln]:
    if SCANNER is None:
        return []
    if image not in _cache:
        _cache[image] = SCANNER(image)
    return _cache[image]


def use(scanner: Callable[[str], list[Vuln]] | None) -> None:
    global SCANNER
    SCANNER = scanner
    _cache.clear()


def trivy_available() -> bool:
    return shutil.which("trivy") is not None


def trivy(image: str, timeout: int = 600) -> list[Vuln]:
    # argv list, no shell: the image name comes from untrusted manifests.
    out = subprocess.run(
        ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln,secret",
         "--severity", "HIGH,CRITICAL", "--", image],
        capture_output=True, text=True, timeout=timeout, check=False)
    if out.returncode != 0:
        print(f"securenetes: could not scan image {image}: {out.stderr.strip()[:200]}", file=sys.stderr)
        return []
    vulns = []
    for res in (json.loads(out.stdout or "{}").get("Results") or []):
        for v in res.get("Vulnerabilities") or []:
            vulns.append({"type": "vuln", "id": v.get("VulnerabilityID"), "severity": v.get("Severity"),
                          "pkg": v.get("PkgName"), "fixed": v.get("FixedVersion", "")})
        for s in res.get("Secrets") or []:   # rule id + file only; the secret itself is never stored
            vulns.append({"type": "secret", "id": s.get("RuleID"), "severity": s.get("Severity"),
                          "pkg": res.get("Target", ""), "fixed": ""})
    order = {"CRITICAL": 0, "HIGH": 1}
    return sorted(vulns, key=lambda v: order.get(v["severity"], 9))
