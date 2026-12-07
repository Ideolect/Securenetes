"""Dependency scan: lockfile parsing, OSV merge, one finding per package, safe auto-fix. No network."""
import json
import shutil
from pathlib import Path

import pytest

from securenetes import deps
from securenetes.cli import main

EX = Path(__file__).resolve().parent.parent / "examples" / "deps"


def adv(i, sev, fixed, aliases=()):
    return {"id": i, "aliases": list(aliases), "summary": f"summary {i}", "severity": sev, "fixed": list(fixed)}


FAKE = {
    ("PyPI", "django", "3.2.0"): [adv("GHSA-1", "critical", ["3.2.13", "4.0.4"], ["CVE-2022-28346"]),
                                  adv("PYSEC-1", "critical", ["3.2.13"], ["CVE-2022-28346"]),   # same hole
                                  adv("GHSA-2", "high", ["3.2.25"], ["CVE-2024-1"])],
    ("PyPI", "requests", "2.25.0"): [adv("GHSA-3", "medium", ["3.0.0"], ["CVE-2024-2"])],          # major jump
    ("npm", "lodash", "4.17.20"): [adv("GHSA-4", "high", ["4.17.21"], ["CVE-2021-23337"])],
    ("Packagist", "guzzlehttp/guzzle", "7.4.4"): [adv("GHSA-5", "high", [])],                       # no fix yet
}


def fake_lookup(pkgs):
    return FAKE


def test_parses_every_lockfile_kind():
    got = {(p.ecosystem, p.name, p.version) for p in deps.find_packages([EX])}
    assert {("npm", "lodash", "4.17.20"), ("npm", "qs", "6.11.0"), ("Packagist", "phpunit/phpunit", "10.5.0"),
            ("PyPI", "django", "3.2.0"), ("PyPI", "requests", "2.25.0"), ("PyPI", "jinja2", "3.1.2")} <= got
    assert not any(p.name == "gunicorn" for p in deps.find_packages([EX]))   # unpinned: not guessed


def test_one_finding_per_package_with_duplicates_merged():
    findings, _, _ = deps.scan_dependencies([EX], lookup=fake_lookup)
    dj = next(f for f in findings if f.resource == "PyPI:django@3.2.0")
    assert dj.detail.startswith("2 known vulnerabilities") and dj.severity == "critical"
    assert "django==3.2.25" in dj.solution and dj.fixable
    assert len([f for f in findings if f.resource.startswith("PyPI:django")]) == 1


def test_major_upgrades_are_never_auto_fixed():
    findings, _, _ = deps.scan_dependencies([EX], lookup=fake_lookup)
    rq = next(f for f in findings if f.resource == "PyPI:requests@2.25.0")
    assert not rq.fixable and "MAJOR upgrade" in rq.solution


def test_no_fix_available_says_so():
    findings, _, _ = deps.scan_dependencies([EX], lookup=fake_lookup)
    gz = next(f for f in findings if "guzzle" in f.resource)
    assert "No fixed version yet" in gz.solution


def test_osv_client_shapes(monkeypatch):
    posted = {}

    def post(url, body):
        posted["q"] = body["queries"]
        return {"results": [{"vulns": [{"id": "GHSA-x"}]}]}

    def get(url):
        return {"aliases": ["CVE-1"], "summary": "bad", "database_specific": {"severity": "MODERATE"},
                "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                              "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}

    p = deps.Package("npm", "lodash", "4.17.20", "x")
    out = deps.osv_lookup([p], post=post, get=get)
    assert posted["q"] == [{"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20"}]
    assert out[("npm", "lodash", "4.17.20")][0] == {"id": "GHSA-x", "aliases": ["CVE-1"], "summary": "bad",
                                                    "severity": "medium", "fixed": ["4.17.21"]}


def test_lookup_failure_is_reported_not_fatal(capsys):
    def boom(pkgs):
        raise OSError("no network")
    findings, pkgs, _ = deps.scan_dependencies([EX], lookup=boom)
    assert findings == [] and pkgs and "api.osv.dev" in capsys.readouterr().err


def test_version_ordering():
    assert deps.lowest_fix(["1.10.0", "1.9.1", "1.2.0"], "1.9.0") == "1.9.1"
    assert deps.version_fixing_all([adv("a", "high", ["1.2.1"]), adv("b", "high", ["1.10.0"])], "1.2.0") == "1.10.0"


def test_cli_fix_bumps_pins_and_verifies(infra_license, tmp_path, monkeypatch, capsys):
    shutil.copytree(EX, tmp_path / "p")
    monkeypatch.setattr(deps, "LOOKUP", fake_lookup)
    assert main(["deps", str(tmp_path / "p"), "--fix"]) == 0
    req = (tmp_path / "p" / "api" / "requirements.txt").read_text()
    assert "django==3.2.25" in req and "requests[socks]==2.25.0  # http client" in req   # major jump left alone
    assert "fixed and verified: 1" in capsys.readouterr().out


def test_cli_offline_and_fail_on(monkeypatch, capsys):
    assert main(["deps", str(EX), "--offline"]) == 0
    assert "advisories were not checked" in capsys.readouterr().err
    monkeypatch.setattr(deps, "LOOKUP", fake_lookup)
    assert main(["deps", str(EX), "--fail-on", "high"]) == 2
    capsys.readouterr()
    assert main(["deps", str(EX), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["packages"] >= 9 and len(out["findings"]) == 4


def test_fix_needs_paid_plan(monkeypatch):
    monkeypatch.setattr(deps, "LOOKUP", fake_lookup)
    assert main(["deps", str(EX), "--fix"]) == 4
