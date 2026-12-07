"""`securenetes on`: one switch, the whole loop."""
import json
import os
import shutil
from pathlib import Path

import pytest

from securenetes import onboard
from securenetes.cli import main
from securenetes.loader import load_docs
from securenetes.rules import scan

EX = Path(__file__).resolve().parents[1] / "examples"


class Plan:
    def __init__(self, *features):
        self.features = set(features)

    def allows(self, f):
        return f in self.features


ALL = Plan("fix", "lock", "mirror")


@pytest.fixture
def company(tmp_path):
    root = tmp_path / "company"
    shutil.copytree(EX / "vulnerable", root / "k8s")
    shutil.copytree(EX / "cicd" / "vulnerable", root, dirs_exist_ok=True)
    shutil.copytree(EX / "deps" / "web", root / "web")
    return root


@pytest.fixture
def no_mirror(monkeypatch):
    monkeypatch.setattr(onboard, "_twin_context", lambda wanted: None)
    return "definitely-not-docker-sn"


def stages(r):
    return {s.name: s for s in r.stages}


def test_free_plan_analyzes_selects_scans_then_stops(company, tmp_path):
    r = onboard.run([str(company)], Plan(), tmp_path / "out")
    st = stages(r)
    assert {"kubernetes", "cicd", "deps", "databases"} <= set(r.packs)
    assert st["scan"].status == "done" and st["heal"].status == "locked"
    assert "mirror" not in st and not (tmp_path / "out").exists()


def test_paid_heals_a_copy_defends_and_locks(company, tmp_path, no_mirror):
    before = (company / "k8s" / "app.yaml").read_text()
    r = onboard.run([str(company)], ALL, tmp_path / "out", docker=no_mirror)
    st = stages(r)
    assert st["heal"].status == "done" and (tmp_path / "out" / "kubernetes").is_dir()
    assert st["defend"].status == "done" and (tmp_path / "out" / "runtime" / "auto.yaml").exists()
    assert st["mirror"].status == "skipped" and r.mirror_passed is None
    locked = json.loads((tmp_path / "out" / ".securenetes-lock.json").read_text())
    assert "SN001" in json.dumps(locked)
    assert (company / "k8s" / "app.yaml").read_text() == before          # originals untouched


def test_apply_is_refused_without_a_passing_mirror(company, tmp_path, no_mirror):
    before = (company / "k8s" / "app.yaml").read_text()
    r = onboard.run([str(company)], ALL, tmp_path / "out", docker=no_mirror, apply=True)
    assert stages(r)["apply"].status == "failed" and not r.applied
    assert (company / "k8s" / "app.yaml").read_text() == before


def test_business_without_lock_still_shows_the_upgrade(company, tmp_path, no_mirror):
    r = onboard.run([str(company)], Plan("fix", "mirror"), tmp_path / "out", docker=no_mirror)
    assert stages(r)["lock"].status == "locked"


def test_nothing_readable(tmp_path):
    (tmp_path / "notes.txt").write_text("hello")
    r = onboard.run([str(tmp_path)], ALL, tmp_path / "out")
    assert r.stages[0].status == "failed"


def test_cli_on_json(company, tmp_path, infra_license, no_mirror, capsys):
    assert main(["on", str(company), "--out", str(tmp_path / "out"), "--docker", no_mirror, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [s["name"] for s in out["stages"]][:4] == ["analyze", "select", "scan", "heal"]


@pytest.mark.skipif(not (os.environ.get("SN_MIRROR_CONTEXT") and os.environ.get("SN_DOCKER_MIRROR") == "1"),
                    reason="needs the real mirror (CI job `mirror`)")
def test_real_mirror_then_apply_heals_the_real_files(company, tmp_path):
    holes_before = len(scan(load_docs([company])))
    r = onboard.run([str(company)], ALL, tmp_path / "out", twin_context=os.environ["SN_MIRROR_CONTEXT"], apply=True)
    st = stages(r)
    assert r.mirror_passed is True, st["mirror"].detail
    assert any(d.startswith("PROVEN") for d in st["mirror"].detail)
    assert r.applied and len(scan(load_docs([company]))) < holes_before
