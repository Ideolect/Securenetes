"""Real attack -> heal -> re-attack in Docker. Runs when SN_DOCKER_MIRROR=1 (CI job `mirror`)."""
import json
import os
from pathlib import Path

import pytest

from securenetes.cli import main
from securenetes.dockermirror import DockerMirror, prove
from securenetes.loader import load_docs

EX = Path(__file__).resolve().parents[1] / "examples"
pytestmark = pytest.mark.skipif(os.environ.get("SN_DOCKER_MIRROR") != "1", reason="set SN_DOCKER_MIRROR=1")


def test_every_hole_is_real_and_every_heal_is_proven():
    with DockerMirror() as m:
        proofs = prove(load_docs([EX / "vulnerable"]), m)
    holes = {p.hole for p in proofs}
    assert {"SN040 Redis without a password", "SN040 PostgreSQL trust login", "T1190 sql-injection"} <= holes
    for p in proofs:
        assert p.attack_before == "WORKED", p      # the attack really works before the heal
        assert p.proven, p                         # blocked after, service still healthy


def test_hardened_company_has_nothing_to_prove():
    with DockerMirror() as m:
        assert prove(load_docs([EX / "hardened"]), m, waf=False) == []


def test_mirror_leaves_nothing_behind():
    with DockerMirror() as m:
        net = m.net
        prove(load_docs([EX / "vulnerable"]), m, waf=False)
    left = m._run("ps", "-a", "--filter", f"name={net}", "-q").stdout.strip()
    assert left == "" and m._run("network", "inspect", net).returncode != 0


def test_prove_cli(infra_license, capsys):
    assert main(["prove", str(EX / "vulnerable"), "--json"]) == 0
    assert all(p["proven"] for p in json.loads(capsys.readouterr().out))
