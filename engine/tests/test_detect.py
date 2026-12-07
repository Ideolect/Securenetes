import json
from pathlib import Path

from securenetes import detect
from securenetes.cli import main

EX = Path(__file__).resolve().parents[1] / "examples"


def _company(tmp_path: Path) -> Path:
    import shutil
    shutil.copytree(EX / "vulnerable", tmp_path / "k8s")
    shutil.copytree(EX / "cicd" / "vulnerable", tmp_path, dirs_exist_ok=True)
    shutil.copytree(EX / "deps" / "web", tmp_path / "web")
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    (tmp_path / "corp_users.json").write_text('{"meta": {"type": "users"}, "data": []}')
    return tmp_path


def test_auto_switches_on_every_pack_that_fits(tmp_path):
    prof = detect.detect([_company(tmp_path)])
    assert {"kubernetes", "cicd", "deps", "databases", "cloud", "windows-ad"} <= set(prof.packs)
    assert prof.size == "infra"
    res = detect.run([tmp_path], prof)
    assert res["packs"]["kubernetes"]["holes"] > 0 and res["packs"]["cicd"]["holes"] > 0
    assert res["packs"]["windows-ad"]["status"] == "collector needed"
    assert res["packs"]["windows-ad"]["heal_steps"] > 0


def test_small_repo_is_startup_and_only_runs_its_pack():
    prof = detect.detect([EX / "deps"])
    assert set(prof.packs) == {"deps"} and prof.size == "startup"


def test_auto_cli_json(tmp_path, infra_license, capsys):
    assert main(["auto", str(_company(tmp_path)), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["profile"] == "infra" and "kubernetes" in out["evidence"]
