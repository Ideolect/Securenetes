"""CI/CD rule pack: every rule fires on the vulnerable pipelines, none on the hardened one, fixes verify."""
import json
from pathlib import Path

import yaml

from securenetes import cicd
from securenetes.cli import main

EX = Path(__file__).resolve().parent.parent / "examples" / "cicd"
VULN, HARD = EX / "vulnerable", EX / "hardened"


def ids(findings):
    return {f.rule_id for f in findings}


def test_loader_finds_github_and_gitlab_and_keeps_on_key():
    pipes = cicd.load_pipelines([VULN])
    assert sorted(p["kind"] for p in pipes) == ["github", "github", "gitlab"]
    pr = next(p for p in pipes if p["path"].endswith("pr.yml"))
    assert "pull_request_target" in pr["doc"]["on"] and True not in pr["doc"]


def test_every_ci_rule_fires_and_hardened_is_clean():
    assert ids(cicd.scan_pipelines(cicd.load_pipelines([VULN]))) == {r.id for r in cicd.CI_RULES}
    assert cicd.scan_pipelines(cicd.load_pipelines([HARD])) == []


def test_injection_fix_moves_event_data_to_env_and_verifies():
    fixed, closed, after = cicd.fix_pipelines(cicd.load_pipelines([VULN]))
    assert {"CI002", "CI003"} <= ids(closed) and not ids(after) & {"CI002", "CI003"}
    pr = next(p for p in fixed if p["path"].endswith("pr.yml"))
    step = pr["doc"]["jobs"]["build"]["steps"][1]
    assert "${{" not in step["run"] and step["env"] == {
        "SN_GITHUB_EVENT_PULL_REQUEST_TITLE": "${{ github.event.pull_request.title }}"}
    assert pr["doc"]["permissions"] == {"contents": "read"}


def test_fixed_workflow_round_trips_as_valid_yaml():
    fixed, _, _ = cicd.fix_pipelines(cicd.load_pipelines([VULN]))
    pr = next(p for p in fixed if p["path"].endswith("pr.yml"))
    again = cicd._load(cicd.dump_pipeline(pr))
    assert again["on"] == pr["doc"]["on"] and again["jobs"].keys() == pr["doc"]["jobs"].keys()


def test_original_pipelines_untouched_by_fix():
    pipes = cicd.load_pipelines([VULN])
    before = json.dumps(pipes, sort_keys=True, default=str)
    cicd.fix_pipelines(pipes)
    assert json.dumps(pipes, sort_keys=True, default=str) == before


def test_sha_pinned_and_local_actions_pass():
    doc = {"on": "push", "permissions": {"contents": "read"}, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": [
        {"uses": "actions/checkout@" + "a" * 40}, {"uses": "./.github/actions/x"}]}}}
    assert cicd.scan_pipelines([{"kind": "github", "path": "w.yml", "doc": doc}]) == []


def test_cicd_coverage_is_honest():
    rows = {r["risk"]: r for r in cicd.coverage()}
    assert all(rows[k]["rules"] for k in rows if k != "CICD-SEC-10")
    assert rows["CICD-SEC-10"]["gap"]


def test_cli(tmp_path, capsys, infra_license):
    assert main(["cicd", str(VULN), "--fail-on", "high"]) == 2
    assert main(["cicd", str(HARD), "--fail-on", "high"]) == 0
    assert main(["cicd", str(VULN), "--fix", "-o", str(tmp_path)]) == 0
    out = tmp_path / ".github" / "workflows" / "pr.yml"
    assert out.exists() and "permissions" in yaml.safe_load(out.read_text())
    assert main(["coverage", "--cicd"]) == 0
    assert "9/10 risks covered" in capsys.readouterr().out
