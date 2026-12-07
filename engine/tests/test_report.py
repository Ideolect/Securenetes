"""PR report and in-place fixes used by the GitHub Action."""
import shutil

from securenetes import cicd, report
from securenetes.cli import main
from securenetes.loader import load_docs
from securenetes.rules import scan

from test_cicd import HARD as CI_HARD, VULN as CI_VULN
from test_securenetes import HARD, VULN


def test_report_leads_with_solution_and_choke_points():
    md, findings = report.build([str(VULN)], [str(CI_VULN)])
    assert md.startswith(report.MARKER)
    assert "Solution first" in md and "close all" in md
    assert "### Kubernetes" in md and "### CI/CD pipelines" in md
    assert len(findings) == len(scan(load_docs([VULN]))) + len(cicd.scan_pipelines(cicd.load_pipelines([CI_VULN])))


def test_clean_report():
    md, findings = report.build([str(HARD)], [str(CI_HARD)])
    assert findings == [] and "No holes found" in md


def test_free_plan_report_has_no_choke_points(capsys):
    assert main(["report", "--k8s", str(VULN)]) == 0
    assert "Solution first" not in capsys.readouterr().out


def test_report_exit_codes(infra_license, tmp_path):
    out = tmp_path / "r.md"
    assert main(["report", "--k8s", str(VULN), "--fail-on", "high", "-o", str(out)]) == 2
    assert out.read_text().startswith(report.MARKER)
    assert main(["report", "--k8s", str(HARD), "--cicd", str(CI_HARD), "--fail-on", "high"]) == 0
    lock = tmp_path / "lock.json"
    lock.write_text('{"locked_rules": ["CI002"]}')
    assert main(["--lock", str(lock), "report", "--cicd", str(CI_VULN)]) == 3


def test_fix_in_place_rewrites_only_changed_files(infra_license, tmp_path):
    k8s = tmp_path / "k8s"
    shutil.copytree(VULN, k8s)
    assert main(["fix", str(k8s), "--in-place", "-o", str(tmp_path / "x")]) == 0
    after = {f.rule_id for f in scan(load_docs([k8s]))}
    assert not after & {"SN001", "SN002", "SN011", "SN016"}


def test_cicd_fix_in_place(infra_license, tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(CI_VULN, repo)
    assert main(["cicd", str(repo), "--fix", "--in-place"]) == 0
    left = {f.rule_id for f in cicd.scan_pipelines(cicd.load_pipelines([repo]))}
    assert not left & {"CI002", "CI003"} and "CI001" in left
