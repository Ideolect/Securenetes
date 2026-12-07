import json
from pathlib import Path

import pytest
import yaml

from securenetes import respond
from securenetes.cli import main
from securenetes.loader import load_docs

EX = Path(__file__).resolve().parents[1] / "examples"


@pytest.fixture
def vuln():
    return load_docs([EX / "vulnerable"])


def test_open_techniques_get_runtime_defences(vuln):
    p = respond.plan(vuln)
    kinds = {o["kind"] for o in p["objects"]}
    assert {"KubeArmorPolicy", "TracingPolicyNamespaced", "NetworkPolicy"} <= kinds
    assert {"T1611", "T1040"} <= set(p["techniques"])
    for o in p["objects"]:
        ann = o["metadata"]["annotations"]
        assert ann["securenetes.io/autonomy"] in ("auto", "audit", "approval") and ann["securenetes.io/why"]


def test_auto_objects_only_block_or_watch(vuln):
    for o in respond.plan(vuln, compromised=["Deployment/shop/web"])["objects"]:
        if o["metadata"]["annotations"]["securenetes.io/autonomy"] != "auto":
            continue
        assert o["kind"] in ("KubeArmorPolicy", "TracingPolicyNamespaced", "NetworkPolicy")
        if o["kind"] == "KubeArmorPolicy":
            assert o["spec"]["action"] in ("Block", "Audit")


def test_quarantine_denies_everything_and_respawn_needs_approval(vuln):
    p = respond.plan(vuln, compromised=["Deployment/shop/web"])
    q = [o for o in p["objects"] if o["metadata"]["name"].startswith("sn-quarantine")]
    assert len(q) == 1 and q[0]["spec"]["policyTypes"] == ["Ingress", "Egress"]
    assert "ingress" not in q[0]["spec"] and "egress" not in q[0]["spec"]
    assert p["respond"][0]["autonomy"] == "approval" and "rollout restart" in " ".join(p["respond"][0]["steps"])


def test_unknown_workload_is_refused(vuln):
    with pytest.raises(KeyError):
        respond.plan(vuln, compromised=["Deployment/shop/nope"])


def test_hardened_company_needs_no_runtime_block():
    p = respond.plan(load_docs([EX / "hardened"]))
    assert not [o for o in p["objects"] if o["kind"] == "TracingPolicyNamespaced"]


def test_respond_cli_writes_by_autonomy(tmp_path, infra_license, capsys):
    assert main(["respond", str(EX / "vulnerable"), "--compromised", "Deployment/shop/web",
                 "--out", str(tmp_path)]) == 0
    assert "SOLUTION: apply" in capsys.readouterr().out
    auto = list(yaml.safe_load_all((tmp_path / "auto.yaml").read_text()))
    assert auto and all(o["metadata"]["annotations"]["securenetes.io/autonomy"] == "auto" for o in auto)
    assert json.loads((tmp_path / "respawn-plan.json").read_text())[0]["workload"] == "Deployment/shop/web"


def test_respond_is_paid(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("SECURENETES_LICENSE", raising=False)
    monkeypatch.setenv("SECURENETES_LICENSE_FILE", str(tmp_path / "none"))
    assert main(["respond", str(EX / "vulnerable"), "--out", str(tmp_path)]) != 0
