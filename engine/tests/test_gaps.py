"""SN035-SN038 and Helm rendering: gaps found by the tool map and Kubernetes Goat."""
import json

from securenetes import images, loader
from securenetes.coverage import unmapped_rules
from securenetes.intel import engine
from securenetes.loader import load_docs
from securenetes.rules import scan

from test_securenetes import HARD, VULN


def rule(rid, docs=None):
    return [f for f in scan(docs if docs is not None else load_docs([VULN])) if f.rule_id == rid]


def test_sn035_external_name_and_dangling_ingress():
    details = " ".join(f.detail for f in rule("SN035"))
    assert "herokuapp.com" in details and "missing Service 'promo-site'" in details


def test_sn035_quiet_when_services_not_in_scan():
    ing = {"kind": "Ingress", "metadata": {"name": "i", "namespace": "x"},
           "spec": {"rules": [{"host": "a", "http": {"paths": [{"backend": {"service": {"name": "s"}}}]}}]}}
    assert rule("SN035", [ing]) == []


def test_sn036_signing_policy_or_digest_clears_it():
    pod = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": "c", "image": "nginx:1.27"}]}}
    assert rule("SN036", [pod])
    kyverno = {"kind": "ClusterPolicy", "metadata": {"name": "sig"},
               "spec": {"rules": [{"name": "r", "verifyImages": [{"imageReferences": ["*"]}]}]}}
    assert rule("SN036", [pod, kyverno]) == []
    pinned = json.loads(json.dumps(pod))
    pinned["spec"]["containers"][0]["image"] = "nginx@sha256:" + "a" * 64
    assert rule("SN036", [pinned]) == []


def test_sn037_secret_in_layer_and_sn019_ignore_each_other(monkeypatch):
    monkeypatch.setattr(images, "_cache", {})
    monkeypatch.setattr(images, "SCANNER", lambda img: [
        {"type": "secret", "id": "github-pat", "severity": "CRITICAL", "pkg": "/app/settings.py", "fixed": ""}])
    assert rule("SN037") and rule("SN019") == []


def test_trivy_secret_parsing_never_keeps_the_secret(monkeypatch):
    class Done:
        returncode, stderr = 0, ""
        stdout = json.dumps({"Results": [{"Target": "/app/settings.py", "Secrets": [
            {"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "Match": "AKIAREALKEY1234567890"}]}]})
    monkeypatch.setattr(images.subprocess, "run", lambda argv, **kw: Done())
    out = images.trivy("app:1")
    assert out == [{"type": "secret", "id": "aws-access-key-id", "severity": "CRITICAL",
                    "pkg": "/app/settings.py", "fixed": ""}]
    assert "AKIAREAL" not in json.dumps(out)


def test_sn038_open_registry_and_auth_clears_it():
    assert any("registry" in f.detail for f in rule("SN038"))
    reg = {"kind": "Pod", "metadata": {"name": "r"}, "spec": {"containers": [{
        "name": "registry", "image": "registry:2", "env": [{"name": "REGISTRY_AUTH", "value": "htpasswd"}]}]}}
    assert rule("SN038", [reg]) == []


def test_helm_chart_is_rendered_and_template_files_skipped(tmp_path, monkeypatch):
    chart = tmp_path / "app"
    (chart / "templates").mkdir(parents=True)
    (chart / "Chart.yaml").write_text("apiVersion: v2\nname: app\nversion: 0.1.0\n")
    (chart / "templates" / "deploy.yaml").write_text("kind: Pod\nmetadata:\n  name: {{ .Values.name }}\n")
    rendered = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n"
                "    - name: c\n      image: nginx\n      securityContext:\n        privileged: true\n")
    monkeypatch.setattr(loader, "CHART_RENDERER", lambda c: rendered)
    docs = load_docs([tmp_path])
    assert [d["metadata"]["name"] for d in docs] == ["web"]
    assert docs[0]["_source"].endswith("(helm template)")
    assert any(f.rule_id == "SN001" for f in scan(docs))


def test_without_helm_charts_are_reported_not_fatal(tmp_path, monkeypatch, capsys):
    (tmp_path / "Chart.yaml").write_text("apiVersion: v2\nname: x\nversion: 0.1.0\n")
    monkeypatch.setattr(loader, "CHART_RENDERER", None)
    monkeypatch.setattr(loader.shutil, "which", lambda name: None)
    assert load_docs([tmp_path]) == []
    assert "SOLUTION: install helm" in capsys.readouterr().err


def test_no_tool_gaps_left_and_hardened_clean():
    assert engine.tool_coverage()["k8s_tools_with_gaps"] == []
    assert unmapped_rules() == [] and scan(load_docs([HARD])) == []
