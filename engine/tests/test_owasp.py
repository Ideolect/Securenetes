"""OWASP Kubernetes Top 10 coverage: every risk has rules, and the key rules behave."""
import json
from datetime import date

from securenetes import images
from securenetes.coverage import OWASP_K8S_2022, report, unmapped_rules
from securenetes.fixer import fix_docs
from securenetes.graph import CLUSTER_ADMIN, INTERNET, NODE_ESCAPE, attack_paths, build_graph
from securenetes.loader import load_docs
from securenetes.rules import scan
from securenetes.rules_k import component_flags, minor_supported
from securenetes.webhook import review

from test_securenetes import HARD, VULN


def ids(findings):
    return {f.rule_id for f in findings}


def by_rule(rule_id):
    return [f for f in scan(load_docs([VULN])) if f.rule_id == rule_id]


def test_all_ten_risks_have_rules_and_every_rule_is_mapped():
    rows = report()
    assert [r["risk"] for r in rows] == list(OWASP_K8S_2022)
    assert all(r["rules"] for r in rows), [r["risk"] for r in rows if not r["rules"]]
    assert unmapped_rules() == []


def test_k01_seccomp_autofix_and_k04_psa_autofix():
    fixed, rep = fix_docs(load_docs([VULN]))
    assert not rep.failed
    after = ids(scan(fixed))
    assert "SN016" not in after and "SN022" not in after
    ns = next(d for d in fixed if d["kind"] == "Namespace")
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "baseline"


def test_k02_cve_rule_uses_plugged_scanner(monkeypatch):
    monkeypatch.setattr(images, "_cache", {})
    monkeypatch.setattr(images, "SCANNER", lambda img: [{"id": "CVE-1", "severity": "HIGH", "pkg": "zlib",
                                                          "fixed": "1.3"}] if "job" in img else [])
    hits = by_rule("SN019")
    assert len(hits) == 1 and "CVE-1 in zlib, fixed in 1.3" in hits[0].detail


def test_k02_cve_rule_is_silent_without_scanner(monkeypatch):
    monkeypatch.setattr(images, "SCANNER", None)
    assert by_rule("SN019") == []


def test_trivy_output_parsing(monkeypatch):
    class Done:
        returncode = 0
        stderr = ""
        stdout = json.dumps({"Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-H", "Severity": "HIGH", "PkgName": "a", "FixedVersion": "2"},
            {"VulnerabilityID": "CVE-C", "Severity": "CRITICAL", "PkgName": "b"}]}]})
    seen = {}
    monkeypatch.setattr(images.subprocess, "run", lambda argv, **kw: seen.setdefault("argv", argv) and Done())
    out = images.trivy("nginx:1.27; rm -rf /")
    assert [v["id"] for v in out] == ["CVE-C", "CVE-H"]
    assert seen["argv"][-2:] == ["--", "nginx:1.27; rm -rf /"]   # passed as one argument, no shell


def test_k03_escalation_and_anonymous_binding_make_internet_paths():
    details = " ".join(f.detail for f in by_rule("SN020"))
    assert "escalate" in details and "create pods" in details and "exec" in details
    assert by_rule("SN021")
    ends = {p[-1] for p in attack_paths(build_graph(load_docs([VULN]))) if len(p) == 2}
    assert {CLUSTER_ADMIN, NODE_ESCAPE} <= ends   # internet -> power, no login


def test_k05_k06_k09_control_plane_flags():
    api = next(d for d in load_docs([VULN]) if d.get("metadata", {}).get("name") == "kube-apiserver")
    assert component_flags(api, "kube-apiserver")["authorization-mode"] == "AlwaysAllow"
    assert component_flags(api, "etcd") is None
    assert len(by_rule("SN023")) == 2
    assert any("anonymous" in f.detail for f in by_rule("SN025"))
    assert any("unencrypted in etcd" in f.detail for f in by_rule("SN030"))
    assert len(by_rule("SN031")) == 3 and len(by_rule("SN032")) == 3


def test_hardened_control_plane_is_clean():
    api = {"kind": "Pod", "metadata": {"name": "kube-apiserver", "namespace": "kube-system"},
           "spec": {"containers": [{"name": "a", "image": "registry.k8s.io/kube-apiserver:v1.36.1", "command": [
               "kube-apiserver", "--anonymous-auth=false", "--authorization-mode=Node,RBAC", "--profiling=false",
               "--enable-admission-plugins=NodeRestriction", "--encryption-provider-config=/e.yaml",
               "--audit-log-path=/var/log/audit.log", "--audit-policy-file=/p.yaml"]}]}}
    found = ids(scan([api]))
    assert not found & {"SN023", "SN025", "SN030", "SN034"}


def test_k07_open_netpol_and_metadata_egress():
    details = [f.detail for f in by_rule("SN027")]
    assert any("any source" in d for d in details) and any("169.254.169.254" in d for d in details)
    tight = {"kind": "NetworkPolicy", "metadata": {"name": "n"}, "spec": {"egress": [{"to": [
        {"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.169.254/32"]}}]}]}}
    assert not ids(scan([tight])) & {"SN027"}


def test_k08_secrets_in_git_and_configmaps():
    assert "['password']" in by_rule("SN028")[0].detail
    assert [f.detail for f in by_rule("SN029")] == [
        "ConfigMap key 'STRIPE_API_KEY' looks like a secret; ConfigMaps are readable by many roles"]


def test_k10_removed_api_and_end_of_life():
    assert "removed in Kubernetes 1.25" in by_rule("SN033")[0].detail
    assert not minor_supported(31, date(2026, 12, 7))
    assert not minor_supported(34, date(2026, 12, 7))      # EOL 2026-10-27
    assert minor_supported(35, date(2026, 12, 7))
    assert minor_supported(99, date(2026, 12, 7))          # newer than the table: assume supported


def test_hardened_example_still_clean_with_all_rules():
    assert scan(load_docs([HARD])) == []


def test_gate_does_not_block_on_cluster_scoped_lock():
    """Old bug: locking SN015 made the gate reject every workload, because one object has no NetworkPolicy."""
    obj = next(d for d in load_docs([HARD]) if d["kind"] == "Deployment")
    obj.pop("_source")
    resp = review({"request": {"uid": "1", "object": obj}}, locked={"SN015"})["response"]
    assert resp["allowed"] is True and any("SN015" in w for w in resp["warnings"])
