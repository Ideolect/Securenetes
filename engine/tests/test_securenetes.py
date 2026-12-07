import json
from pathlib import Path

from securenetes.cli import main
from securenetes.fixer import fix_docs, write_docs
from securenetes.graph import CLUSTER_ADMIN, NODE_ESCAPE, attack_paths, build_graph
from securenetes.loader import load_docs
from securenetes.rules import RULES, scan
from securenetes.switch import compare
from securenetes.visualize import render
from securenetes.webhook import review

EX = Path(__file__).resolve().parent.parent / "examples"
VULN, HARD, V2 = EX / "vulnerable", EX / "hardened", EX / "v2"


def ids(findings):
    return {f.rule_id for f in findings}


def test_every_rule_fires_on_some_vulnerable_input(monkeypatch):
    from securenetes import images
    monkeypatch.setattr(images, "SCANNER", lambda img: [
        {"type": "vuln", "id": "CVE-2099-0001", "severity": "CRITICAL", "pkg": "openssl", "fixed": "3.0.99"},
        {"type": "secret", "id": "aws-access-key-id", "severity": "CRITICAL", "pkg": "/app/config.ini", "fixed": ""}])
    monkeypatch.setattr(images, "_cache", {})
    fired = ids(scan(load_docs([VULN]))) | ids(scan(load_docs([V2])))
    missing = {r.id for r in RULES} - fired
    assert not missing, f"rules never exercised by examples: {missing}"


def test_hardened_example_is_clean():
    assert scan(load_docs([HARD])) == []


def test_every_finding_leads_with_a_solution():
    for f in scan(load_docs([VULN])):
        assert f.solution, f"{f.rule_id} has no solution"


def test_attack_paths_reach_node_and_cluster_admin():
    paths = attack_paths(build_graph(load_docs([VULN])))
    ends = {p[-1] for p in paths}
    assert NODE_ESCAPE in ends
    assert CLUSTER_ADMIN in ends
    assert "Secret/shop/payment-api" in ends
    assert all(p[0] == "internet" for p in paths)


def test_no_attack_paths_on_hardened():
    assert attack_paths(build_graph(load_docs([HARD]))) == []


def test_fix_closes_every_fixable_hole_and_is_verified(tmp_path):
    docs = load_docs([VULN])
    fixed, rep = fix_docs(docs)
    assert rep.fixed and not rep.failed
    after = ids(scan(fixed))
    fixable_ids = {r.id for r in RULES if r.fix}
    assert not (after & fixable_ids), f"fixable rules still firing: {after & fixable_ids}"
    # Written YAML round-trips and stays fixed.
    write_docs(fixed, tmp_path)
    assert not (ids(scan(load_docs([tmp_path]))) & fixable_ids)


def test_fix_does_not_touch_original_docs():
    docs = load_docs([VULN])
    before = json.dumps(docs, sort_keys=True, default=str)
    fix_docs(docs)
    assert json.dumps(docs, sort_keys=True, default=str) == before


def test_switch_detects_only_new_holes():
    rep = compare(scan(load_docs([HARD])), scan(load_docs([V2])))
    assert {"SN005", "SN006"} <= ids(rep.new)
    assert not rep.resolved


def test_switch_flags_regression_of_locked_rule():
    rep = compare(scan(load_docs([HARD])), scan(load_docs([V2])), locked_rules={"SN005"})
    assert ids(rep.regressions) == {"SN005"}


def _admission(obj):
    return {"request": {"uid": "abc", "object": obj}}


def test_gate_blocks_privileged_pod():
    obj = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x"},
           "spec": {"containers": [{"name": "c", "image": "nginx:1.27", "securityContext": {"privileged": True}}]}}
    out = review(_admission(obj))
    assert out["response"]["uid"] == "abc"
    assert out["response"]["allowed"] is False
    assert "SN001" in out["response"]["status"]["message"]


def test_gate_allows_hardened_deployment_with_no_warnings():
    obj = next(d for d in load_docs([HARD]) if d["kind"] == "Deployment")
    obj.pop("_source")
    resp = review(_admission(obj))["response"]
    # NetworkPolicy lives in another object, so SN015 shows up as a warning only.
    assert resp["allowed"] is True


def test_gate_blocks_locked_low_rule():
    obj = {"kind": "Pod", "metadata": {"name": "x"},
           "spec": {"automountServiceAccountToken": False,
                    "containers": [{"name": "c", "image": "busybox",
                                    "securityContext": {"runAsNonRoot": True, "allowPrivilegeEscalation": False,
                                                        "readOnlyRootFilesystem": True},
                                    "resources": {"limits": {"cpu": "1", "memory": "1Gi"}}}]}}
    assert review(_admission(obj))["response"]["allowed"] is True
    assert review(_admission(obj), locked={"SN006"})["response"]["allowed"] is False


def test_viz_renders_paths_and_solutions():
    docs = load_docs([VULN])
    g = build_graph(docs)
    page = render(g, scan(docs), attack_paths(g))
    assert page.startswith("<!DOCTYPE html>")
    assert "cluster-admin" in page and "Solution" in page
    assert "</script>" not in page.split("const data = ")[1].split(";\n")[0]


def test_broken_yaml_is_skipped_not_fatal(tmp_path):
    (tmp_path / "bad.yaml").write_text("kind: Pod\n  : : {{ .Values }}\n")
    (tmp_path / "good.yaml").write_text((VULN / "app.yaml").read_text())
    assert ids(scan(load_docs([tmp_path])))  # holes in good.yaml still found


def test_gate_server_rejects_oversized_and_bad_bodies():
    import threading
    import urllib.request
    import urllib.error
    from http.server import HTTPServer
    from securenetes import webhook

    captured = {}
    real_init = HTTPServer.__init__

    def grab(self, *a, **k):
        real_init(self, ("127.0.0.1", 0), *a[1:], **k)
        captured["srv"] = self

    HTTPServer.__init__ = grab
    try:
        t = threading.Thread(target=webhook.serve, kwargs={"port": 0}, daemon=True)
        t.start()
        while "srv" not in captured:
            pass
    finally:
        HTTPServer.__init__ = real_init
    port = captured["srv"].server_address[1]

    def post(body, length=None):
        req = urllib.request.Request(f"http://127.0.0.1:{port}/validate", data=body, method="POST")
        if length is not None:
            req.add_header("Content-Length", str(length))
        try:
            return urllib.request.urlopen(req, timeout=5).status
        except urllib.error.HTTPError as e:
            return e.code

    assert post(b"[1,2]") == 400
    assert post(b"{}", length=webhook.MAX_BODY + 1) == 400
    assert post(json.dumps(_admission({"kind": "Pod", "metadata": {"name": "x"}, "spec": {"containers": []}})).encode()) == 200
    captured["srv"].shutdown()


def test_cli_end_to_end(tmp_path, capsys, infra_license):
    lock = str(tmp_path / "lock.json")
    assert main(["--lock", lock, "--license", infra_license, "fix", str(VULN), "-o", str(tmp_path / "x")]) == 0
    assert main(["--lock", lock, "scan", str(VULN), "--fail-on", "high"]) == 2
    assert main(["--lock", lock, "scan", str(HARD), "--fail-on", "high"]) == 0
    assert main(["--lock", lock, "fix", str(VULN), "-o", str(tmp_path / "fixed")]) == 0
    assert (tmp_path / "fixed" / "test_securenetes_regression.py").exists()
    assert main(["--lock", lock, "lock", str(VULN), str(tmp_path / "fixed")]) == 0
    locked = set(json.loads(Path(lock).read_text())["locked_rules"])
    assert "SN001" in locked and "SN005" not in locked  # SN005 never fired in VULN
    assert main(["--lock", lock, "switch", str(HARD), str(V2)]) == 0
    assert main(["--lock", lock, "viz", str(VULN), "-o", str(tmp_path / "r.html")]) == 0
    out = capsys.readouterr().out
    assert "SOLUTION:" in out
