"""Benchmark: how many Kubernetes Goat scenarios does Securenetes catch?

    git clone --depth 1 https://github.com/madhuakula/kubernetes-goat /tmp/kg
    python bench/goat.py /tmp/kg

Each vulnerable scenario lists the rules that prove Securenetes saw the real
hole. hit = all expected rules fire on that scenario's files; partial = some;
miss = none (or the hole needs a capability we don't have yet: `needs`).
Tool-demo scenarios (CIS runners, Falco, Kyverno...) are not holes and are skipped.
Run it every release; the number may only go up.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from securenetes.loader import load_docs  # noqa: E402
from securenetes.rules import scan  # noqa: E402

# scenario -> (title, {file under the repo: expected rules}, capability still needed)
SCENARIOS = {
    1: ("Sensitive keys in codebases", {}, "SN037 needs `scan --cve` (Trivy) on the image"),
    2: ("DIND exploitation", {"scenarios/health-check/deployment.yaml": {"SN001", "SN004"}}, ""),
    3: ("SSRF to cloud metadata", {"scenarios/internal-proxy/deployment.yaml": {"SN015"}},
        "Helm render (metadata-db chart) + SSRF probe in mirror"),
    4: ("Container escape to host", {"scenarios/system-monitor/deployment.yaml": {"SN001", "SN004", "SN005"}}, ""),
    7: ("Attacking private registry", {"scenarios/poor-registry/deployment.yaml": {"SN038"}}, ""),
    8: ("NodePort exposed services", {"scenarios/internal-proxy/deployment.yaml": {"SN014"}}, ""),
    9: ("Helm v2 tiller (deprecated)", {"infrastructure/helm-tiller/pwnchart/templates/clusterrole.yaml": {"SN012"}},
        "Helm render (binding is a template)"),
    10: ("Crypto miner container", {"scenarios/batch-check/job.yaml": {"SN007"}}, "image behaviour / runtime (Falco)"),
    11: ("Namespaces bypass", {"scenarios/cache-store/deployment.yaml": {"SN015", "SN040", "SN041"}}, ""),
    12: ("Gaining environment information", {"scenarios/system-monitor/deployment.yaml": {"SN011"}},
         "runtime view of env inside the pod"),
    13: ("DoS memory/CPU", {"scenarios/hunger-check/deployment.yaml": {"SN007"}}, ""),
    15: ("Hidden in layers", {}, "SN037 needs `scan --cve` (Trivy) on the image"),
    16: ("RBAC least privilege", {"scenarios/hunger-check/deployment.yaml": {"SN012"},
                                  "scenarios/insecure-rbac/setup.yaml": {"SN013"}}, ""),
}


def run(repo: Path) -> dict:
    docs = load_docs([repo / "scenarios", repo / "infrastructure"])
    fired: dict[str, set[str]] = defaultdict(set)
    for f in scan(docs):
        fired[str(Path(f.source).resolve().relative_to(repo.resolve()))].add(f.rule_id)
    rows = []
    for n, (title, expect, needs) in SCENARIOS.items():
        want = sum(len(r) for r in expect.values())
        got = sum(len(r & fired.get(path, set())) for path, r in expect.items())
        status = "hit" if want and got == want and not needs else ("partial" if got else "miss")
        rows.append({"scenario": n, "title": title, "status": status, "needs": needs})
    return {"rows": rows, "hit": sum(r["status"] == "hit" for r in rows),
            "partial": sum(r["status"] == "partial" for r in rows), "total": len(rows)}


if __name__ == "__main__":
    res = run(Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/kg"))
    for r in res["rows"]:
        print(f"  {r['status']:7} #{r['scenario']:<2} {r['title']}" + (f"   needs: {r['needs']}" if r["needs"] else ""))
    print(f"\nKubernetes Goat: {res['hit']}/{res['total']} caught fully, {res['partial']} partly")
