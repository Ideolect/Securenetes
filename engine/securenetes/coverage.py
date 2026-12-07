"""Coverage scoreboard: which rules answer which OWASP Kubernetes Top 10 risk.

`securenetes coverage` prints it; the test suite fails if a risk has no rule
or a rule is not mapped, so coverage can only go up. Add the 2025 list, CIS
Kubernetes Benchmark and MITRE ATT&CK for Containers here as they are mapped.
"""
from __future__ import annotations

from .rules import RULES

OWASP_K8S_2022 = {
    "K01": "Insecure Workload Configurations",
    "K02": "Supply Chain Vulnerabilities",
    "K03": "Overly Permissive RBAC Configurations",
    "K04": "Lack of Centralized Policy Enforcement",
    "K05": "Inadequate Logging and Monitoring",
    "K06": "Broken Authentication Mechanisms",
    "K07": "Missing Network Segmentation Controls",
    "K08": "Secrets Management Failures",
    "K09": "Misconfigured Cluster Components",
    "K10": "Outdated and Vulnerable Kubernetes Components",
}

# rule -> risks it covers (first one is the main one)
RULE_RISKS = {
    "SN001": ["K01"], "SN002": ["K01"], "SN003": ["K01"], "SN004": ["K01"], "SN005": ["K01"],
    "SN006": ["K02"], "SN007": ["K01"], "SN008": ["K01"], "SN009": ["K01"], "SN010": ["K08"],
    "SN011": ["K03", "K08"], "SN012": ["K03"], "SN013": ["K03"], "SN014": ["K07"], "SN015": ["K07"],
    "SN016": ["K01"], "SN017": ["K01", "K07"], "SN018": ["K01"], "SN019": ["K02", "K10"],
    "SN020": ["K03"], "SN021": ["K03", "K06"], "SN022": ["K04"], "SN023": ["K05"], "SN024": ["K05"],
    "SN025": ["K06"], "SN026": ["K06", "K08"], "SN027": ["K07"], "SN028": ["K08"], "SN029": ["K08"],
    "SN030": ["K09", "K06", "K08"], "SN031": ["K09", "K06"], "SN032": ["K09", "K08"],
    "SN033": ["K10"], "SN034": ["K10"],
    "SN035": ["K07"], "SN036": ["K02"], "SN037": ["K02", "K08"], "SN038": ["K02", "K06"],
    "SN039": ["K07"], "SN040": ["K06"], "SN041": ["K07"], "SN042": ["K01"],
}

# Capabilities outside the rule list that also answer a risk.
ENGINE_FEATURES = {
    "K04": "admission gate (`securenetes gate`) blocks risky objects cluster-wide",
    "K05": "switch + regression lock report every change that adds a hole",
}


def report() -> list[dict]:
    rows = []
    for k, title in OWASP_K8S_2022.items():
        rules = [r for r in RULES if k in RULE_RISKS.get(r.id, [])]
        rows.append({"risk": k, "title": title, "rules": [r.id for r in rules],
                     "auto_fix": [r.id for r in rules if r.fix], "engine": ENGINE_FEATURES.get(k, "")})
    return rows


def unmapped_rules() -> list[str]:
    return [r.id for r in RULES if r.id not in RULE_RISKS]
