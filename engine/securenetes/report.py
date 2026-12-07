"""PR report: one Markdown comment that leads with the fix.

Used by the GitHub Action (action/) and any CI: `securenetes report --k8s k8s/ --cicd . -o report.md`.
"""
from __future__ import annotations

from . import cicd
from .chokepoints import choke_points
from .graph import attack_paths, build_graph
from .loader import load_docs
from .rules import SEVERITY_ORDER, Finding, scan

MARKER = "<!-- securenetes-report -->"
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "info": "⚪"}


def _rows(findings: list[Finding], limit: int) -> list[str]:
    out = ["| | Rule | Where | Solution | Problem |", "|---|---|---|---|---|"]
    for f in findings[:limit]:
        where = f.resource.replace("|", "/")
        out.append(f"| {ICON[f.severity]} | {f.rule_id} | `{where}` | {f.solution} | {f.detail} |")
    if len(findings) > limit:
        out.append(f"\n_…and {len(findings) - limit} more (see the job log / artifact)._")
    return out


def build(k8s_paths: list[str] | None, cicd_paths: list[str] | None, with_paths: bool = True,
          limit: int = 25, on_docs=None) -> tuple[str, list[Finding]]:
    k8s_findings, ci_findings, lines = [], [], [MARKER, "## Securenetes"]
    choke = None
    if k8s_paths:
        docs = load_docs(k8s_paths)
        if on_docs:
            on_docs(docs)  # plan limits
        k8s_findings = scan(docs)
        if with_paths:
            g = build_graph(docs)
            if attack_paths(g):
                choke = choke_points(g, k8s_findings)
    if cicd_paths:
        ci_findings = cicd.scan_pipelines(cicd.load_pipelines(cicd_paths))
    allf = sorted(k8s_findings + ci_findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id))
    fixable = sum(f.fixable for f in allf)
    if not allf:
        lines.append("✅ No holes found in the scanned Kubernetes manifests and pipelines.")
        return "\n".join(lines) + "\n", allf
    lines.append(f"**{len(allf)} holes** ({sum(f.severity in ('critical', 'high') for f in allf)} critical/high). "
                 f"**{fixable} can be fixed automatically** with `securenetes fix` / `securenetes cicd --fix`.")
    if choke:
        lines += ["", f"### Solution first: {len(choke['actions'])} fix(es) close all {choke['paths']} attack paths"]
        for i, a in enumerate(choke["actions"], 1):
            lines.append(f"{i}. **{a['rule']}** `{a['resource']}`: {a['how']}" + (" _(auto-fix)_" if a["auto_fix"] else ""))
    if k8s_findings:
        lines += ["", f"### Kubernetes ({len(k8s_findings)})", *_rows(k8s_findings, limit)]
    if ci_findings:
        lines += ["", f"### CI/CD pipelines ({len(ci_findings)})", *_rows(ci_findings, limit)]
    lines += ["", "<sub>Holes that a fix closed are locked: if they come back, this check fails.</sub>"]
    return "\n".join(lines) + "\n", allf
