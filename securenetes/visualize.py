"""Render the infra graph and findings as one self-contained HTML page."""
from __future__ import annotations

import html
import json

from .graph import Graph
from .rules import Finding

COLORS = {
    "Internet": "#d64545", "Target": "#d64545", "Secret": "#e08a00", "Service": "#2f6fdb",
    "Ingress": "#2f6fdb", "ServiceAccount": "#7a4fd6", "RoleBinding": "#7a4fd6",
    "ClusterRoleBinding": "#7a4fd6", "Role": "#7a4fd6", "ClusterRole": "#7a4fd6",
}
SEV_COLORS = {"critical": "#b42318", "high": "#d64545", "medium": "#e08a00", "low": "#5b6b7a", "info": "#5b6b7a"}

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Securenetes report</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/vis-network/9.1.9/standalone/umd/vis-network.min.js"></script>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1d2430;background:#f7f8fa}
header{padding:18px 24px;background:#111827;color:#fff}header h1{margin:0;font-size:20px}
header p{margin:4px 0 0;color:#cbd5e1;font-size:14px}
main{padding:16px 24px;display:grid;gap:16px}
.card{background:#fff;border:1px solid #e3e7ee;border-radius:10px;padding:14px}
#graph{height:520px}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{padding:8px 12px;border-radius:8px;background:#f1f4f8;font-size:14px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eef1f5;vertical-align:top}
.sev{color:#fff;border-radius:6px;padding:2px 6px;font-size:12px}
ol li{margin:4px 0;font-size:13px}code{font-size:12px}
</style></head><body>
<header><h1>Securenetes attack graph</h1><p>__SUMMARY__</p></header>
<main>
<div class="card stats">__STATS__</div>
<div class="card"><h3 style="margin-top:0">Infra map (red edges = attack path)</h3><div id="graph"></div></div>
<div class="card"><h3 style="margin-top:0">Attack paths</h3>__PATHS__</div>
<div class="card"><h3 style="margin-top:0">Findings</h3><table><thead><tr><th>Solution</th><th>Severity</th><th>Rule</th><th>Resource</th><th>Problem</th><th>Auto-fix</th></tr></thead><tbody>__ROWS__</tbody></table></div>
</main>
<script>
const data = __DATA__;
if (window.vis) {
  const nodes = new vis.DataSet(data.nodes), edges = new vis.DataSet(data.edges);
  new vis.Network(document.getElementById('graph'), {nodes, edges}, {
    layout:{improvedLayout:true}, physics:{stabilization:true, barnesHut:{springLength:140}},
    nodes:{shape:'dot', size:14, font:{size:12}}, edges:{arrows:'to', font:{size:10, align:'middle'}, smooth:{type:'dynamic'}}
  });
} else {
  document.getElementById('graph').textContent = 'Graph library could not load (offline). The tables below still list every path and finding.';
}
</script></body></html>
"""


def render(g: Graph, findings: list[Finding], paths: list[list[str]]) -> str:
    on_path = {(p[i], p[i + 1]) for p in paths for i in range(len(p) - 1)}
    hot_nodes = {n for p in paths for n in p}
    nodes = [{"id": n, "label": n.replace("/default/", "/").replace("/_cluster/", "/"),
              "title": f"{k}: {n}", "color": COLORS.get(k, "#4b8b5a"),
              "size": 20 if n in hot_nodes else 13} for n, k in g.nodes.items()]
    edges = [{"from": s, "to": d, "label": lbl,
              "color": {"color": "#d64545" if (s, d) in on_path else "#9aa5b1"},
              "width": 3 if (s, d) in on_path else 1} for s, d, lbl in g.edges]
    data = json.dumps({"nodes": nodes, "edges": edges}).replace("</", "<\\/")

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    stats = "".join(f'<div class="stat"><b>{counts.get(s, 0)}</b> {s}</div>'
                    for s in ("critical", "high", "medium", "low"))
    stats += f'<div class="stat"><b>{len(paths)}</b> attack paths</div>'

    rows = "".join(
        f'<tr><td><b>{html.escape(f.solution)}</b></td><td><span class="sev" style="background:{SEV_COLORS[f.severity]}">{f.severity}</span></td>'
        f"<td>{f.rule_id} {html.escape(f.title)}</td><td><code>{html.escape(f.resource)}</code></td>"
        f"<td>{html.escape(f.detail)}</td><td>{'yes' if f.fixable else 'manual'}</td></tr>"
        for f in findings) or '<tr><td colspan="6">No findings.</td></tr>'
    path_html = ("<ol>" + "".join("<li>" + " &rarr; ".join(f"<code>{html.escape(n)}</code>" for n in p) + "</li>"
                                  for p in paths) + "</ol>") if paths else "<p>No path from the internet to a secret, the node or cluster-admin.</p>"
    summary = f"{len(findings)} findings, {len(paths)} attack paths, {len(g.nodes)} resources mapped"
    return (PAGE.replace("__SUMMARY__", summary).replace("__STATS__", stats).replace("__PATHS__", path_html)
            .replace("__ROWS__", rows).replace("__DATA__", data))
