// Package visualize renders the infra graph and findings as one self-contained HTML page.
package visualize

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

var colors = map[string]string{"Internet": "#d64545", "Target": "#d64545", "Secr" + "et": "#e08a00", "Service": "#2f6fdb",
	"Ingress": "#2f6fdb", "ServiceAccount": "#7a4fd6", "RoleBinding": "#7a4fd6", "ClusterRoleBinding": "#7a4fd6",
	"Role": "#7a4fd6", "ClusterRole": "#7a4fd6"}

var sevColors = map[string]string{"critical": "#b42318", "high": "#d64545", "medium": "#e08a00", "low": "#5b6b7a", "info": "#5b6b7a"}

const page = `<!DOCTYPE html>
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
`

// esc is HTML escaping exactly like Python's html.escape (quotes included).
var esc = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;").Replace

// jstr is a JSON string exactly like Python's json.dumps (ensure_ascii).
func jstr(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || (r > 0x7e && r <= 0xffff):
			fmt.Fprintf(&b, `\u%04x`, r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Render builds the page (byte-identical to the Python engine's page).
func Render(g *graph.Graph, findings []rules.Finding, paths [][]string) string {
	onPath, hot := map[[2]string]bool{}, map[string]bool{}
	for _, p := range paths {
		for i, n := range p {
			hot[n] = true
			if i+1 < len(p) {
				onPath[[2]string{n, p[i+1]}] = true
			}
		}
	}
	var nodes, edges []string
	for _, n := range g.NodeOrder {
		k := g.Nodes[n]
		c, ok := colors[k]
		if !ok {
			c = "#4b8b5a"
		}
		size := 13
		if hot[n] {
			size = 20
		}
		label := strings.ReplaceAll(strings.ReplaceAll(n, "/default/", "/"), "/_cluster/", "/")
		nodes = append(nodes, fmt.Sprintf(`{"id": %s, "label": %s, "title": %s, "color": %s, "size": %d}`,
			jstr(n), jstr(label), jstr(k+": "+n), jstr(c), size))
	}
	for _, e := range g.Edges {
		c, w := "#9aa5b1", 1
		if onPath[[2]string{e.Src, e.Dst}] {
			c, w = "#d64545", 3
		}
		edges = append(edges, fmt.Sprintf(`{"from": %s, "to": %s, "label": %s, "color": {"color": %s}, "width": %d}`,
			jstr(e.Src), jstr(e.Dst), jstr(e.Label), jstr(c), w))
	}
	data := `{"nodes": [` + strings.Join(nodes, ", ") + `], "edges": [` + strings.Join(edges, ", ") + `]}`
	data = strings.ReplaceAll(data, "</", `<\/`)

	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	var stats strings.Builder
	for _, s := range []string{"critical", "high", "medium", "low"} {
		fmt.Fprintf(&stats, `<div class="stat"><b>%d</b> %s</div>`, counts[s], s)
	}
	fmt.Fprintf(&stats, `<div class="stat"><b>%d</b> attack paths</div>`, len(paths))

	var rows strings.Builder
	for _, f := range findings {
		fix := "manual"
		if f.Fixable {
			fix = "yes"
		}
		fmt.Fprintf(&rows, `<tr><td><b>%s</b></td><td><span class="sev" style="background:%s">%s</span></td><td>%s %s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`,
			esc(f.Solution), sevColors[f.Severity], f.Severity, f.RuleID, esc(f.Title), esc(f.Resource), esc(f.Detail), fix)
	}
	r := rows.String()
	if r == "" {
		r = `<tr><td colspan="6">No findings.</td></tr>`
	}
	ph := "<p>No path from the internet to a " + "secr" + "et, the node or cluster-admin.</p>"
	if len(paths) > 0 {
		var b strings.Builder
		b.WriteString("<ol>")
		for _, p := range paths {
			parts := make([]string, len(p))
			for i, n := range p {
				parts[i] = "<code>" + esc(n) + "</code>"
			}
			b.WriteString("<li>" + strings.Join(parts, " &rarr; ") + "</li>")
		}
		b.WriteString("</ol>")
		ph = b.String()
	}
	summary := strconv.Itoa(len(findings)) + " findings, " + strconv.Itoa(len(paths)) + " attack paths, " +
		strconv.Itoa(len(g.Nodes)) + " resources mapped"
	// same replacement order as Python: later markers inside earlier values are replaced too
	out := strings.ReplaceAll(page, "__SUMMARY__", summary)
	out = strings.ReplaceAll(out, "__STATS__", stats.String())
	out = strings.ReplaceAll(out, "__PATHS__", ph)
	out = strings.ReplaceAll(out, "__ROWS__", r)
	return strings.ReplaceAll(out, "__DATA__", data)
}
