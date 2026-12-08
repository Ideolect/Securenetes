package intel

import (
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/coverage"
	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func golden(t *testing.T, name string) any {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/golden/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

func same(t *testing.T, name string, got any) {
	t.Helper()
	b, _ := json.Marshal(got)
	var g any
	_ = json.Unmarshal(b, &g)
	if want := golden(t, name); !reflect.DeepEqual(g, want) {
		w, _ := json.Marshal(want)
		gs := string(b)
		ws := string(w)
		for i := 0; i < len(gs) && i < len(ws); i++ {
			if gs[i] != ws[i] {
				lo := i - 120
				if lo < 0 {
					lo = 0
				}
				t.Fatalf("%s differs at %d:\n got …%s\nwant …%s", name, i, gs[lo:min(i+120, len(gs))], ws[lo:min(i+120, len(ws))])
			}
		}
		t.Fatalf("%s differs (length %d vs %d)", name, len(gs), len(ws))
	}
}

func findings() []rules.Finding {
	return rules.Scan(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), nil)
}

func TestAnalyzeMatchesPython(t *testing.T) { same(t, "intel-analyze-vulnerable", Analyze(findings())) }

func TestToolCoverageMatchesPython(t *testing.T) { same(t, "intel-tool-coverage", ToolCoverage()) }

func TestToolReportsMatchPython(t *testing.T) {
	f := findings()
	out := map[string]ToolReport{}
	for _, n := range []string{"Mimikatz", "Responder", "mqtt-pwn", "Flipper Zero", "nuclei", "gobuster", "sqlmap", "Ghidra"} {
		r, ok := Report(n, f)
		if !ok {
			t.Fatalf("unknown tool %s", n)
		}
		out[n] = r
	}
	same(t, "intel-tool-reports", out)
}

func TestHealPlanAndLayersMatchPython(t *testing.T) {
	var open []string
	for _, r := range Analyze(findings()) {
		if r.Status == "open" {
			open = append(open, r.ID)
		}
	}
	same(t, "intel-heal-plan-vulnerable", HealPlan(open))
	layers := map[string][]Layer{}
	for _, tech := range Techniques {
		layers[tech.ID] = LayersFor(tech.ID)
	}
	same(t, "intel-layers", layers)
}

func TestExplainPathsMatchPython(t *testing.T) {
	g := graph.Build(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard))
	labels := map[[2]string]string{}
	for _, e := range g.Edges {
		if _, ok := labels[[2]string{e.Src, e.Dst}]; !ok {
			labels[[2]string{e.Src, e.Dst}] = e.Label
		}
	}
	type pr struct {
		Path []string `json:"path"`
		Hops []Hop    `json:"hops"`
	}
	var out []pr
	for _, p := range graph.AttackPaths(g, 50) {
		out = append(out, pr{p, ExplainPath(p, labels)})
	}
	same(t, "intel-paths-vulnerable", out)
}

func TestCoverageMatchesPython(t *testing.T) {
	same(t, "coverage-k8s", coverage.Report())
	if u := coverage.Unmapped(); len(u) != 0 {
		t.Fatalf("rules without an OWASP risk: %v", u)
	}
}

func TestEveryToolAndTechniqueHeals(t *testing.T) {
	for _, tech := range Techniques {
		if len(LayersFor(tech.ID)) == 0 {
			t.Errorf("%s has no heal layers", tech.ID)
		}
	}
	c := ToolCoverage()
	if c.ToolsWithHealPlan != c.UniqueTools || c.CatalogToolsWithHealPlan != c.CatalogTools {
		t.Fatalf("tools without a heal plan: %+v", c)
	}
}

func TestPackWithoutHealIsRefused(t *testing.T) {
	cases := map[string]string{
		"attack_tools:\n  x: {tactic: E, techniques: [NOPE]}\n":           "unknown",
		"techniques:\n  - {id: SN-T2, name: n, tactic: t, approach: a}\n": "heal layers",
		"heal:\n  T0855:\n    - [NotATool, prevent, auto, x]\n":           "fix heal layer",
		"heal:\n  T0855:\n    - [Zeek, respond, auto, x]\n":               "need approval",
	}
	for body, why := range cases {
		_, err := LoadPack([]byte("pack: bad\ndomain: iot\n"+body), "bad.yaml")
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: want %q, got %v", body, why, err)
		}
	}
}

func TestNewPackGrowsWithoutCode(t *testing.T) {
	_, err := LoadPack([]byte(`
pack: test-ot
domain: iot
collector: "OT collector"
techniques:
  - {id: SN-TEST-1, name: "Test technique", tactic: Execution, approach: "x"}
attack_tools:
  newtool: {tactic: Execution, techniques: [SN-TEST-1, T0855]}
heal:
  SN-TEST-1:
    - ["ICS protocol firewall", prevent, audit, "block it"]
    - ["Zeek", detect, auto, "watch it"]
`), "ot.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := Report("newtool", nil); !ok || r.Scope != "iot" {
		t.Fatal("a new pack's tool must be known at once")
	}
}
