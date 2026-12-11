package deps

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/exploited/exploitedtest"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func fake(t *testing.T) Lookup {
	raw, err := os.ReadFile("../../testdata/golden/deps-fake-osv.json")
	if err != nil {
		t.Fatal(err)
	}
	var h Hits
	_ = json.Unmarshal(raw, &h)
	return func([]Package) (Hits, error) { return h, nil }
}

type goldenDeps struct {
	Packages          [][]any         `json:"packages"`
	Findings          []rules.Finding `json:"findings"`
	FixedRequirements string          `json:"fixed_requirements"`
	Changed           int             `json:"changed"`
}

func load(t *testing.T) goldenDeps {
	raw, _ := os.ReadFile("../../testdata/golden/deps.json")
	var g goldenDeps
	_ = json.Unmarshal(raw, &g)
	return g
}

func rel(s string) string { return strings.Replace(s, "../../", "", 1) }

func TestMatchesPythonGolden(t *testing.T) {
	g := load(t)
	f, pkgs, _ := Scan([]string{"../../examples/deps"}, fake(t), io.Discard)
	var got [][]any
	for _, p := range pkgs {
		got = append(got, []any{p.Ecosystem, p.Name, p.Version, rel(p.Source), float64(p.Line)})
	}
	if !reflect.DeepEqual(got, g.Packages) {
		t.Fatalf("packages:\n got %v\nwant %v", got, g.Packages)
	}
	for i := range f {
		f[i].Source = rel(f[i].Source)
	}
	if !reflect.DeepEqual(f, g.Findings) {
		a, _ := json.MarshalIndent(f, "", " ")
		b, _ := json.MarshalIndent(g.Findings, "", " ")
		t.Fatalf("findings:\n got %s\nwant %s", a, b)
	}
}

func TestFixBumpsOnlyInsideTheMajor(t *testing.T) {
	g := load(t)
	dir := t.TempDir()
	src, _ := os.ReadFile("../../examples/deps/api/requirements.txt")
	_ = os.MkdirAll(filepath.Join(dir, "api"), 0o755)
	p := filepath.Join(dir, "api", "requirements.txt")
	_ = os.WriteFile(p, src, 0o644)
	_, pkgs, hits := Scan([]string{dir}, fake(t), io.Discard)
	changed, err := FixRequirements(pkgs, hits)
	if err != nil || len(changed) != g.Changed {
		t.Fatalf("changed %v err %v", changed, err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != g.FixedRequirements {
		t.Fatalf("fixed requirements:\n%s\nwant\n%s", got, g.FixedRequirements)
	}
}

func TestVersionOrder(t *testing.T) {
	if cmpVer("1.10.0", "1.2.0") <= 0 || cmpVer("3.2.25", "3.2.13") <= 0 || cmpVer("1.0", "1.0.0") >= 0 {
		t.Fatal("version comparison is wrong")
	}
}

// The advisory attackers use is the one a dependency finding names first, even when another is more severe, and
// the finding says how many of its holes are exploited in the wild; those findings come first.
func TestExploitedAdvisoriesFirst(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("aaa==1.0.0\nzzz==2.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hits := Hits{
		"PyPI|aaa|1.0.0": {{ID: "GHSA-crit", Aliases: []string{exploitedtest.LowEPSS}, Summary: "critical one", Severity: "critical"}},
		"PyPI|zzz|2.0.0": {
			{ID: "GHSA-a", Aliases: []string{exploitedtest.HighEPSS}, Summary: "high one", Severity: "high"},
			{ID: "GHSA-b", Aliases: []string{exploitedtest.KEVOnly}, Summary: "attackers use this", Severity: "medium"},
		},
	}
	lookup := func([]Package) (Hits, error) { return hits, nil }
	before, _, _ := Scan([]string{dir}, lookup, io.Discard)
	if before[0].Resource != "PyPI:aaa@1.0.0" || before[1].Exploited || !strings.Contains(before[1].Detail, "(CVE-2024-0002, CVE-2026-136858)") {
		t.Fatalf("with no copy the order is severity's: %+v", before)
	}
	exploitedtest.Use(t)
	f, _, _ := Scan([]string{dir}, lookup, io.Discard)
	if f[0].Resource != "PyPI:zzz@2.0.0" || !f[0].Exploited || f[0].CVE != exploitedtest.KEVOnly ||
		!strings.HasPrefix(f[0].Detail, "1 exploited in the wild (CISA KEV); 2 known vulnerabilities (CVE-2026-136858, CVE-2024-0002): attackers use this") {
		t.Fatalf("exploited first: %+v", f[0])
	}
	if f[1].Exploited || f[1].CVE != exploitedtest.LowEPSS || f[1].EPSS != 0.04753 {
		t.Fatalf("the rest keep severity order, marked with EPSS: %+v", f[1])
	}
}
