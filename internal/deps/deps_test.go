package deps

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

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
