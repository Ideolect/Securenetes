package report

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/deps"
)

func TestMatchesPythonGolden(t *testing.T) {
	raw, _ := os.ReadFile("../../testdata/golden/deps-fake-osv.json")
	var h deps.Hits
	_ = json.Unmarshal(raw, &h)
	fake := func([]deps.Package) (deps.Hits, error) { return h, nil }
	var want map[string]string
	raw, _ = os.ReadFile("../../testdata/golden/report.json")
	_ = json.Unmarshal(raw, &want)
	E := "../../"
	norm := func(s string) string { return strings.ReplaceAll(s, E, "") }
	cases := map[string]Options{
		"paid":  {K8s: []string{E + "examples/vulnerable"}, CICD: []string{E + "examples/cicd/vulnerable"}, Deps: []string{E + "examples/deps"}, WithPaths: true, Lookup: fake},
		"free":  {K8s: []string{E + "examples/vulnerable"}, CICD: []string{E + "examples/cicd/vulnerable"}, Deps: []string{E + "examples/deps"}, Lookup: fake},
		"clean": {K8s: []string{E + "examples/hardened"}, CICD: []string{E + "examples/cicd/hardened"}, WithPaths: true},
	}
	for name, o := range cases {
		o.Warn = io.Discard
		md, _, err := Build(o)
		if err != nil {
			t.Fatal(err)
		}
		if norm(md) != want[name] {
			t.Fatalf("%s report differs:\n--- go\n%s\n--- python\n%s", name, norm(md), want[name])
		}
	}
}
