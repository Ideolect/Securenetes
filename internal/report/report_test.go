package report

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/deps"
	"github.com/mzpworkspace/securenetes/internal/exploited/exploitedtest"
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

// The pull-request report puts the holes attackers use at the top, says so, and says what the marks rest on.
func TestReportLeadsWithExploited(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/requirements.txt", []byte("aaa==1.0.0\nlog==2.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hits := deps.Hits{
		"PyPI|aaa|1.0.0": {{ID: "GHSA-1", Aliases: []string{exploitedtest.LowEPSS}, Summary: "bad", Severity: "critical"}},
		"PyPI|log|2.0.0": {{ID: "GHSA-2", Aliases: []string{exploitedtest.Log4Shell}, Summary: "log4shell", Severity: "high"}},
	}
	exploitedtest.Use(t)
	md, found, err := Build(Options{Deps: []string{dir}, Lookup: func([]deps.Package) (deps.Hits, error) { return hits, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if found[0].Resource != "PyPI:log@2.0.0" || !found[0].Exploited {
		t.Fatalf("order: %+v", found)
	}
	for _, want := range []string{"**1 is exploited in the wild** (CISA KEV): fix first, at the top.",
		"| **CVE-2021-44228 is exploited in the wild (CISA KEV, used in ransomware campaigns); EPSS 99.9% chance",
		"<sub>exploited-in-the-wild marks from CISA KEV 2026.12.10 (2 exploited CVEs); FIRST EPSS 2026-12-10"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report lacks %q:\n%s", want, md)
		}
	}
	if strings.Index(md, "PyPI:log@2.0.0") > strings.Index(md, "PyPI:aaa@1.0.0") {
		t.Fatalf("the exploited dependency is not first:\n%s", md)
	}
}
