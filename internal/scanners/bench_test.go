package scanners

import (
	"fmt"
	"os"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

var benchSinkLeads []Lead
var benchSinkFindings []rules.Finding

func benchFixture(b *testing.B, name string) []byte {
	b.Helper()
	raw, err := os.ReadFile("../../testdata/bench/" + name)
	if err != nil {
		b.Fatal(err)
	}
	return raw
}

func benchParse(b *testing.B, format, fixture string) {
	raw := benchFixture(b, fixture)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		leads, err := Parse(format, raw)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkLeads = leads
	}
}

// The five biggest scanner formats in the catalogue, over committed fixtures (testdata/bench).
func BenchmarkParseTrivySARIF(b *testing.B)   { benchParse(b, SARIF, "trivy.sarif.json") }
func BenchmarkParseGrypeSARIF(b *testing.B)   { benchParse(b, SARIF, "grype.sarif.json") }
func BenchmarkParseSemgrepSARIF(b *testing.B) { benchParse(b, SARIF, "semgrep.sarif.json") }
func BenchmarkParseNuclei(b *testing.B)       { benchParse(b, Nuclei, "nuclei.jsonl") }
func BenchmarkParseZAP(b *testing.B)          { benchParse(b, ZAP, "zap.json") }

// Correlating 20,000 findings from four scanners into one bug each.
func BenchmarkCorrelate20000(b *testing.B) {
	sources := []string{"trivy", "grype", "semgrep", "nuclei"}
	sevs := []string{"critical", "high", "medium", "low"}
	in := make([]rules.Finding, 20000)
	for i := range in {
		src := sources[i%len(sources)]
		in[i] = rules.Finding{
			RuleID:   "SCN100",
			Severity: sevs[i%len(sevs)],
			Resource: fmt.Sprintf("requirements-%d.txt:%d", i%100, i%50),
			Title:    fmt.Sprintf("%s: CVE-2025-%04d package-%d", src, i%2000, i%500),
			Detail:   "reported by " + src + "; a lead until the mirror proves it",
			Source:   src,
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkFindings = correlate(in)
	}
}
