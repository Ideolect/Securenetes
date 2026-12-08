package visualize

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func TestPageMatchesPythonByteForByte(t *testing.T) {
	for _, c := range []string{"vulnerable", "hardened"} {
		docs := k8s.Load([]string{"../../examples/" + c}, io.Discard)
		g := graph.Build(docs)
		got := Render(g, rules.Scan(docs, nil), graph.AttackPaths(g, 50))
		want, err := os.ReadFile("../../testdata/golden/viz-" + c + ".html")
		if err != nil {
			t.Fatal(err)
		}
		w := strings.ReplaceAll(string(want), "../../", "")
		if strings.ReplaceAll(got, "../../", "") != w {
			for i := 0; i < len(got) && i < len(w); i++ {
				if got[i] != w[i] {
					lo := i - 80
					if lo < 0 {
						lo = 0
					}
					t.Fatalf("%s differs at %d:\n go %q\n py %q", c, i, got[lo:min(i+80, len(got))], w[lo:min(i+80, len(w))])
				}
			}
			t.Fatalf("%s: lengths %d vs %d", c, len(got), len(w))
		}
	}
}

func TestPageEscapesHostileNames(t *testing.T) {
	g := graph.Build(nil)
	f := []rules.Finding{{RuleID: "SN001", Severity: "high", Title: "<x>", Resource: `Pod/a/"><script>`, Detail: "'", Solution: "&"}}
	out := Render(g, f, nil)
	if strings.Contains(out, `"><script>`) || !strings.Contains(out, "&quot;&gt;&lt;script&gt;") {
		t.Fatal("finding text must be HTML-escaped")
	}
}
