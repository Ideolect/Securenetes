package cicd

import (
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

func asJSON(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestMatchesPythonGolden(t *testing.T) {
	for _, ex := range []string{"vulnerable", "hardened"} {
		raw, err := os.ReadFile("../../testdata/golden/cicd-" + ex + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var want map[string]any
		_ = json.Unmarshal(raw, &want)
		// golden paths are relative to the repo root; ours to this package
		pipes := Load([]string{"../../examples/cicd/" + ex}, io.Discard)
		norm := func(fs []rules.Finding) any {
			for i := range fs {
				fs[i].Resource = strings.Replace(fs[i].Resource, "../../", "", 1)
				fs[i].Source = strings.Replace(fs[i].Source, "../../", "", 1)
			}
			if fs == nil {
				fs = []rules.Finding{}
			}
			return asJSON(fs)
		}
		fixed, closed, after := Fix(pipes)
		got := map[string]any{"scan": norm(Scan(pipes)), "closed": norm(closed), "after": norm(after)}
		var docs []any
		for _, p := range fixed {
			docs = append(docs, asJSON(p.Doc))
		}
		got["fixed_docs"] = docs
		if docs == nil {
			got["fixed_docs"] = []any{}
		}
		for _, k := range []string{"scan", "closed", "after", "fixed_docs"} {
			if !reflect.DeepEqual(got[k], want[k]) {
				g, _ := json.MarshalIndent(got[k], "", " ")
				w, _ := json.MarshalIndent(want[k], "", " ")
				t.Fatalf("%s %s:\n got %s\nwant %s", ex, k, g, w)
			}
		}
	}
}

func TestCoverage(t *testing.T) {
	raw, _ := os.ReadFile("../../testdata/golden/coverage-cicd.json")
	var want any
	_ = json.Unmarshal(raw, &want)
	if !reflect.DeepEqual(asJSON(Coverage()), want) {
		t.Fatal("CI/CD coverage differs from the reference")
	}
}

func TestDumpKeepsOnFirst(t *testing.T) {
	pipes := Load([]string{"../../examples/cicd/vulnerable"}, io.Discard)
	fixed, _, _ := Fix(pipes)
	for _, p := range fixed {
		b, _ := Dump(p)
		s := string(b)
		if strings.Contains(s, "\non:") && strings.Index(s, "on:") > strings.Index(s, "jobs:") {
			t.Fatalf("on: must come before jobs:\n%s", s)
		}
		if strings.Contains(s, "True:") {
			t.Fatalf("on: must not be written as True:\n%s", s)
		}
	}
}
