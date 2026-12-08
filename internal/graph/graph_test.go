package graph

import (
	"encoding/json"
	"io"
	"os"
	"testing"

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

func roundtrip(v any) any {
	raw, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(raw, &out)
	return out
}

func TestChokePointsMatchGolden(t *testing.T) {
	for _, ex := range []string{"vulnerable", "hardened"} {
		docs := k8s.Load([]string{"../../examples/" + ex}, io.Discard)
		got := roundtrip(ChokePoints(Build(docs), rules.Scan(docs, nil)))
		want := golden(t, "chokepoints-"+ex)
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		if string(g) != string(w) {
			t.Fatalf("%s:\n got %s\nwant %s", ex, g, w)
		}
	}
}

func TestCutClosesEveryPath(t *testing.T) {
	docs := k8s.Load([]string{"../../examples/vulnerable"}, io.Discard)
	g := Build(docs)
	res := ChokePoints(g, rules.Scan(docs, nil))
	var cut [][]string
	for _, p := range res.ChokePoints {
		cut = append(cut, p.Edge)
	}
	if res.Paths == 0 || len(RemainingPathsAfter(g, cut)) != 0 {
		t.Fatalf("cut must close all %d paths", res.Paths)
	}
}
