package knowledge

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func TestAnswersMatchPython(t *testing.T) {
	kb, err := Open(filepath.Join(t.TempDir(), "kb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer kb.Close()
	if _, err := kb.BuildCore(); err != nil {
		t.Fatal(err)
	}
	if _, err := kb.AddFindings(rules.Scan(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), nil)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile("../../testdata/golden/knowledge-answers.json")
	var want map[string]any
	_ = json.Unmarshal(raw, &want)
	for q, w := range want {
		a, err := kb.Answer(q)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(a)
		var got map[string]any
		_ = json.Unmarshal(b, &got)
		wm := w.(map[string]any)
		// results with near-equal BM25 scores may come in another order on another SQLite build: the fixes
		// (the answer) must match exactly, the lists of sources must hold the same items.
		for _, k := range []string{"sources", "techniques", "tools", "findings"} {
			got[k], wm[k] = sorted(got[k]), sorted(wm[k])
		}
		if !reflect.DeepEqual(any(got), w) {
			g, _ := json.MarshalIndent(got, "", " ")
			ww, _ := json.MarshalIndent(w, "", " ")
			t.Errorf("%q:\n got %s\nwant %s", q, g, ww)
		}
	}
}

func TestQuestionCannotInjectFTS(t *testing.T) {
	kb, _ := Open(filepath.Join(t.TempDir(), "kb.db"))
	defer kb.Close()
	_, _ = kb.BuildCore()
	if _, err := kb.Search(`" OR item_fts MATCH "*`, 5); err != nil {
		t.Fatalf("quoted search must not fail: %v", err)
	}
}

func sorted(v any) any {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		out = append(out, x.(string))
	}
	sort.Strings(out)
	res := make([]any, len(out))
	for i, s := range out {
		res[i] = s
	}
	return res
}
