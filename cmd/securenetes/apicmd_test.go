package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mzpworkspace/securenetes/internal/report"
)

type fakeGH struct {
	comments []map[string]any
	calls    []string
}

func (f *fakeGH) call(method, url, _ string, body any) ([]byte, error) {
	f.calls = append(f.calls, method)
	switch method {
	case "GET":
		page := 1
		fmt.Sscanf(url[strings.LastIndex(url, "page=")+5:], "%d", &page)
		lo, hi := (page-1)*100, page*100
		if lo > len(f.comments) {
			lo = len(f.comments)
		}
		if hi > len(f.comments) {
			hi = len(f.comments)
		}
		return json.Marshal(f.comments[lo:hi])
	default:
		return []byte("{}"), nil
	}
}

func withGH(t *testing.T, f *fakeGH) {
	old := ghCall
	ghCall = f.call
	t.Cleanup(func() { ghCall = old })
}

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

var prEnv = map[string]string{"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "7"}

func reportFile(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "r.md")
	_ = os.WriteFile(p, []byte(body), 0o644)
	return p
}

func TestCommentCreatesThenUpdatesOnPage2(t *testing.T) {
	f := &fakeGH{}
	withGH(t, f)
	p := reportFile(t, report.Marker+"\n## r")
	if r, _ := comment(p, envOf(prEnv)); r != "created" {
		t.Fatal(r)
	}
	for i := 0; i < 150; i++ {
		f.comments = append(f.comments, map[string]any{"id": i + 1, "body": "other"})
	}
	f.comments[120]["body"] = report.Marker + " old"
	f.calls = nil
	if r, _ := comment(p, envOf(prEnv)); r != "updated" || f.calls[len(f.calls)-1] != "PATCH" {
		t.Fatal(r, f.calls)
	}
}

func TestCommentSkipsOutsidePullRequests(t *testing.T) {
	if r, _ := comment("x", envOf(map[string]string{"GITHUB_TOKEN": "t"})); !strings.HasPrefix(r, "skipped") {
		t.Fatal(r)
	}
}

func TestClipKeepsUTF8AndLimit(t *testing.T) {
	long := strings.Repeat("🔴", 30000)
	out := clip(long)
	if len(out) > 65536 || !utf8.ValidString(out) || !strings.Contains(out, "truncated") {
		t.Fatal(len(out))
	}
}

// TestScanJSONMatchesContract checks `scan --json` against schemas/scan-result.v1.json (strict: no unknown fields).
func TestScanJSONMatchesContract(t *testing.T) {
	var out strings.Builder
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent")
	run([]string{"scan", "--json", "../../examples/vulnerable"}, &out, io.Discard)
	type finding struct {
		RuleID   *string `json:"rule_id"`
		Title    *string `json:"title"`
		Severity *string `json:"severity"`
		Resource *string `json:"resource"`
		Detail   *string `json:"detail"`
		Fixable  *bool   `json:"fixable"`
		Solution *string `json:"solution"`
		Source   *string `json:"source"`
	}
	var res struct {
		Objects     *int       `json:"objects"`
		Findings    *[]finding `json:"findings"`
		AttackPaths [][]string `json:"attack_paths"`
	}
	dec := json.NewDecoder(strings.NewReader(out.String()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil {
		t.Fatal(err)
	}
	if res.Objects == nil || *res.Objects < 1 || res.Findings == nil || len(*res.Findings) == 0 {
		t.Fatal("objects and findings are required")
	}
	id := regexp.MustCompile(`^SN[0-9]{3}$`)
	for _, f := range *res.Findings {
		if f.RuleID == nil || !id.MatchString(*f.RuleID) || f.Title == nil || f.Severity == nil || !in(levels, *f.Severity) ||
			f.Resource == nil || f.Detail == nil || f.Fixable == nil || f.Solution == nil || f.Source == nil {
			t.Fatalf("finding breaks the contract: %+v", f)
		}
	}
}
