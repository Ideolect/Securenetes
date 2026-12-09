package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/mcp"
)

// The MCP group on the real core: the tools run the real commands in-process, on the Free plan.
func mcpAnswer(t *testing.T, name string, args any) (string, bool) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	var out bytes.Buffer
	s := &mcp.Server{Run: runFree, Version: version}
	if err := s.Serve(strings.NewReader(string(b)+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Result struct {
			Content []struct{ Text string } `json:"content"`
			IsError bool                    `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || len(m.Result.Content) == 0 {
		t.Fatalf("%v: %s", err, out.String())
	}
	return m.Result.Content[0].Text, m.Result.IsError
}

func TestMCPScanAnswersWithTheSolutions(t *testing.T) {
	text, isErr := mcpAnswer(t, "securenetes_scan", map[string]any{"paths": []string{"../../examples/vulnerable"}})
	if isErr || !strings.Contains(text, `"rule_id"`) || !strings.Contains(text, "SN0") {
		t.Fatalf("scan: isError %v\n%.400s", isErr, text)
	}
}

func TestMCPIntelTakesManyToolsTogether(t *testing.T) {
	text, isErr := mcpAnswer(t, "securenetes_intel", map[string]any{"tools": []string{"Mimikatz", "nuclei"}})
	if isErr || !strings.Contains(text, "Mimikatz") || !strings.Contains(text, "nuclei") {
		t.Fatalf("intel: %v %.300s", isErr, text)
	}
}

// MCP is Free and limited even on a machine that holds a paid licence: the plan's guard stays inside the
// company's infrastructure, never behind MCP. And nothing real is ever applied.
func TestMCPIsFreeEvenWithALicenceAndNeverApplies(t *testing.T) {
	tok := businessLicence(t)
	t.Setenv("SECURENETES_LICENSE", tok) // a paying company's machine
	var out bytes.Buffer
	run([]string{"on", "--json", "--out", t.TempDir(), "../../examples/vulnerable"}, &out, &bytes.Buffer{})
	var paid onResult
	if err := json.Unmarshal(out.Bytes(), &paid); err != nil || paid.Plan == "free" {
		t.Fatalf("the CLI on this machine is on the paid plan: %v %q", err, paid.Plan)
	}
	src := "../../examples/vulnerable/app.yaml"
	before, _ := os.ReadFile(src)
	text, _ := mcpAnswer(t, "securenetes_on", map[string]any{"paths": []string{"../../examples/vulnerable"}, "out": t.TempDir()})
	var r onResult
	if err := json.Unmarshal([]byte(text[:strings.LastIndex(text, "}")+1]), &r); err != nil {
		t.Fatalf("%v: %.300s", err, text)
	}
	if r.Plan != "free" || r.Applied || status(r)["apply"] == "done" {
		t.Fatalf("through MCP: plan %q, applied %v: %+v", r.Plan, r.Applied, r.Stages)
	}
	if after, _ := os.ReadFile(src); !bytes.Equal(before, after) {
		t.Fatal("the originals never change")
	}
	if strings.Contains(text, tok) {
		t.Fatal("no licence ever goes through MCP")
	}
}

func TestMCPConfigPrintsEveryClient(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"mcp", "config"}, &out, &errb); code != exitOK {
		t.Fatalf("%d %s", code, errb.String())
	}
	for _, want := range []string{"SOLUTION:", "Free and limited", "Claude Code", "Claude Desktop", "Cursor", "Gemini CLI",
		"VS Code", "Codex", "Windsurf", "cursor://anysphere.cursor-deeplink/mcp/install?name=securenetes"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("mcp config lacks %q", want)
		}
	}
	out.Reset()
	if code := run([]string{"mcp", "config", "nope"}, &out, &errb); code == exitOK {
		t.Fatal("an unknown client must be refused")
	}
}

// The public door runs the real core for many agents at once: answers stay whole and separate (run with -race).
func TestHostedHTTPRunsTheCoreForManyAgentsAtOnce(t *testing.T) {
	h := &mcp.HTTP{Server: &mcp.Server{Run: runFree, Version: "test", Hosted: true}, Burst: 1000, PerMinute: 6000}
	calls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"securenetes_intel","arguments":{"tools":["Mimikatz","Pacu"]}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"securenetes_intel","arguments":{"tools":["nuclei"]}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"securenetes_coverage","arguments":{}}}`,
	}
	var wg sync.WaitGroup
	errs := make(chan string, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(body string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code == http.StatusServiceUnavailable {
				return // busy is an honest answer
			}
			var r struct {
				Result struct {
					IsError bool `json:"isError"`
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"result"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Result.IsError || len(r.Result.Content) != 1 ||
				!json.Valid([]byte(strings.SplitN(r.Result.Content[0].Text, "\n\n(exit code", 2)[0])) {
				errs <- w.Body.String()
			}
		}(calls[i%len(calls)])
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("bad answer: %.300s", e)
	}
}
