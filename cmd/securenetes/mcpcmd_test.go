package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/mcp"
)

// The MCP group on the real core: the tools run the real commands in-process.
func mcpAnswer(t *testing.T, lic, name string, args any) (string, bool) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	var out bytes.Buffer
	s := &mcp.Server{Run: run, Licence: lic, Version: version}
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
	text, isErr := mcpAnswer(t, "", "securenetes_scan", map[string]any{"paths": []string{"../../examples/vulnerable"}})
	if isErr || !strings.Contains(text, `"rule_id"`) || !strings.Contains(text, "SN0") {
		t.Fatalf("scan: isError %v\n%.400s", isErr, text)
	}
}

func TestMCPIntelTakesManyToolsTogether(t *testing.T) {
	text, isErr := mcpAnswer(t, "", "securenetes_intel", map[string]any{"tools": []string{"Mimikatz", "nuclei"}})
	if isErr || !strings.Contains(text, "Mimikatz") || !strings.Contains(text, "nuclei") {
		t.Fatalf("intel: %v %.300s", isErr, text)
	}
}

func TestMCPOnHealsACopyAndNeverApplies(t *testing.T) {
	tok := businessLicence(t)
	src := "../../examples/vulnerable/app.yaml"
	before, _ := os.ReadFile(src)
	text, _ := mcpAnswer(t, tok, "securenetes_on", map[string]any{"paths": []string{"../../examples/vulnerable"}, "out": t.TempDir()})
	var r onResult
	if err := json.Unmarshal([]byte(text[:strings.LastIndex(text, "}")+1]), &r); err != nil {
		t.Fatalf("%v: %.300s", err, text)
	}
	if st := status(r); st["heal"] != "done" || st["apply"] != "skipped" || r.Applied {
		t.Fatalf("on through MCP must heal a copy and never apply: %+v", r.Stages)
	}
	if after, _ := os.ReadFile(src); !bytes.Equal(before, after) {
		t.Fatal("the originals never change")
	}
	if strings.Contains(text, tok) {
		t.Fatal("the licence must never be echoed")
	}
}

func TestMCPConfigPrintsEveryClient(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"mcp", "config"}, &out, &errb); code != exitOK {
		t.Fatalf("%d %s", code, errb.String())
	}
	for _, want := range []string{"SOLUTION:", "Claude Code", "Claude Desktop", "Cursor", "Gemini CLI", "VS Code", "Codex",
		"Windsurf", "cursor://anysphere.cursor-deeplink/mcp/install?name=securenetes"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("mcp config lacks %q", want)
		}
	}
	out.Reset()
	if code := run([]string{"mcp", "config", "nope"}, &out, &errb); code == exitOK {
		t.Fatal("an unknown client must be refused")
	}
}
