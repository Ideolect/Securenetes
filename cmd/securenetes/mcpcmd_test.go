package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// mcp sends the lines to a fresh server and returns its answers, one per request.
func mcp(t *testing.T, lic string, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, lic); err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not one JSON message per line: %q", l)
		}
		got = append(got, m)
	}
	return got
}

func callLine(id int, name string, args any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	return string(b)
}

func result(t *testing.T, m map[string]any) (string, bool) {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	c := r["content"].([]any)[0].(map[string]any)
	return c["text"].(string), r["isError"].(bool)
}

const initLine = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"%s","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`

func TestMCPHandshakeNegotiatesTheVersion(t *testing.T) {
	for want, asked := range map[string]string{"2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", mcpProtocols[0]: "1999-01-01"} {
		got := mcp(t, "", strings.Replace(initLine, "%s", asked, 1))
		r := got[0]["result"].(map[string]any)
		if r["protocolVersion"] != want || r["serverInfo"].(map[string]any)["name"] != "securenetes" {
			t.Fatalf("asked %s: %v", asked, r)
		}
		if _, ok := r["capabilities"].(map[string]any)["tools"]; !ok {
			t.Fatal("the server must offer tools")
		}
	}
}

func TestMCPToolsAreDescribedAndNeverApply(t *testing.T) {
	got := mcp(t, "", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := got[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 8 {
		t.Fatalf("tools: %d", len(tools))
	}
	for _, x := range tools {
		tl := x.(map[string]any)
		name := tl["name"].(string)
		if !strings.HasPrefix(name, "securenetes_") || tl["description"] == "" || tl["inputSchema"].(map[string]any)["type"] != "object" {
			t.Errorf("tool %v", tl)
		}
		if tl["annotations"].(map[string]any)["destructiveHint"] != false {
			t.Errorf("%s: no tool may be destructive", name)
		}
		b, _ := json.Marshal(tl)
		if strings.Contains(string(b), `"apply"`) {
			t.Errorf("%s: no tool takes apply", name)
		}
	}
	for _, tool := range mcpTools() {
		a, _ := tool.args(mcpArgs{Paths: []string{"."}, Kind: "aws", Tools: []string{"Pacu"}})
		for _, x := range a {
			if x == "--apply" || x == "--fix" || x == "--in-place" {
				t.Errorf("%s runs %v", tool.Name, a)
			}
		}
	}
}

func TestMCPScanAnswersWithTheSolutions(t *testing.T) {
	got := mcp(t, "", callLine(3, "securenetes_scan", map[string]any{"paths": []string{"../../examples/vulnerable"}}))
	text, isErr := result(t, got[0])
	if isErr || !strings.Contains(text, `"rule_id"`) || !strings.Contains(text, "SN0") {
		t.Fatalf("scan: isError %v\n%.400s", isErr, text)
	}
}

func TestMCPIntelTakesManyToolsTogether(t *testing.T) {
	got := mcp(t, "", callLine(4, "securenetes_intel", map[string]any{"tools": []string{"Mimikatz", "nuclei"}}))
	text, isErr := result(t, got[0])
	if isErr || !strings.Contains(text, "Mimikatz") || !strings.Contains(text, "nuclei") {
		t.Fatalf("intel: %v %.300s", isErr, text)
	}
}

func TestMCPRefusesWhatCouldBecomeAnOption(t *testing.T) {
	for _, args := range []any{
		map[string]any{"paths": []string{"--apply"}},
		map[string]any{"paths": []string{"."}, "out": "-o/etc"},
		map[string]any{"paths": []string{"."}, "apply": true}, // not in the schema: refused, never ignored
		map[string]any{"paths": []string{""}},
		map[string]any{},
	} {
		got := mcp(t, "", callLine(5, "securenetes_on", args))
		text, isErr := result(t, got[0])
		if !isErr || !strings.HasPrefix(text, "SOLUTION:") {
			t.Errorf("%v must be refused with a SOLUTION, got %v %q", args, isErr, text)
		}
	}
	got := mcp(t, "", callLine(6, "securenetes_collect", map[string]any{"kind": "aws", "region": "--profile=x"}))
	if _, isErr := result(t, got[0]); !isErr {
		t.Error("a region that starts with - must be refused")
	}
}

func TestMCPOnHealsACopyAndNeverApplies(t *testing.T) {
	tok := businessLicence(t)
	src := "../../examples/vulnerable/app.yaml"
	before, _ := os.ReadFile(src)
	out := t.TempDir()
	got := mcp(t, tok, callLine(7, "securenetes_on", map[string]any{"paths": []string{"../../examples/vulnerable"}, "out": out}))
	text, _ := result(t, got[0])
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

func TestMCPProtocolErrors(t *testing.T) {
	got := mcp(t, "",
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, // notification: no answer
		`not json`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/list"}`,
		callLine(9, "securenetes_nope", map[string]any{}),
		`{"jsonrpc":"2.0","id":10,"method":"ping"}`)
	if len(got) != 4 {
		t.Fatalf("want 4 answers (no answer to a notification), got %d: %v", len(got), got)
	}
	code := func(m map[string]any) float64 { return m["error"].(map[string]any)["code"].(float64) }
	if code(got[0]) != -32700 || code(got[1]) != -32601 || code(got[2]) != -32602 {
		t.Fatalf("%v", got)
	}
	if _, ok := got[3]["result"]; !ok {
		t.Fatal("ping answers with an empty result")
	}
}

func TestMCPRedactsTheLicence(t *testing.T) {
	if r := redact([]string{"--license", "SECRET", "scan"}); r[1] != "***" || r[2] != "scan" {
		t.Fatal(r)
	}
}
