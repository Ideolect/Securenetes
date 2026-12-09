package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

// fake records the core command it was asked to run and answers like the CLI.
type fake struct {
	got  [][]string
	code int
	out  string
}

func (f *fake) run(args []string, stdout, stderr io.Writer) int {
	f.got = append(f.got, args)
	fmt.Fprint(stdout, f.out)
	return f.code
}

// Exchange sends the lines to a fresh server and returns its answers, one per request.
func Exchange(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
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

// Call is one tools/call line.
func Call(id int, name string, args any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	return string(b)
}

// Text is a tool answer's text and isError.
func Text(t *testing.T, m map[string]any) (string, bool) {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	c := r["content"].([]any)[0].(map[string]any)
	return c["text"].(string), r["isError"].(bool)
}

const initLine = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"%s","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`

func TestHandshakeNegotiatesTheVersion(t *testing.T) {
	for want, asked := range map[string]string{"2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", Protocols[0]: "1999-01-01"} {
		f := &fake{}
		got := Exchange(t, &Server{Run: f.run, Version: "v1"}, fmt.Sprintf(initLine, asked))
		r := got[0]["result"].(map[string]any)
		info := r["serverInfo"].(map[string]any)
		if r["protocolVersion"] != want || info["name"] != "securenetes" || info["version"] != "v1" {
			t.Fatalf("asked %s: %v", asked, r)
		}
		if _, ok := r["capabilities"].(map[string]any)["tools"]; !ok {
			t.Fatal("the server must offer tools")
		}
	}
}

func TestToolsAreDescribedAndNeverApply(t *testing.T) {
	got := Exchange(t, &Server{Run: (&fake{}).run}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := got[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(Tools()) || len(tools) < 9 {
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
	for _, tool := range Tools() {
		for _, kind := range []string{"host", "aws"} {
			a, _ := tool.Args(Input{Paths: []string{"."}, Kind: kind, Tools: []string{"Pacu"}, Region: "ap-south-1"})
			for _, x := range a {
				if x == "--apply" || x == "--fix" || x == "--in-place" {
					t.Errorf("%s runs %v", tool.Name, a)
				}
			}
		}
	}
}

func TestEachToolRunsItsCoreCommand(t *testing.T) {
	want := map[string]string{
		"securenetes_auto":     "auto --json -- .",
		"securenetes_scan":     "scan --json -- .",
		"securenetes_cicd":     "cicd --json -- .",
		"securenetes_deps":     "deps --json --offline -- .",
		"securenetes_coverage": "coverage --json",
	}
	for name, cmd := range want {
		f := &fake{out: "{}"}
		args := map[string]any{"paths": []string{"."}}
		if name == "securenetes_coverage" {
			args = map[string]any{}
		}
		Exchange(t, &Server{Run: f.run}, Call(3, name, args))
		if len(f.got) != 1 || strings.Join(f.got[0], " ") != cmd {
			t.Errorf("%s ran %v, want %q", name, f.got, cmd)
		}
	}
	f := &fake{out: "{}"}
	Exchange(t, &Server{Run: f.run}, Call(4, "securenetes_intel", map[string]any{"tools": []string{"Mimikatz", "Pacu"}}))
	if strings.Join(f.got[0], " ") != "intel --json --tool Mimikatz Pacu" {
		t.Errorf("intel ran %v", f.got)
	}
	f = &fake{out: "{}"}
	Exchange(t, &Server{Run: f.run}, Call(5, "securenetes_collect", map[string]any{"kind": "aws", "region": "ap-south-1", "out": "snaps"}))
	if strings.Join(f.got[0], " ") != "collect aws --out snaps --region ap-south-1" {
		t.Errorf("collect ran %v", f.got)
	}
}

func TestRefusesWhatCouldBecomeAnOption(t *testing.T) {
	for _, args := range []any{
		map[string]any{"paths": []string{"--apply"}},
		map[string]any{"paths": []string{"."}, "out": "-o/etc"},
		map[string]any{"paths": []string{"."}, "apply": true}, // not in the schema: refused, never ignored
		map[string]any{"paths": []string{""}},
		map[string]any{},
	} {
		f := &fake{}
		got := Exchange(t, &Server{Run: f.run}, Call(5, "securenetes_on", args))
		text, isErr := Text(t, got[0])
		if !isErr || !strings.HasPrefix(text, "SOLUTION:") || len(f.got) != 0 {
			t.Errorf("%v must be refused with a SOLUTION before anything runs, got %v %q %v", args, isErr, text, f.got)
		}
	}
	f := &fake{}
	got := Exchange(t, &Server{Run: f.run}, Call(6, "securenetes_collect", map[string]any{"kind": "aws", "region": "--profile=x"}))
	if _, isErr := Text(t, got[0]); !isErr || len(f.got) != 0 {
		t.Error("a region that starts with - must be refused")
	}
}

// MCP is Free and limited: no licence ever goes through it, and answers stay small.
func TestNoLicenceGoesThroughMCPAndAnswersStaySmall(t *testing.T) {
	for _, tool := range Tools() {
		a, _ := tool.Args(Input{Paths: []string{"."}, Kind: "aws", Tools: []string{"Pacu"}})
		for _, x := range a {
			if strings.HasPrefix(x, "--license") {
				t.Errorf("%s passes a licence: %v", tool.Name, a)
			}
		}
	}
	f := &fake{code: 4, out: "SOLUTION: upgrade\n" + strings.Repeat("x", MaxOutput)}
	got := Exchange(t, &Server{Run: f.run}, Call(7, "securenetes_scan", map[string]any{"paths": []string{"."}}))
	text, isErr := Text(t, got[0])
	if isErr || len(text) > MaxOutput+500 || !strings.Contains(text, "cut at 256 KB") || !strings.Contains(text, "exit code 4") {
		t.Fatalf("isError %v, len %d", isErr, len(text))
	}
	f = &fake{code: 2}
	got = Exchange(t, &Server{Run: f.run}, Call(8, "securenetes_scan", map[string]any{"paths": []string{"."}}))
	if _, isErr := Text(t, got[0]); !isErr {
		t.Fatal("a failed command with no answer is an error")
	}
}

func TestProtocolErrors(t *testing.T) {
	got := Exchange(t, &Server{Run: (&fake{}).run},
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, // notification: no answer
		`not json`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/list"}`,
		Call(9, "securenetes_nope", map[string]any{}),
		`{"jsonrpc":"2.0","id":10,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":11,"result":{}}`) // a stray response from the client: no answer
	if len(got) != 4 {
		t.Fatalf("want 4 answers, got %d: %v", len(got), got)
	}
	code := func(m map[string]any) float64 { return m["error"].(map[string]any)["code"].(float64) }
	if code(got[0]) != -32700 || code(got[1]) != -32601 || code(got[2]) != -32602 {
		t.Fatalf("%v", got)
	}
	if _, ok := got[3]["result"]; !ok {
		t.Fatal("ping answers with an empty result")
	}
}
