package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func post(t *testing.T, h http.Handler, body string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestHTTPSpeaksStreamableHTTP(t *testing.T) {
	f := &fake{}
	h := &HTTP{Server: &Server{Run: f.run, Version: "v1"}}
	w := post(t, h, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		"MCP-Protocol-Version", "2025-06-18")
	var r map[string]any
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &r) != nil ||
		r["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize: %d %s", w.Code, w.Body)
	}
	if w := post(t, h, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != 202 || w.Body.Len() != 0 {
		t.Fatalf("notification: %d %q", w.Code, w.Body)
	}
	if w := post(t, h, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"securenetes_scan","arguments":{"paths":["."]}}}`); w.Code != 200 ||
		len(f.got) != 1 || strings.Join(f.got[0], " ") != "scan --json -- ." {
		t.Fatalf("tool call: %d %v", w.Code, f.got)
	}
	for name, c := range map[string]struct {
		body string
		hdr  []string
		code int
	}{
		"batch":         {`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, nil, 400},
		"old protocol":  {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, []string{"MCP-Protocol-Version", "1999-01-01"}, 400},
		"not json":      {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, []string{"Content-Type", "text/plain"}, 415},
		"too big":       {`{"x":"` + strings.Repeat("a", MaxBody) + `"}`, nil, 413},
		"other website": {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, []string{"Origin", "https://evil.example"}, 403},
		"rebinding":     {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, []string{"Origin", "http://attacker.localhost.evil.example"}, 403},
		"localhost ok":  {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, []string{"Origin", "http://localhost:6274"}, 200},
	} {
		if w := post(t, h, c.body, c.hdr...); w.Code != c.code || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		} else if c.code != 200 && !strings.Contains(w.Body.String(), "SOLUTION") {
			t.Fatalf("%s: no solution: %s", name, w.Body)
		}
	}
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(m, "/mcp", nil))
		if w.Code != 405 || w.Header().Get("Allow") != "POST" {
			t.Fatalf("%s: %d", m, w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("healthz: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/etc/passwd", nil))
	if w.Code != 404 {
		t.Fatal("unknown path answered")
	}
}

// The hosted door offers only tools that read no file: nothing it runs can see the server's disk.
func TestHostedReadsNoFile(t *testing.T) {
	f := &fake{}
	h := &HTTP{Server: &Server{Run: f.run, Hosted: true}}
	w := post(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var r struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &r)
	var names []string
	for _, x := range r.Result.Tools {
		names = append(names, x["name"].(string))
		if strings.Contains(string(mustJSON(x["inputSchema"])), "paths") {
			t.Fatalf("%s takes paths on the hosted door", x["name"])
		}
	}
	if strings.Join(names, ",") != "securenetes_intel,securenetes_coverage" {
		t.Fatalf("hosted tools: %v", names)
	}
	for _, call := range []string{
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"securenetes_scan","arguments":{"paths":["/"]}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"securenetes_intel","arguments":{"paths":["/etc"]}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"securenetes_intel","arguments":{"paths":["/etc"],"tools":["x"]}}}`,
	} {
		post(t, h, call)
	}
	if f.got != nil {
		t.Fatalf("hosted ran %v", f.got)
	}
	post(t, h, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"securenetes_intel","arguments":{"tools":["Mimikatz"]}}}`)
	if len(f.got) != 1 || strings.Join(f.got[0], " ") != "intel --json --tool Mimikatz" {
		t.Fatalf("intel: %v", f.got)
	}
	// any website may use the public door: it holds nothing of the caller's
	if w := post(t, h, `{"jsonrpc":"2.0","id":6,"method":"ping"}`, "Origin", "https://agent.example"); w.Code != 200 {
		t.Fatalf("hosted origin: %d", w.Code)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestHostedRateLimitPerClient(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &HTTP{Server: &Server{Run: (&fake{}).run, Hosted: true}, PerMinute: 60, Burst: 3, TrustProxy: true,
		Now: func() time.Time { return now }}
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	from := func(remote, fwd string) int {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(ping))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remote
		if fwd != "" {
			req.Header.Set("X-Forwarded-For", fwd)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == 429 && w.Header().Get("Retry-After") == "" {
			t.Fatal("429 without Retry-After")
		}
		return w.Code
	}
	for i := 0; i < 3; i++ {
		if c := from("203.0.113.5:1000", ""); c != 200 {
			t.Fatalf("call %d: %d", i, c)
		}
	}
	if from("203.0.113.5:1001", "") != 429 {
		t.Fatal("no limit")
	}
	if from("203.0.113.6:1000", "") != 200 {
		t.Fatal("one client's limit hit another")
	}
	// behind the proxy (loopback), the proxy's last X-Forwarded-For entry is the client; a forged first entry is not
	for i := 0; i < 3; i++ {
		from("127.0.0.1:5000", "6.6.6.6, 198.51.100.9")
	}
	if from("127.0.0.1:5000", "1.1.1.1, 198.51.100.9") != 429 {
		t.Fatal("a forged X-Forwarded-For entry escaped the limit")
	}
	// X-Forwarded-For from a non-proxy address is ignored
	if from("203.0.113.5:1002", "192.0.2.1") != 429 {
		t.Fatal("X-Forwarded-For trusted from the internet")
	}
	now = now.Add(2 * time.Second)
	if from("203.0.113.5:1003", "") != 200 {
		t.Fatal("tokens did not refill")
	}
}

// slowRun blocks until released, so the test can fill every slot.
type slowRun struct{ release chan struct{} }

func (s slowRun) run(args []string, stdout, _ io.Writer) int {
	<-s.release
	io.WriteString(stdout, "{}")
	return 0
}

func TestBusyServerSaysRetryInsteadOfQueueing(t *testing.T) {
	s := slowRun{release: make(chan struct{})}
	h := &HTTP{Server: &Server{Run: s.run, Hosted: true}, Busy: 2, Burst: 100}
	h.setup()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"securenetes_coverage","arguments":{}}}`
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- post(t, h, call).Code }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(h.slots) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if w := post(t, h, call); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("third call: %d", w.Code)
	}
	if w := post(t, h, `{"jsonrpc":"2.0","id":2,"method":"ping"}`); w.Code != 200 {
		t.Fatal("ping waited for tool calls")
	}
	close(s.release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Fatalf("held call: %d", c)
		}
	}
}

func TestLocalServerStaysOnThisMachine(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:7777", "localhost:7777", "[::1]:7777", "127.0.0.2:1"} {
		if err := LoopbackOnly(ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:7777", ":7777", "10.0.0.5:7777", "[::]:7777", "example.com:80", "7777"} {
		if err := LoopbackOnly(bad); err == nil || !strings.HasPrefix(err.Error(), "SOLUTION:") {
			t.Fatalf("%s accepted", bad)
		}
	}
}
