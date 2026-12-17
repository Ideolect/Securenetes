package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAssistEndpoint(t *testing.T) {
	t.Setenv("SN_ASSIST_MODEL", "off") // never call a model from a test
	e := setup(t)
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	ask := func(body, origin string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/assist", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, _ := ask(`{"question":"my dashboard is empty"}`, "https://elsewhere.example"); code != 403 {
		t.Fatalf("another site must not use the assistant: %d", code)
	}
	code, out := ask(`{"question":"my dashboard is empty","history":[{"role":"user","text":"hi"}]}`, srv.URL)
	if code != 200 || out["mode"] != "guide" || !strings.Contains(out["answer"].(string), "--push") {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := ask(`{"question":""}`, srv.URL); code != 400 {
		t.Fatalf("empty question: %d", code)
	}
	for i := 0; i < AsksPerClient; i++ {
		ask(`{"question":"price"}`, srv.URL)
	}
	if code, out := ask(`{"question":"price"}`, srv.URL); code != 429 || !strings.Contains(out["error"].(string), "@") {
		t.Fatalf("rate limit must hold and still name a person: %d %v", code, out)
	}
}
