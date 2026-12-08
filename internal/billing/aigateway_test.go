package billing

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeModel struct {
	mu   sync.Mutex
	got  []map[string]any
	in   int64
	out  int64
	code int
}

func (f *fakeModel) Post(_ context.Context, body []byte) (int, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	f.got = append(f.got, m)
	code := f.code
	if code == 0 {
		code = 200
	}
	b, _ := json.Marshal(map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}},
		"stop_reason": "end_turn", "usage": map[string]any{"input_tokens": f.in, "output_tokens": f.out}})
	return code, b, nil
}

func aiEnv(t *testing.T, m *fakeModel) (env, *httptest.Server, string) {
	e := setupWith(t, Options{AI: &AI{Upstream: m, Model: "global.anthropic.claude-opus-5-5", InPerM: 4, OutPerM: 20}})
	_, key, err := e.svc.CreateTenant("Paid Co", "p@paid.example", "startup")
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return e, srv, key
}

func ask(t *testing.T, srv *httptest.Server, key, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+"/v1/agent/v1/messages", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

func TestAIGatewayHoldsEachCompanyToItsPlanBudget(t *testing.T) {
	m := &fakeModel{in: 500_000, out: 50_000} // $2 + $1 = $3 per request at Opus 5.5 prices
	e, srv, key := aiEnv(t, m)
	tn, err := e.svc.TenantByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"model":"claude-fable-5-2","max_tokens":100000,"messages":[{"role":"user","content":"hi"}],"metadata":{"x":1}}`
	if code, b := ask(t, srv, key, body); code != 402 || !strings.Contains(b, "Starter plan and up") {
		t.Fatalf("free plan: %d %s", code, b)
	}
	if _, err := e.svc.RecordManualPayment(tn.ID, "starter", "monthly", price("starter", "monthly"), "UTR-AI-1", "test"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ { // $10 budget: requests 1-4 pass ($12 spent after the 4th: at most the one in flight over)
		if code, b := ask(t, srv, key, body); code != 200 || !strings.Contains(b, `"ok"`) {
			t.Fatalf("request %d: %d %s", i+1, code, b)
		}
	}
	if code, b := ask(t, srv, key, body); code != 402 || !strings.Contains(b, "used up") || !strings.Contains(b, "/pay") {
		t.Fatalf("over budget must stop with an upgrade message: %d %s", code, b)
	}
	last := m.got[len(m.got)-1]
	if last["model"] != "global.anthropic.claude-opus-5-5" || last["max_tokens"] != float64(aiMaxTokens) || last["metadata"] != nil {
		t.Fatalf("the gateway picks the model and caps output: %v", last)
	}
	tn, _ = e.svc.Tenant(tn.ID)
	u, err := e.svc.Usage(tn)
	if err != nil || u.Requests != 4 || u.SpentUSD != 12 || u.BudgetUSD != 10 {
		t.Fatalf("usage %+v %v", u, err)
	}
	// a new month renews the budget
	*e.clock += 32 * 86400
	if _, err := e.svc.RecordManualPayment(tn.ID, "starter", "monthly", price("starter", "monthly"), "UTR-AI-2", "test"); err != nil {
		t.Fatal(err)
	}
	if code, _ := ask(t, srv, key, body); code != 200 {
		t.Fatal("next month the budget starts again")
	}
	if code, _ := ask(t, srv, "snk_wrong", body); code != 401 {
		t.Fatal("unknown key")
	}
}

func TestAIGatewayNeverRelaysUpstreamDetails(t *testing.T) {
	m := &fakeModel{code: 403}
	e, srv, key := aiEnv(t, m)
	tn, _ := e.svc.TenantByKey(key)
	if _, err := e.svc.RecordManualPayment(tn.ID, "pro", "monthly", price("pro", "monthly"), "UTR-AI-3", "test"); err != nil {
		t.Fatal(err)
	}
	code, b := ask(t, srv, key, `{"messages":[{"role":"user","content":"hi"}]}`)
	if code != 502 || !strings.Contains(b, "SOLUTION") || strings.Contains(b, "ok") {
		t.Fatalf("%d %s", code, b)
	}
	off := setup(t)
	if _, err := off.svc.aiPlan(off.t); err == nil || !strings.Contains(err.Error(), "not switched on") {
		t.Fatal("no model key on the server: AI is off and says so")
	}
}
