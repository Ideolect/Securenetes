package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

var wh, st, adm = strings.Repeat("w", 40), strings.Repeat("s", 40), strings.Repeat("a", 40)

type env struct {
	t     *testing.T
	srv   *httptest.Server
	clock *int64
	seq   int
}

func setup(t *testing.T) *env {
	a, err := New(Settings{wh, st, adm, "securenetes", filepath.Join(t.TempDir(), "api.db")})
	if err != nil {
		t.Fatal(err)
	}
	clock := int64(1_800_000_000)
	a.Now = func() int64 { return clock }
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(func() { srv.Close(); a.Close() })
	return &env{t: t, srv: srv, clock: &clock}
}

func (e *env) call(method, path string, body any, token string, hdr map[string]string) (int, map[string]any) {
	var raw []byte
	switch b := body.(type) {
	case []byte:
		raw = b
	case nil:
	default:
		raw, _ = json.Marshal(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(raw))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *env) tenant(name string) string {
	code, out := e.call("POST", "/v1/admin/tenants", map[string]any{"name": name}, adm, nil)
	if code != 201 {
		e.t.Fatal(code, out)
	}
	return out["api_key"].(string)
}

func (e *env) hook(event string, body any, sig, delivery string) (int, map[string]any) {
	raw, _ := json.Marshal(body)
	if sig == "" {
		sig = "sha256=" + sign(wh, string(raw))
	}
	if delivery == "" {
		e.seq++
		delivery = fmt.Sprintf("d-%d", e.seq)
	}
	return e.call("POST", "/v1/github/webhook", raw, "", map[string]string{"X-Hub-Signature-256": sig,
		"X-GitHub-Event": event, "X-GitHub-Delivery": delivery})
}

func (e *env) state(key string) string {
	_, out := e.call("GET", "/v1/github/install-url", nil, key, nil)
	u, _ := url.Parse(out["url"].(string))
	return u.Query().Get("state")
}

func (e *env) install(key string, inst int) (int, map[string]any) {
	s := e.state(key)
	*e.clock += 5
	e.hook("installation", map[string]any{"action": "created", "installation": map[string]any{"id": inst,
		"account": map[string]any{"login": "acme"}}}, "", "")
	return e.call("POST", "/v1/github/setup", map[string]any{"installation_id": inst, "state": s}, key, nil)
}

func prEvent(inst int, action string) map[string]any {
	return map[string]any{"action": action, "installation": map[string]any{"id": inst},
		"repository":   map[string]any{"full_name": "acme/shop"},
		"pull_request": map[string]any{"number": 7, "head": map[string]any{"sha": strings.Repeat("a", 40)}}}
}

func TestSettingsRefuseWeakSecrets(t *testing.T) {
	env := map[string]string{"GITHUB_WEBHOOK_SECRET": "short", "SN_STATE_SECRET": st, "SN_ADMIN_TOKEN": adm}
	if _, err := SettingsFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("weak secret must be refused")
	}
}

func TestWebhookRejectsBadSignatureAndDedupes(t *testing.T) {
	e := setup(t)
	if c, _ := e.hook("ping", map[string]any{"zen": "x"}, "sha256="+strings.Repeat("0", 64), ""); c != 401 {
		t.Fatal(c)
	}
	if _, o := e.hook("ping", map[string]any{"zen": "x"}, "", "same"); o["result"] != "ignored" {
		t.Fatal(o)
	}
	if _, o := e.hook("ping", map[string]any{"zen": "x"}, "", "same"); o["result"] != "duplicate" {
		t.Fatal(o)
	}
}

func TestInstallBindingAndPRQueuesJob(t *testing.T) {
	e := setup(t)
	acme := e.tenant("Acme")
	if _, o := e.install(acme, 42); o["bound"] != true {
		t.Fatal(o)
	}
	if _, o := e.hook("pull_request", prEvent(42, "opened"), "", ""); o["result"] != "queued" {
		t.Fatal(o)
	}
	if _, o := e.hook("pull_request", prEvent(42, "closed"), "", ""); o["result"] != "ignored" {
		t.Fatal(o)
	}
	_, o := e.call("GET", "/v1/repos", nil, acme, nil)
	got, _ := json.Marshal(o["repos"])
	if string(got) != `[{"critical_high":null,"full_name":"acme/shop","holes":null,"queued":1}]` {
		t.Fatal(string(got))
	}
}

func TestEventsFromUnlinkedInstallationsAreIgnored(t *testing.T) {
	e := setup(t)
	e.hook("installation", map[string]any{"action": "created", "installation": map[string]any{"id": 9,
		"account": map[string]any{"login": "x"}}}, "", "")
	if _, o := e.hook("pull_request", prEvent(9, "opened"), "", ""); !strings.Contains(o["result"].(string), "not linked") {
		t.Fatal(o)
	}
}

func TestCannotClaimSomeoneElsesInstallation(t *testing.T) {
	e := setup(t)
	acme, evil := e.tenant("Acme"), e.tenant("Evil")
	e.install(acme, 42)
	if c, _ := e.call("POST", "/v1/github/setup", map[string]any{"installation_id": 42, "state": e.state(evil)}, evil, nil); c != 403 {
		t.Fatal(c)
	}
}

func TestStateIsBoundToTenantAndExpires(t *testing.T) {
	e := setup(t)
	acme, evil := e.tenant("Acme"), e.tenant("Evil")
	s := e.state(acme)
	*e.clock += 5
	e.hook("installation", map[string]any{"action": "created", "installation": map[string]any{"id": 5,
		"account": map[string]any{"login": "a"}}}, "", "")
	if c, _ := e.call("POST", "/v1/github/setup", map[string]any{"installation_id": 5, "state": s}, evil, nil); c != 403 {
		t.Fatal(c)
	}
	*e.clock += 4000
	if c, _ := e.call("POST", "/v1/github/setup", map[string]any{"installation_id": 5, "state": s}, acme, nil); c != 403 {
		t.Fatal(c)
	}
}

func TestReportsAreTenantIsolated(t *testing.T) {
	e := setup(t)
	acme, evil := e.tenant("Acme"), e.tenant("Evil")
	e.install(acme, 42)
	e.hook("pull_request", prEvent(42, "opened"), "", "")
	rep := map[string]any{"repo": "acme/shop", "sha": strings.Repeat("a", 40), "total": 3, "critical_high": 1, "fixable": 2, "markdown": "## r"}
	if c, _ := e.call("POST", "/v1/reports", rep, evil, nil); c != 404 {
		t.Fatal(c)
	}
	if c, o := e.call("POST", "/v1/reports", rep, acme, nil); c != 201 {
		t.Fatal(c, o)
	}
	if c, _ := e.call("GET", "/v1/repos/acme/shop/reports", nil, evil, nil); c != 404 {
		t.Fatal(c)
	}
	_, o := e.call("GET", "/v1/repos/acme/shop/reports", nil, acme, nil)
	if o["reports"].([]any)[0].(map[string]any)["total"].(float64) != 3 {
		t.Fatal(o)
	}
	_, o = e.call("GET", "/v1/repos", nil, acme, nil)
	if o["repos"].([]any)[0].(map[string]any)["queued"].(float64) != 0 {
		t.Fatal(o)
	}
	bad := map[string]any{"repo": "acme/shop; drop", "sha": "zz", "total": -1, "critical_high": 1, "fixable": 2, "markdown": "x"}
	if c, _ := e.call("POST", "/v1/reports", bad, acme, nil); c != 422 {
		t.Fatal("bad report must be 422", c)
	}
}

func TestUninstallUnlinks(t *testing.T) {
	e := setup(t)
	acme := e.tenant("Acme")
	e.install(acme, 42)
	e.hook("installation", map[string]any{"action": "deleted", "installation": map[string]any{"id": 42,
		"account": map[string]any{"login": "acme"}}}, "", "")
	if _, o := e.call("GET", "/v1/repos", nil, acme, nil); len(o["repos"].([]any)) != 0 {
		t.Fatal(o)
	}
	if _, o := e.hook("pull_request", prEvent(42, "opened"), "", ""); !strings.Contains(o["result"].(string), "not linked") {
		t.Fatal(o)
	}
}

func TestRequiresAuth(t *testing.T) {
	e := setup(t)
	if c, _ := e.call("GET", "/v1/repos", nil, "", nil); c != 401 {
		t.Fatal(c)
	}
	if c, _ := e.call("POST", "/v1/admin/tenants", map[string]any{"name": "x"}, "", nil); c != 401 {
		t.Fatal(c)
	}
}
