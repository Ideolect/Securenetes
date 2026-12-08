package billing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/internal/license"
	"github.com/mzpworkspace/securenetes/internal/plans"
)

const keySecret, whSecret, adminToken = "rzp_secret", "wh_secret", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const day = 86400

// fakeRazorpay: real signature checks; the network calls are replaced by an in-memory Razorpay.
type fakeRazorpay struct {
	*Razorpay
	orders   map[string][2]any
	payments map[string]Payment
	n        int
}

func newFake() *fakeRazorpay {
	r, _ := NewRazorpay("rzp_test_key", keySecret, whSecret)
	return &fakeRazorpay{Razorpay: r, orders: map[string][2]any{}, payments: map[string]Payment{}}
}

func (f *fakeRazorpay) CreateOrder(amount int64, currency, _ string, _ map[string]string) (string, error) {
	f.n++
	id := fmt.Sprintf("order_%d", f.n)
	f.orders[id] = [2]any{amount, currency}
	return id, nil
}

func (f *fakeRazorpay) FetchPayment(id string) (Payment, error) { return f.payments[id], nil }

func (f *fakeRazorpay) pay(order string, amount int64, status string) (string, string) {
	id := fmt.Sprintf("pay_%d", len(f.payments)+1)
	o := f.orders[order]
	if amount == 0 {
		amount = o[0].(int64)
	}
	if status == "" {
		status = "captured"
	}
	f.payments[id] = Payment{id, order, amount, o[1].(string), status}
	return id, hmacHex(keySecret, []byte(order+"|"+id))
}

func (f *fakeRazorpay) webhook(event, pid string) ([]byte, string) {
	b, _ := json.Marshal(map[string]any{"event": event, "payload": map[string]any{"payment": map[string]any{"entity": f.payments[pid]}}})
	return b, hmacHex(whSecret, b)
}

type env struct {
	svc   *Service
	rzp   *fakeRazorpay
	clock *int64
	t     Tenant
	pubs  map[string]string
}

func setup(t *testing.T) env {
	priv, pub, err := license.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := license.NewSigner(priv, "sn-test")
	if err != nil {
		t.Fatal(err)
	}
	rzp := newFake()
	svc, err := Open(filepath.Join(t.TempDir(), "b.db"), signer, rzp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	clock := int64(1_800_000_000)
	svc.Now = func() int64 { return clock }
	tn, _, err := svc.CreateTenant("Acme Infra", "ops@acme.example", "infra business")
	if err != nil {
		t.Fatal(err)
	}
	return env{svc, rzp, &clock, tn, map[string]string{"sn-test": pub}}
}

func (e env) verify(t *testing.T, tok *string) map[string]any {
	t.Helper()
	if tok == nil {
		t.Fatal("no licence issued")
	}
	p, err := license.Verify(*tok, time.Unix(*e.clock, 0), e.pubs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func price(id, cycle string) int64 { p, _ := plans.Plans[id].Price(cycle); return p }

func status(err error) int {
	if be, ok := err.(*Error); ok {
		return be.Status
	}
	return 0
}

func mustErr(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), contains) {
		t.Fatalf("want error containing %q, got %v", contains, err)
	}
}

func TestCheckoutUnlocksTenant(t *testing.T) {
	e := setup(t)
	o, err := e.svc.StartCheckout(e.t.ID, "startup", "monthly")
	if err != nil || o.Amount != price("startup", "monthly") {
		t.Fatal(err, o)
	}
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	res, err := e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, sig)
	if err != nil || !res.Activated || res.Tenant.Plan != "startup" || res.Tenant.PeriodEnd != *e.clock+30*day {
		t.Fatal(err, res)
	}
	lic := e.verify(t, res.License)
	f := fmt.Sprint(lic["features"])
	if lic["tenant"] != e.t.ID || !strings.Contains(f, "fix") || strings.Contains(f, "gate") {
		t.Fatal(lic)
	}
}

func TestBadSignatureIsRejected(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "business", "monthly")
	pid, _ := e.rzp.pay(o.ProviderOrderID, 0, "")
	_, err := e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, strings.Repeat("0", 64))
	mustErr(t, err, "signature")
	if tn, _ := e.svc.Tenant(e.t.ID); tn.Plan != "free" {
		t.Fatal("still free")
	}
}

func TestUnderpaidOrUncapturedIsRejected(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "infra", "monthly")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 100, "")
	_, err := e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, sig)
	mustErr(t, err, "amount")
	pid, sig = e.rzp.pay(o.ProviderOrderID, 0, "authorized")
	_, err = e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, sig)
	mustErr(t, err, "not captured")
	if tn, _ := e.svc.Tenant(e.t.ID); tn.Plan != "free" {
		t.Fatal("still free")
	}
}

func TestCannotConfirmAnotherTenantsOrder(t *testing.T) {
	e := setup(t)
	attacker, _, _ := e.svc.CreateTenant("Evil", "e@evil.example", "")
	o, _ := e.svc.StartCheckout(e.t.ID, "infra", "monthly")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	_, err := e.svc.ConfirmCheckout(attacker.ID, o.ProviderOrderID, pid, sig)
	mustErr(t, err, "not found")
	if tn, _ := e.svc.Tenant(attacker.ID); tn.Plan != "free" {
		t.Fatal("attacker unlocked")
	}
}

func TestPaymentReplayedOnAnotherOrderDoesNotUnlock(t *testing.T) {
	e := setup(t)
	o1, _ := e.svc.StartCheckout(e.t.ID, "startup", "monthly")
	pid, sig := e.rzp.pay(o1.ProviderOrderID, 0, "")
	if _, err := e.svc.ConfirmCheckout(e.t.ID, o1.ProviderOrderID, pid, sig); err != nil {
		t.Fatal(err)
	}
	o2, _ := e.svc.StartCheckout(e.t.ID, "infra", "yearly")
	if _, err := e.svc.ConfirmCheckout(e.t.ID, o2.ProviderOrderID, pid, sig); err == nil {
		t.Fatal("signature is bound to order 1")
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.Plan != "startup" {
		t.Fatal(tn.Plan)
	}
}

func TestCheckoutAndWebhookActivateOnce(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "business", "monthly")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	if _, err := e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, sig); err != nil {
		t.Fatal(err)
	}
	tn, _ := e.svc.Tenant(e.t.ID)
	body, wsig := e.rzp.webhook("payment.captured", pid)
	if r, err := e.svc.HandleWebhook(body, wsig, "evt_1"); err != nil || r != "activated" {
		t.Fatal(r, err)
	}
	if a, err := e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, sig); err != nil || a.Activated {
		t.Fatal("second activation must be a no-op", a, err)
	}
	if tn2, _ := e.svc.Tenant(e.t.ID); tn2.PeriodEnd != tn.PeriodEnd {
		t.Fatal("period extended twice")
	}
	if r, _ := e.svc.HandleWebhook(body, wsig, "evt_1"); r != "duplicate" {
		t.Fatal(r)
	}
}

func TestWebhookAloneUnlocksWhenBrowserClosed(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "infra", "yearly")
	pid, _ := e.rzp.pay(o.ProviderOrderID, 0, "")
	body, wsig := e.rzp.webhook("payment.captured", pid)
	if r, err := e.svc.HandleWebhook(body, wsig, "evt_9"); err != nil || r != "activated" {
		t.Fatal(r, err)
	}
	if tok, _ := e.svc.IssueLicense(e.t.ID); tok == nil {
		t.Fatal("no licence")
	}
}

func TestWebhookWithBadSignatureIsRefused(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "infra", "monthly")
	pid, _ := e.rzp.pay(o.ProviderOrderID, 0, "")
	body, _ := e.rzp.webhook("payment.captured", pid)
	_, err := e.svc.HandleWebhook(body, strings.Repeat("f", 64), "evt_x")
	if status(err) != 401 {
		t.Fatal(err)
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.Plan != "free" {
		t.Fatal("unlocked by a forged webhook")
	}
}

func TestRefundRevokesAndStopsNewLicences(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "business", "monthly")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	_, _ = e.svc.ConfirmCheckout(e.t.ID, o.ProviderOrderID, pid, sig)
	body, _ := json.Marshal(map[string]any{"event": "refund.processed", "payload": map[string]any{"refund": map[string]any{
		"entity": map[string]any{"payment_id": pid, "amount": 1, "currency": "INR"}}}})
	if r, err := e.svc.HandleWebhook(body, hmacHex(whSecret, body), "evt_r"); err != nil || r != "revoked" {
		t.Fatal(r, err)
	}
	tn, _ := e.svc.Tenant(e.t.ID)
	if tok, _ := e.svc.IssueLicense(e.t.ID); tn.Plan != "free" || tok != nil {
		t.Fatal("refund must revoke")
	}
}

func TestRenewalStacksAndLicenceIsShortLived(t *testing.T) {
	e := setup(t)
	p := price("startup", "yearly")
	if _, err := e.svc.RecordManualPayment(e.t.ID, "startup", "yearly", p, "UTR000111", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RecordManualPayment(e.t.ID, "startup", "yearly", p, "UTR000222", "admin"); err != nil {
		t.Fatal(err)
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.PeriodEnd != *e.clock+730*day {
		t.Fatal(tn.PeriodEnd)
	}
	tok, _ := e.svc.IssueLicense(e.t.ID)
	if exp := e.verify(t, tok)["exp"].(float64); int64(exp) != *e.clock+35*day {
		t.Fatal("licence must be short-lived", exp)
	}
	*e.clock += 731*day + Grace
	if tok, _ := e.svc.IssueLicense(e.t.ID); tok != nil {
		t.Fatal("lapsed tenant got a licence")
	}
}

func TestManualPaymentChecksAmountAndReference(t *testing.T) {
	e := setup(t)
	_, err := e.svc.RecordManualPayment(e.t.ID, "infra", "monthly", 100, "UTR123456", "admin")
	mustErr(t, err, "does not match")
	p := price("startup", "monthly")
	if _, err := e.svc.RecordManualPayment(e.t.ID, "startup", "monthly", p, "utr123456", "admin"); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.RecordManualPayment(e.t.ID, "startup", "monthly", p, "UTR123456", "admin")
	mustErr(t, err, "already used")
}

func TestCustomLimitsGoIntoLicence(t *testing.T) {
	e := setup(t)
	if _, err := e.svc.RecordManualPayment(e.t.ID, "infra", "monthly", price("infra", "monthly"), "UTR999999", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetCustomLimits(e.t.ID, map[string]int{"max_clusters": 40}, "admin"); err != nil {
		t.Fatal(err)
	}
	tok, _ := e.svc.IssueLicense(e.t.ID)
	if l := e.verify(t, tok)["limits"].(map[string]any); l["max_clusters"].(float64) != 40 {
		t.Fatal(l)
	}
}

func TestHTTPAPIEndToEnd(t *testing.T) {
	e := setup(t)
	*e.clock = time.Now().Unix()
	h, err := Handler(e.svc, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Handler(e.svc, "short"); err == nil {
		t.Fatal("short admin token must be refused")
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(method, path string, body any, token string, hdr map[string]string) (int, map[string]any) {
		var rd io.Reader
		switch b := body.(type) {
		case []byte:
			rd = bytes.NewReader(b)
		case nil:
		default:
			raw, _ := json.Marshal(b)
			rd = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rd)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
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
	if st, _ := call("POST", "/v1/admin/tenants", map[string]any{"name": "X", "email": "x@x.io"}, "wrong", nil); st != 401 {
		t.Fatal(st)
	}
	st, out := call("POST", "/v1/admin/tenants", map[string]any{"name": "Beta", "email": "b@beta.io"}, adminToken, nil)
	if st != 201 {
		t.Fatal(st, out)
	}
	key := out["api_key"].(string)
	if st, _ := call("GET", "/v1/license", nil, key, nil); st != 402 {
		t.Fatal("not paid yet", st)
	}
	if st, _ := call("GET", "/v1/license", nil, "snk_nope", nil); st != 401 {
		t.Fatal(st)
	}
	st, o := call("POST", "/v1/checkout", map[string]any{"plan": "business", "cycle": "monthly", "amount": 1}, key, nil)
	if st != 201 || int64(o["amount"].(float64)) != price("business", "monthly") {
		t.Fatal("client amount must be ignored", st, o)
	}
	pid, sig := e.rzp.pay(o["provider_order_id"].(string), 0, "")
	st, res := call("POST", "/v1/checkout/confirm", map[string]any{"razorpay_order_id": o["provider_order_id"],
		"razorpay_payment_id": pid, "razorpay_signature": sig}, key, nil)
	if st != 200 || res["tenant"].(map[string]any)["plan"] != "business" {
		t.Fatal(st, res)
	}
	st, lic := call("GET", "/v1/license", nil, key, nil)
	tok := lic["license"].(string)
	if st != 200 || e.verify(t, &tok)["plan"] != "business" {
		t.Fatal(st, lic)
	}
	if st, _ := call("POST", "/v1/webhooks/razorpay", []byte("{}"), "", map[string]string{"X-Razorpay-Signature": "x"}); st != 401 {
		t.Fatal(st)
	}
	if st, _ := call("GET", "/v1/plans", nil, "", nil); st != 200 {
		t.Fatal(st)
	}
	if st, _ := call("POST", "/v1/checkout", bytes.Repeat([]byte("a"), MaxBody+1), key, nil); st != 413 {
		t.Fatal("oversized body", st)
	}
	resp, _ := http.Get(srv.URL + "/pay")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("pay page")
	}
}
