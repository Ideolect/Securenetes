// Package billing is the vendor-side billing server: payment verified -> tenant's plan unlocked -> signed licence.
// It runs on YOUR server, never in a customer's cluster.
//
// Flow: start checkout (WE set the amount from plans, in the provider's currency) -> customer pays with the
// provider (Razorpay, Stripe, PayPal) -> the payment is confirmed only by facts the provider gives us
// server-to-server (a signed webhook, or an API re-fetch / capture), with amount + currency + order matched ->
// plan activated once -> licence signed. Direct UPI to your own UPI ID has no provider to ask: the customer
// submits the UTR, the order waits, and you confirm it after you see the money in your bank (admin only).
package billing

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Payment is what the provider says about a payment (only server-side facts are trusted).
type Payment struct {
	ID       string `json:"id"`       // provider payment / capture id (used once)
	OrderID  string `json:"order_id"` // provider order / session id
	Amount   int64  `json:"amount"`   // minor units
	Currency string `json:"currency"`
	Status   string `json:"status"` // "captured" = the money is ours
}

// Event is a verified webhook, normalised: Type paid | refund | ignored.
type Event struct {
	ID        string // provider event id (de-duplication)
	Type      string
	PaymentID string
	OrderID   string
	Amount    int64
	Currency  string
	Status    string
}

// Order is what a provider needs to start a checkout.
type Order struct {
	ID, TenantID, Plan, Cycle, Currency, Description, Email string
	Amount                                                  int64
	ReturnURL, CancelURL                                    string
}

// Created is a provider order: its id and what the pay page needs (a key id, or a URL to send the buyer to).
type Created struct {
	ProviderOrderID string
	Client          map[string]string
}

// Provider is a payment provider.
type Provider interface {
	Name() string
	Currencies() []string
	CreateOrder(o Order) (Created, error)
	// Confirm asks the provider (never the browser) about a payment for one of its orders.
	Confirm(providerOrderID string, params map[string]string) (Payment, error)
	// Webhook verifies and normalises a webhook; an error means it was not signed by the provider.
	Webhook(raw []byte, h http.Header) (Event, error)
}

// ErrSignature: a webhook or callback that the provider did not sign.
var ErrSignature = errors.New("signature does not match")

func hmacHex(key string, msg []byte) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write(msg)
	return hex.EncodeToString(m.Sum(nil))
}

func equal(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

func m(v any) map[string]any { x, _ := v.(map[string]any); return x }
func s(v any) string         { x, _ := v.(string); return x }
func n(v any) int64 {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return int64(f)
	}
	return -1 // missing or not a whole number: never equals a price
}

// httpJSON does one provider call and decodes a JSON answer (1 MiB max).
func httpJSON(c *http.Client, req *http.Request, out any) (int, error) {
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d, not JSON", req.Method, req.URL.Path, resp.StatusCode)
		}
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// Razorpay (INR: UPI, cards, netbanking, wallets).
type Razorpay struct {
	keyID, keySecret, webhookSecret string
	API                             string
	Client                          *http.Client
	// Fetch re-reads a payment (replaced in tests).
	Fetch func(id string) (Payment, error)
	// Create makes an order (replaced in tests).
	Create func(amount int64, currency, receipt string, notes map[string]string) (string, error)
}

// NewRazorpay needs the key id, key secret and webhook secret.
func NewRazorpay(keyID, keySecret, webhookSecret string) (*Razorpay, error) {
	if keyID == "" || keySecret == "" || webhookSecret == "" {
		return nil, errors.New("Razorpay needs key id, key secret and webhook secret")
	}
	r := &Razorpay{keyID: keyID, keySecret: keySecret, webhookSecret: webhookSecret, API: "https://api.razorpay.com/v1",
		Client: &http.Client{Timeout: 20 * time.Second}}
	r.Fetch, r.Create = r.fetchPayment, r.createOrder
	return r, nil
}

// Name of the provider.
func (r *Razorpay) Name() string { return "razorpay" }

// Currencies sold through Razorpay.
func (r *Razorpay) Currencies() []string { return []string{"INR"} }

func (r *Razorpay) call(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, r.API+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(r.keyID+":"+r.keySecret)))
	req.Header.Set("Content-Type", "application/json")
	_, err = httpJSON(r.Client, req, out)
	return err
}

func (r *Razorpay) createOrder(amount int64, currency, receipt string, notes map[string]string) (string, error) {
	if len(receipt) > 40 {
		receipt = receipt[:40]
	}
	var out struct{ ID string }
	if err := r.call("POST", "/orders", map[string]any{"amount": amount, "currency": currency, "receipt": receipt,
		"notes": notes}, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", errors.New("razorpay returned no order id")
	}
	return out.ID, nil
}

// CreateOrder creates a Razorpay order; the pay page opens Razorpay Checkout with the key id.
func (r *Razorpay) CreateOrder(o Order) (Created, error) {
	id, err := r.Create(o.Amount, o.Currency, o.ID, map[string]string{"tenant_id": o.TenantID, "plan": o.Plan, "cycle": o.Cycle})
	return Created{id, map[string]string{"key_id": r.keyID}}, err
}

func (r *Razorpay) fetchPayment(id string) (Payment, error) {
	var p Payment
	err := r.call("GET", "/payments/"+id, nil, &p)
	return p, err
}

// Confirm checks the browser callback signature HMAC(key secret, "order|payment"), then re-reads the payment.
func (r *Razorpay) Confirm(orderID string, params map[string]string) (Payment, error) {
	pid := params["razorpay_payment_id"]
	if !equal(hmacHex(r.keySecret, []byte(orderID+"|"+pid)), params["razorpay_signature"]) {
		return Payment{}, ErrSignature
	}
	return r.Fetch(pid)
}

// Webhook verifies X-Razorpay-Signature over the raw body.
func (r *Razorpay) Webhook(raw []byte, h http.Header) (Event, error) {
	if !equal(hmacHex(r.webhookSecret, raw), h.Get("X-Razorpay-Signature")) {
		return Event{}, ErrSignature
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		return Event{}, errors.New("webhook body is not JSON")
	}
	ev := s(body["event"])
	payload := m(body["payload"])
	pay := m(m(payload["payment"])["entity"])
	out := Event{ID: h.Get("X-Razorpay-Event-Id"), Type: "ignored"}
	switch {
	case len(ev) > 7 && ev[:7] == "refund.":
		ref := m(m(payload["refund"])["entity"])
		out.Type, out.PaymentID, out.Amount, out.Currency = "refund", s(ref["payment_id"]), n(ref["amount"]), s(ref["currency"])
		if out.PaymentID == "" {
			out.PaymentID = s(pay["id"])
		}
	case ev == "payment.captured" || ev == "order.paid":
		out.Type, out.PaymentID, out.OrderID = "paid", s(pay["id"]), s(pay["order_id"])
		out.Amount, out.Currency, out.Status = n(pay["amount"]), s(pay["currency"]), s(pay["status"])
	}
	return out, nil
}
