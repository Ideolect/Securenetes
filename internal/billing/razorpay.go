// Package billing is the vendor-side billing server: payment verified -> tenant's plan unlocked -> signed licence.
// It runs on YOUR server, never in a customer's cluster.
//
// Flow: start checkout (WE set the amount from plans) -> customer pays in Razorpay Checkout -> confirm (browser
// callback) or webhook (server-to-server): signature checked, payment re-fetched, amount + currency + order +
// tenant matched -> plan activated once -> licence signed. Bank transfer / UPI straight to your account:
// RecordManualPayment (admin only), the UTR / reference is usable once.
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

// Payment is what the provider says about a payment (only fetched or webhook-signed facts are trusted).
type Payment struct {
	ID       string `json:"id"`
	OrderID  string `json:"order_id"`
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
	Status   string `json:"status"`
}

// Event is a normalised webhook event: type paid | refund | ignored.
type Event struct {
	Type      string
	PaymentID string
	OrderID   string
	Amount    int64
	Currency  string
	Status    string
}

// Provider is a payment provider.
type Provider interface {
	Name() string
	KeyID() string
	CreateOrder(amount int64, currency, receipt string, notes map[string]string) (string, error)
	VerifyCheckout(orderID, paymentID, signature string) bool
	VerifyWebhook(raw []byte, signature string) bool
	FetchPayment(paymentID string) (Payment, error)
	ParseEvent(body map[string]any) Event
}

func hmacHex(key string, msg []byte) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write(msg)
	return hex.EncodeToString(m.Sum(nil))
}

func equal(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

// Razorpay (INR, UPI, cards, netbanking).
type Razorpay struct {
	keyID, keySecret, webhookSecret string
	API                             string
	Client                          *http.Client
}

// NewRazorpay needs the key id, key secret and webhook secret.
func NewRazorpay(keyID, keySecret, webhookSecret string) (*Razorpay, error) {
	if keyID == "" || keySecret == "" || webhookSecret == "" {
		return nil, errors.New("Razorpay needs key id, key secret and webhook secret")
	}
	return &Razorpay{keyID, keySecret, webhookSecret, "https://api.razorpay.com/v1", &http.Client{Timeout: 20 * time.Second}}, nil
}

// Name of the provider.
func (r *Razorpay) Name() string { return "razorpay" }

// KeyID is public (the checkout page needs it).
func (r *Razorpay) KeyID() string { return r.keyID }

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
	resp, err := r.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("razorpay %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

// CreateOrder creates a Razorpay order.
func (r *Razorpay) CreateOrder(amount int64, currency, receipt string, notes map[string]string) (string, error) {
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

// VerifyCheckout checks the browser callback signature: HMAC(key secret, "order|payment").
func (r *Razorpay) VerifyCheckout(orderID, paymentID, signature string) bool {
	return equal(hmacHex(r.keySecret, []byte(orderID+"|"+paymentID)), signature)
}

// VerifyWebhook checks the webhook signature over the raw body.
func (r *Razorpay) VerifyWebhook(raw []byte, signature string) bool {
	return equal(hmacHex(r.webhookSecret, raw), signature)
}

// FetchPayment re-reads a payment from Razorpay (never trust the browser).
func (r *Razorpay) FetchPayment(id string) (Payment, error) {
	var p Payment
	err := r.call("GET", "/payments/"+id, nil, &p)
	return p, err
}

func m(v any) map[string]any { x, _ := v.(map[string]any); return x }
func s(v any) string         { x, _ := v.(string); return x }
func n(v any) int64 {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return int64(f)
	}
	return -1 // missing or not a whole number: never equals a price
}

// ParseEvent normalises a Razorpay webhook.
func (r *Razorpay) ParseEvent(body map[string]any) Event {
	ev := s(body["event"])
	payload := m(body["payload"])
	pay := m(m(payload["payment"])["entity"])
	if len(ev) > 7 && ev[:7] == "refund." {
		ref := m(m(payload["refund"])["entity"])
		pid := s(ref["payment_id"])
		if pid == "" {
			pid = s(pay["id"])
		}
		return Event{Type: "refund", PaymentID: pid, Amount: n(ref["amount"]), Currency: s(ref["currency"])}
	}
	if ev == "payment.captured" || ev == "order.paid" {
		return Event{Type: "paid", PaymentID: s(pay["id"]), OrderID: s(pay["order_id"]), Amount: n(pay["amount"]),
			Currency: s(pay["currency"]), Status: s(pay["status"])}
	}
	return Event{Type: "ignored"}
}
