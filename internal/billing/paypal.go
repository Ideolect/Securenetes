package billing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PayPal Orders v2 (USD, for buyers outside India: PayPal ended India-to-India payments on 1 April 2021).
// The buyer approves on PayPal; the server captures the order itself and trusts only the capture result.
// Webhooks are verified by PayPal's own verify-webhook-signature API.
type PayPal struct {
	clientID, secret, webhookID string
	API                         string
	Client                      *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewPayPal needs the REST app client id + secret and the webhook id. live=false uses the sandbox.
func NewPayPal(clientID, secret, webhookID string, live bool) (*PayPal, error) {
	if clientID == "" || secret == "" || webhookID == "" {
		return nil, errors.New("PayPal needs client id, client secret and webhook id")
	}
	api := "https://api-m.sandbox.paypal.com"
	if live {
		api = "https://api-m.paypal.com"
	}
	return &PayPal{clientID: clientID, secret: secret, webhookID: webhookID, API: api,
		Client: &http.Client{Timeout: 20 * time.Second}}, nil
}

// Name of the provider.
func (p *PayPal) Name() string { return "paypal" }

// Currencies sold through PayPal.
func (p *PayPal) Currencies() []string { return []string{"USD"} }

func (p *PayPal) accessToken() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.token != "" && time.Now().Before(p.expires) {
		return p.token, nil
	}
	req, err := http.NewRequest("POST", p.API+"/v1/oauth2/token", strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(p.clientID, p.secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if _, err := httpJSON(p.Client, req, &out); err != nil {
		return "", fmt.Errorf("paypal auth: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("paypal auth: no access token")
	}
	p.token, p.expires = out.AccessToken, time.Now().Add(time.Duration(out.ExpiresIn-60)*time.Second)
	return p.token, nil
}

func (p *PayPal) call(method, pth string, body any, requestID string, out any) (int, error) {
	tok, err := p.accessToken()
	if err != nil {
		return 0, err
	}
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, p.API+pth, &buf)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	if requestID != "" {
		req.Header.Set("PayPal-Request-Id", requestID) // idempotent create / capture
	}
	return httpJSON(p.Client, req, out)
}

// cents parses a PayPal decimal amount ("1.00") into minor units; -1 if it is not exact.
func cents(v string) int64 {
	whole, frac, _ := strings.Cut(v, ".")
	if len(frac) > 2 || whole == "" {
		return -1
	}
	for len(frac) < 2 {
		frac += "0"
	}
	w, err1 := strconv.ParseInt(whole, 10, 64)
	f, err2 := strconv.ParseInt(frac, 10, 64)
	if err1 != nil || err2 != nil || w < 0 {
		return -1
	}
	return w*100 + f
}

func decimal(minor int64) string { return fmt.Sprintf("%d.%02d", minor/100, minor%100) }

// CreateOrder creates a PayPal order; the pay page sends the buyer to its approve URL.
func (p *PayPal) CreateOrder(o Order) (Created, error) {
	body := map[string]any{
		"intent": "CAPTURE",
		"purchase_units": []any{map[string]any{"reference_id": o.ID, "custom_id": o.ID, "description": o.Description,
			"amount": map[string]any{"currency_code": o.Currency, "value": decimal(o.Amount)}}},
		"payment_source": map[string]any{"paypal": map[string]any{"experience_context": map[string]any{
			"brand_name": "Securenetes", "shipping_preference": "NO_SHIPPING", "user_action": "PAY_NOW",
			"return_url": o.ReturnURL, "cancel_url": o.CancelURL}}},
	}
	var out struct {
		ID    string `json:"id"`
		Links []struct {
			Href, Rel string
		} `json:"links"`
	}
	if _, err := p.call("POST", "/v2/checkout/orders", body, "create-"+o.ID, &out); err != nil {
		return Created{}, err
	}
	approve := ""
	for _, l := range out.Links {
		if l.Rel == "payer-action" || l.Rel == "approve" {
			approve = l.Href
		}
	}
	if out.ID == "" || approve == "" {
		return Created{}, errors.New("paypal returned no order to approve")
	}
	return Created{out.ID, map[string]string{"url": approve}}, nil
}

type ppCapture struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Amount struct {
		CurrencyCode string `json:"currency_code"`
		Value        string `json:"value"`
	} `json:"amount"`
}

type ppOrder struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	PurchaseUnits []struct {
		Payments struct {
			Captures []ppCapture `json:"captures"`
		} `json:"payments"`
	} `json:"purchase_units"`
}

func (o ppOrder) payment() Payment {
	for _, pu := range o.PurchaseUnits {
		for _, c := range pu.Payments.Captures {
			st := strings.ToLower(c.Status)
			if c.Status == "COMPLETED" {
				st = "captured"
			}
			return Payment{ID: c.ID, OrderID: o.ID, Amount: cents(c.Amount.Value), Currency: c.Amount.CurrencyCode, Status: st}
		}
	}
	return Payment{OrderID: o.ID, Amount: -1, Status: strings.ToLower(o.Status)}
}

// Confirm captures the approved order on the server (idempotent) and returns the capture.
func (p *PayPal) Confirm(orderID string, _ map[string]string) (Payment, error) {
	if orderID == "" || strings.ContainsAny(orderID, "/?#") {
		return Payment{}, errors.New("not a PayPal order id")
	}
	var o ppOrder
	code, err := p.call("POST", "/v2/checkout/orders/"+url.PathEscape(orderID)+"/capture", map[string]any{}, "capture-"+orderID, &o)
	if code == http.StatusUnprocessableEntity { // already captured (e.g. by a second return): read it back
		o = ppOrder{}
		_, err = p.call("GET", "/v2/checkout/orders/"+url.PathEscape(orderID), nil, "", &o)
	}
	if err != nil {
		return Payment{}, err
	}
	return o.payment(), nil
}

// Webhook asks PayPal to verify the event (transmission id, time, cert url, signature, our webhook id).
func (p *PayPal) Webhook(raw []byte, h http.Header) (Event, error) {
	var event map[string]any
	if json.Unmarshal(raw, &event) != nil {
		return Event{}, errors.New("webhook body is not JSON")
	}
	certURL := h.Get("Paypal-Cert-Url")
	if u, err := url.Parse(certURL); err != nil || u.Scheme != "https" ||
		(!strings.HasSuffix(u.Host, ".paypal.com") && u.Host != "api.paypal.com") {
		return Event{}, ErrSignature
	}
	var res struct {
		VerificationStatus string `json:"verification_status"`
	}
	_, err := p.call("POST", "/v1/notifications/verify-webhook-signature", map[string]any{
		"auth_algo": h.Get("Paypal-Auth-Algo"), "cert_url": certURL, "transmission_id": h.Get("Paypal-Transmission-Id"),
		"transmission_sig": h.Get("Paypal-Transmission-Sig"), "transmission_time": h.Get("Paypal-Transmission-Time"),
		"webhook_id": p.webhookID, "webhook_event": json.RawMessage(raw)}, "", &res)
	if err != nil {
		return Event{}, fmt.Errorf("paypal webhook verification: %w", err)
	}
	if res.VerificationStatus != "SUCCESS" {
		return Event{}, ErrSignature
	}
	r := m(event["resource"])
	out := Event{ID: s(event["id"]), Type: "ignored"}
	amt := m(r["amount"])
	switch s(event["event_type"]) {
	case "PAYMENT.CAPTURE.COMPLETED":
		out.Type, out.PaymentID, out.Status = "paid", s(r["id"]), "captured"
		out.OrderID = s(m(m(r["supplementary_data"])["related_ids"])["order_id"])
		out.Amount, out.Currency = cents(s(amt["value"])), s(amt["currency_code"])
	case "PAYMENT.CAPTURE.REFUNDED", "PAYMENT.CAPTURE.REVERSED":
		out.Type = "refund"
		out.PaymentID = s(r["id"])               // REVERSED: the capture itself
		if links, ok := r["links"].([]any); ok { // REFUNDED: the refund links "up" to its capture
			for _, l := range links {
				if s(m(l)["rel"]) == "up" {
					out.PaymentID = path.Base(s(m(l)["href"]))
				}
			}
		}
	}
	return out, nil
}
