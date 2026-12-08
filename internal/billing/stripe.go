package billing

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Stripe Checkout (INR: cards and UPI where Stripe India enables it; USD for international buyers).
// Confirmation: the checkout.session webhook (signed with the endpoint secret), or a re-fetch of the session.
type Stripe struct {
	secretKey, webhookSecret string
	API                      string
	Client                   *http.Client
	Tolerance                time.Duration // max age of a signed webhook (replay window)
	Now                      func() time.Time
}

// NewStripe needs the secret key (sk_...) and the webhook endpoint secret (whsec_...).
func NewStripe(secretKey, webhookSecret string) (*Stripe, error) {
	if !strings.HasPrefix(secretKey, "sk_") || !strings.HasPrefix(webhookSecret, "whsec_") {
		return nil, errors.New("Stripe needs a secret key (sk_...) and a webhook signing secret (whsec_...)")
	}
	return &Stripe{secretKey, webhookSecret, "https://api.stripe.com", &http.Client{Timeout: 20 * time.Second},
		5 * time.Minute, time.Now}, nil
}

// Name of the provider.
func (st *Stripe) Name() string { return "stripe" }

// Currencies sold through Stripe.
func (st *Stripe) Currencies() []string { return []string{"INR", "USD"} }

func (st *Stripe) do(method, path string, form url.Values, out any) error {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req, err := http.NewRequest(method, st.API+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(st.secretKey, "")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	_, err = httpJSON(st.Client, req, out)
	return err
}

type stripeSession struct {
	ID            string `json:"id"`
	URL           string `json:"url"`
	PaymentStatus string `json:"payment_status"`
	AmountTotal   *int64 `json:"amount_total"`
	Currency      string `json:"currency"`
	PaymentIntent any    `json:"payment_intent"`
}

func (ss stripeSession) payment() Payment {
	pi := s(ss.PaymentIntent)
	if pi == "" {
		pi = s(m(ss.PaymentIntent)["id"])
	}
	amt := int64(-1)
	if ss.AmountTotal != nil {
		amt = *ss.AmountTotal
	}
	status := ss.PaymentStatus
	if status == "paid" {
		status = "captured"
	}
	return Payment{ID: pi, OrderID: ss.ID, Amount: amt, Currency: strings.ToUpper(ss.Currency), Status: status}
}

// CreateOrder creates a Checkout Session; the pay page sends the buyer to its URL.
func (st *Stripe) CreateOrder(o Order) (Created, error) {
	f := url.Values{}
	f.Set("mode", "payment")
	f.Set("success_url", o.ReturnURL+"&session_id={CHECKOUT_SESSION_ID}")
	f.Set("cancel_url", o.CancelURL)
	f.Set("client_reference_id", o.ID)
	f.Set("metadata[order_id]", o.ID)
	f.Set("metadata[tenant_id]", o.TenantID)
	f.Set("payment_intent_data[metadata][order_id]", o.ID)
	f.Set("line_items[0][quantity]", "1")
	f.Set("line_items[0][price_data][currency]", strings.ToLower(o.Currency))
	f.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(o.Amount, 10))
	f.Set("line_items[0][price_data][product_data][name]", o.Description)
	if o.Email != "" {
		f.Set("customer_email", o.Email)
	}
	var ss stripeSession
	if err := st.do("POST", "/v1/checkout/sessions", f, &ss); err != nil {
		return Created{}, err
	}
	if ss.ID == "" || ss.URL == "" {
		return Created{}, errors.New("stripe returned no checkout session")
	}
	return Created{ss.ID, map[string]string{"url": ss.URL}}, nil
}

// Confirm re-reads the Checkout Session from Stripe.
func (st *Stripe) Confirm(sessionID string, _ map[string]string) (Payment, error) {
	if !strings.HasPrefix(sessionID, "cs_") {
		return Payment{}, errors.New("not a Stripe checkout session id")
	}
	var ss stripeSession
	if err := st.do("GET", "/v1/checkout/sessions/"+url.PathEscape(sessionID), nil, &ss); err != nil {
		return Payment{}, err
	}
	return ss.payment(), nil
}

// verify checks Stripe-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "t.body")>, within the replay window.
func (st *Stripe) verify(raw []byte, header string) error {
	var ts string
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sigs = append(sigs, v)
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(sigs) == 0 {
		return ErrSignature
	}
	if age := st.Now().Sub(time.Unix(t, 0)); age > st.Tolerance || age < -st.Tolerance {
		return ErrSignature
	}
	want := hmacHex(st.webhookSecret, append([]byte(ts+"."), raw...))
	for _, sg := range sigs {
		if equal(want, sg) {
			return nil
		}
	}
	return ErrSignature
}

// Webhook verifies and normalises a Stripe event.
func (st *Stripe) Webhook(raw []byte, h http.Header) (Event, error) {
	if err := st.verify(raw, h.Get("Stripe-Signature")); err != nil {
		return Event{}, err
	}
	var ev struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object json.RawMessage `json:"object"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return Event{}, errors.New("webhook body is not JSON")
	}
	out := Event{ID: ev.ID, Type: "ignored"}
	switch ev.Type {
	case "checkout.session.completed", "checkout.session.async_payment_succeeded":
		var ss stripeSession
		if json.Unmarshal(ev.Data.Object, &ss) != nil {
			return out, nil
		}
		if ss.PaymentStatus != "paid" { // e.g. a delayed method: the async_payment_succeeded event follows
			return out, nil
		}
		p := ss.payment()
		out.Type, out.PaymentID, out.OrderID, out.Amount, out.Currency, out.Status = "paid", p.ID, p.OrderID, p.Amount, p.Currency, p.Status
	case "charge.refunded":
		var ch struct {
			PaymentIntent string `json:"payment_intent"`
		}
		_ = json.Unmarshal(ev.Data.Object, &ch)
		out.Type, out.PaymentID = "refund", ch.PaymentIntent
	}
	return out, nil
}
