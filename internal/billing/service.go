package billing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite

	"github.com/mzpworkspace/securenetes/internal/license"
	"github.com/mzpworkspace/securenetes/internal/plans"
)

// Grace: a licence stays valid this long after the paid period ends.
const Grace = 7 * 86400

// LicenseMaxTTL: licences are short-lived so refunds and revokes take effect.
const LicenseMaxTTL = 35 * 86400

// Money rules enforced by the schema, not only by code: a provider payment id is recorded once, and an order
// moves created -> paid once (UPDATE ... WHERE status='created').
const schema = `
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, tenant_type TEXT NOT NULL DEFAULT '',
    api_key_hash TEXT NOT NULL UNIQUE, plan TEXT NOT NULL DEFAULT 'free',
    status TEXT NOT NULL DEFAULT 'active', period_end INTEGER NOT NULL DEFAULT 0, custom_limits TEXT,
    created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), plan TEXT NOT NULL, cycle TEXT NOT NULL,
    amount INTEGER NOT NULL, currency TEXT NOT NULL, provider TEXT NOT NULL, provider_order_id TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'created', created_at INTEGER NOT NULL, paid_at INTEGER);
CREATE TABLE IF NOT EXISTS payments (
    provider TEXT NOT NULL, payment_id TEXT NOT NULL, order_id TEXT NOT NULL REFERENCES orders(id),
    tenant_id TEXT NOT NULL, amount INTEGER NOT NULL, currency TEXT NOT NULL, status TEXT NOT NULL,
    source TEXT NOT NULL, recorded_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
    PRIMARY KEY (provider, payment_id));
CREATE TABLE IF NOT EXISTS webhook_events (
    provider TEXT NOT NULL, event_id TEXT NOT NULL, received_at INTEGER NOT NULL, PRIMARY KEY (provider, event_id));
CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), plan TEXT NOT NULL, token TEXT NOT NULL,
    issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (at INTEGER NOT NULL, tenant_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL);`

// Error carries an HTTP status.
type Error struct {
	Msg    string
	Status int
}

func (e *Error) Error() string { return e.Msg }

func bad(status int, format string, a ...any) error { return &Error{fmt.Sprintf(format, a...), status} }

// Tenant is a customer company.
type Tenant struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Email        string  `json:"email"`
	TenantType   string  `json:"tenant_type"`
	Plan         string  `json:"plan"`
	Status       string  `json:"status"`
	PeriodEnd    int64   `json:"period_end"`
	CustomLimits *string `json:"custom_limits"`
	CreatedAt    int64   `json:"created_at"`
}

type order struct {
	ID, TenantID, Plan, Cycle, Currency, Provider string
	ProviderOrderID                               sql.NullString
	Amount                                        int64
}

// Service is the billing logic.
type Service struct {
	db       *sql.DB
	signer   *license.Signer
	provider Provider // nil = only manual payments
	Now      func() int64
}

// Open opens (or creates) the billing database.
func Open(path string, signer *license.Signer, provider Provider) (*Service, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Service{db: db, signer: signer, provider: provider, Now: func() int64 { return time.Now().Unix() }}, nil
}

// Close the database.
func (s *Service) Close() error { return s.db.Close() }

// tx runs fn in one IMMEDIATE transaction (writers are serialised).
func (s *Service) tx(fn func(*sql.Tx) error) error {
	t, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		t.Rollback()
		return err
	}
	return t.Commit()
}

func (s *Service) audit(t *sql.Tx, tenant, action string, detail map[string]any) error {
	raw, _ := json.Marshal(detail)
	var tid any
	if tenant != "" {
		tid = tenant
	}
	_, err := t.Exec("INSERT INTO audit VALUES (?,?,?,?)", s.Now(), tid, action, string(raw))
	return err
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // never fall back to predictable ids or keys
	}
	return hex.EncodeToString(b)
}

// HashKey hashes an API key (keys are never stored in clear).
func HashKey(k string) string { h := sha256.Sum256([]byte(k)); return hex.EncodeToString(h[:]) }

// CreateTenant returns the tenant and its API key (shown once).
func (s *Service) CreateTenant(name, email, typ string) (Tenant, string, error) {
	name, email = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(email))
	if name == "" || !strings.Contains(email, "@") {
		return Tenant{}, "", bad(400, "tenant needs a name and a valid email")
	}
	kb := make([]byte, 32)
	if _, err := rand.Read(kb); err != nil {
		return Tenant{}, "", err
	}
	key := "snk_" + base64.RawURLEncoding.EncodeToString(kb)
	id := "tn_" + randHex(8)
	err := s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("INSERT INTO tenants (id,name,email,tenant_type,api_key_hash,created_at) VALUES (?,?,?,?,?,?)",
			id, name, email, typ, HashKey(key), s.Now()); err != nil {
			return err
		}
		return s.audit(t, id, "tenant.created", map[string]any{"name": name})
	})
	if err != nil {
		return Tenant{}, "", err
	}
	tn, err := s.Tenant(id)
	return tn, key, err
}

type querier interface {
	QueryRow(string, ...any) *sql.Row
}

func tenantFrom(q querier, id string) (Tenant, error) {
	var t Tenant
	var cl sql.NullString
	err := q.QueryRow("SELECT id,name,email,tenant_type,plan,status,period_end,custom_limits,created_at FROM tenants WHERE id=?", id).
		Scan(&t.ID, &t.Name, &t.Email, &t.TenantType, &t.Plan, &t.Status, &t.PeriodEnd, &cl, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return t, bad(404, "tenant not found")
	}
	if cl.Valid {
		t.CustomLimits = &cl.String
	}
	return t, err
}

// Tenant by id.
func (s *Service) Tenant(id string) (Tenant, error) { return tenantFrom(s.db, id) }

// TenantByKey authenticates an API key.
func (s *Service) TenantByKey(key string) (Tenant, error) {
	if !strings.HasPrefix(key, "snk_") {
		return Tenant{}, bad(401, "missing or malformed API key")
	}
	var id string
	if err := s.db.QueryRow("SELECT id FROM tenants WHERE api_key_hash=?", HashKey(key)).Scan(&id); err != nil {
		return Tenant{}, bad(401, "invalid API key")
	}
	return s.Tenant(id)
}

// Checkout is what the pay page needs to open Razorpay Checkout.
type Checkout struct {
	OrderID         string `json:"order_id"`
	Provider        string `json:"provider"`
	ProviderOrderID string `json:"provider_order_id"`
	KeyID           string `json:"key_id"`
	Amount          int64  `json:"amount"`
	Currency        string `json:"currency"`
	Plan            string `json:"plan"`
	Cycle           string `json:"cycle"`
	Name            string `json:"name"`
	Email           string `json:"email"`
}

func cycleOK(c string) error {
	if _, ok := plans.Cycles[c]; !ok {
		return bad(400, "cycle must be one of monthly, yearly")
	}
	return nil
}

// StartCheckout creates an order; the amount comes from plans, never from the client.
func (s *Service) StartCheckout(tenantID, planID, cycle string) (Checkout, error) {
	if s.provider == nil {
		return Checkout{}, bad(503, "online payments are not configured")
	}
	p, err := plans.Get(planID)
	if err != nil {
		return Checkout{}, bad(400, "%s", err)
	}
	if err := cycleOK(cycle); err != nil {
		return Checkout{}, err
	}
	amount, err := p.Price(cycle)
	if err != nil {
		return Checkout{}, bad(400, "%s", err)
	}
	t, err := s.Tenant(tenantID)
	if err != nil {
		return Checkout{}, err
	}
	oid := "ord_" + randHex(8)
	pid, err := s.provider.CreateOrder(amount, p.Currency, oid, map[string]string{"tenant_id": tenantID, "plan": p.ID, "cycle": cycle})
	if err != nil {
		return Checkout{}, bad(502, "payment provider: %s", err)
	}
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO orders (id,tenant_id,plan,cycle,amount,currency,provider,provider_order_id,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
			oid, tenantID, p.ID, cycle, amount, p.Currency, s.provider.Name(), pid, s.Now()); err != nil {
			return err
		}
		return s.audit(tx, tenantID, "order.created", map[string]any{"order": oid, "plan": p.ID, "cycle": cycle, "amount": amount})
	})
	return Checkout{oid, s.provider.Name(), pid, s.provider.KeyID(), amount, p.Currency, p.ID, cycle, t.Name, t.Email}, err
}

func (s *Service) orderBy(where string, args ...any) (*order, error) {
	var o order
	err := s.db.QueryRow("SELECT id,tenant_id,plan,cycle,amount,currency,provider,provider_order_id FROM orders WHERE "+where, args...).
		Scan(&o.ID, &o.TenantID, &o.Plan, &o.Cycle, &o.Amount, &o.Currency, &o.Provider, &o.ProviderOrderID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &o, err
}

// Activation is the result of a payment.
type Activation struct {
	Activated bool    `json:"activated"`
	License   *string `json:"license"`
	Tenant    Tenant  `json:"tenant"`
}

// ConfirmCheckout: browser callback. Signature checked, payment re-fetched and matched.
func (s *Service) ConfirmCheckout(tenantID, providerOrderID, paymentID, signature string) (Activation, error) {
	if s.provider == nil {
		return Activation{}, bad(503, "online payments are not configured")
	}
	o, err := s.orderBy("provider_order_id=? AND provider=?", providerOrderID, s.provider.Name())
	if err != nil {
		return Activation{}, err
	}
	// same answer for "no such order" and "someone else's order": no order-id probing
	if o == nil || o.TenantID != tenantID {
		return Activation{}, bad(404, "order not found")
	}
	if !s.provider.VerifyCheckout(providerOrderID, paymentID, signature) {
		return Activation{}, bad(400, "payment signature does not match")
	}
	p, err := s.provider.FetchPayment(paymentID)
	if err != nil {
		return Activation{}, bad(502, "payment provider: %s", err)
	}
	if err := checkPayment(o, p, paymentID); err != nil {
		return Activation{}, err
	}
	return s.activate(o, s.provider.Name(), paymentID, p.Amount, p.Currency, "checkout", "")
}

func checkPayment(o *order, p Payment, paymentID string) error {
	switch {
	case p.Status != "captured":
		return bad(402, "payment is '%s', not captured", p.Status)
	case p.OrderID != o.ProviderOrderID.String:
		return bad(400, "payment belongs to a different order")
	case p.Amount != o.Amount || strings.ToUpper(p.Currency) != o.Currency:
		return bad(400, "paid amount does not match the plan price")
	case paymentID == "":
		return bad(400, "payment id missing")
	}
	return nil
}

// HandleWebhook: server-to-server, so a closed browser tab still unlocks. Whichever arrives first activates.
func (s *Service) HandleWebhook(raw []byte, signature, eventID string) (string, error) {
	if s.provider == nil {
		return "", bad(503, "online payments are not configured")
	}
	if !s.provider.VerifyWebhook(raw, signature) {
		return "", bad(401, "webhook signature does not match")
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", bad(400, "webhook body is not JSON")
	}
	bm, _ := body.(map[string]any)
	ev := s.provider.ParseEvent(bm)
	if eventID != "" {
		var x int
		if s.db.QueryRow("SELECT 1 FROM webhook_events WHERE provider=? AND event_id=?", s.provider.Name(), eventID).Scan(&x) == nil {
			return "duplicate", nil
		}
	}
	res, err := s.applyEvent(ev)
	if err != nil {
		return "", err
	}
	// recorded only after success: a crash mid-way lets the provider's retry finish the job
	if eventID != "" {
		err = s.tx(func(t *sql.Tx) error {
			_, err := t.Exec("INSERT OR IGNORE INTO webhook_events VALUES (?,?,?)", s.provider.Name(), eventID, s.Now())
			return err
		})
	}
	return res, err
}

func (s *Service) applyEvent(ev Event) (string, error) {
	switch ev.Type {
	case "paid":
		o, err := s.orderBy("provider_order_id=? AND provider=?", ev.OrderID, s.provider.Name())
		if err != nil {
			return "", err
		}
		if o == nil {
			return "unknown-order", nil // not one of ours (or a test event): acknowledge, do nothing
		}
		p := Payment{ev.PaymentID, ev.OrderID, ev.Amount, ev.Currency, ev.Status}
		if err := checkPayment(o, p, ev.PaymentID); err != nil {
			// permanent mismatch: answer 200 so it is not retried forever, keep the evidence
			_ = s.tx(func(t *sql.Tx) error {
				return s.audit(t, o.TenantID, "payment.rejected", map[string]any{"order": o.ID, "payment": ev.PaymentID, "reason": err.Error()})
			})
			return "rejected: " + err.Error(), nil
		}
		if _, err := s.activate(o, s.provider.Name(), ev.PaymentID, ev.Amount, ev.Currency, "webhook", ""); err != nil {
			return "", err
		}
		return "activated", nil
	case "refund":
		return s.refund(s.provider.Name(), ev.PaymentID)
	}
	return "ignored", nil
}

// RecordManualPayment: UPI / NEFT / RTGS straight to your account (admin only). Same amount checks; the
// reference is usable once.
func (s *Service) RecordManualPayment(tenantID, planID, cycle string, amount int64, reference, by string) (Activation, error) {
	p, err := plans.Get(planID)
	if err != nil {
		return Activation{}, bad(400, "%s", err)
	}
	if err := cycleOK(cycle); err != nil {
		return Activation{}, err
	}
	price, err := p.Price(cycle)
	if err != nil {
		return Activation{}, bad(400, "%s", err)
	}
	if amount != price {
		return Activation{}, bad(400, "amount %d does not match %s/%s price %d (paise)", amount, p.ID, cycle, price)
	}
	reference = strings.ToUpper(strings.TrimSpace(reference))
	if len(reference) < 6 {
		return Activation{}, bad(400, "give the bank UTR / UPI reference number")
	}
	if _, err := s.Tenant(tenantID); err != nil {
		return Activation{}, err
	}
	oid := "ord_" + randHex(8)
	if err := s.tx(func(t *sql.Tx) error {
		_, err := t.Exec("INSERT INTO orders (id,tenant_id,plan,cycle,amount,currency,provider,created_at) VALUES (?,?,?,?,?,?,?,?)",
			oid, tenantID, p.ID, cycle, amount, p.Currency, "manual", s.Now())
		return err
	}); err != nil {
		return Activation{}, err
	}
	o, err := s.orderBy("id=?", oid)
	if err != nil {
		return Activation{}, err
	}
	return s.activate(o, "manual", reference, amount, p.Currency, "manual", by)
}

func (s *Service) activate(o *order, provider, paymentID string, amount int64, currency, source, by string) (Activation, error) {
	now := s.Now()
	already := false
	err := s.tx(func(t *sql.Tx) error {
		var dup string
		err := t.QueryRow("SELECT order_id FROM payments WHERE provider=? AND payment_id=?", provider, paymentID).Scan(&dup)
		switch {
		case err == nil:
			if dup != o.ID {
				return bad(409, "this payment reference was already used")
			}
			already = true
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := t.Exec("INSERT INTO payments VALUES (?,?,?,?,?,?,?,?,?,?)", provider, paymentID, o.ID, o.TenantID, amount,
			strings.ToUpper(currency), "captured", source, by, now); err != nil {
			return err
		}
		res, err := t.Exec("UPDATE orders SET status='paid', paid_at=? WHERE id=? AND status='created'", now, o.ID)
		if err != nil {
			return err
		}
		moved, _ := res.RowsAffected()
		if moved == 0 { // a second, different payment for an order that is already paid
			already = true
			return s.audit(t, o.TenantID, "payment.extra_for_paid_order", map[string]any{"order": o.ID, "payment": paymentID, "action": "refund it"})
		}
		tn, err := tenantFrom(t, o.TenantID)
		if err != nil {
			return err
		}
		days := int64(plans.Cycles[o.Cycle]) * 86400
		start := now
		if tn.Plan == o.Plan && tn.Status == "active" && tn.PeriodEnd > now {
			start = tn.PeriodEnd // renewal of the same plan stacks; a plan change starts a fresh period
		}
		end := start + days
		if _, err := t.Exec("UPDATE tenants SET plan=?, status='active', period_end=? WHERE id=?", o.Plan, end, o.TenantID); err != nil {
			return err
		}
		return s.audit(t, o.TenantID, "plan.activated", map[string]any{"order": o.ID, "plan": o.Plan, "payment": paymentID,
			"source": source, "period_end": end, "by": by})
	})
	if err != nil {
		return Activation{}, err
	}
	lic, err := s.IssueLicense(o.TenantID)
	if err != nil {
		return Activation{}, err
	}
	tn, err := s.Tenant(o.TenantID)
	return Activation{!already, lic, tn}, err
}

func (s *Service) refund(provider, paymentID string) (string, error) {
	out := "revoked"
	err := s.tx(func(t *sql.Tx) error {
		var tenant string
		err := t.QueryRow("SELECT tenant_id FROM payments WHERE provider=? AND payment_id=?", provider, paymentID).Scan(&tenant)
		if errors.Is(err, sql.ErrNoRows) {
			out = "unknown-payment"
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := t.Exec("UPDATE payments SET status='refunded' WHERE provider=? AND payment_id=?", provider, paymentID); err != nil {
			return err
		}
		if _, err := t.Exec("UPDATE tenants SET plan='free', status='revoked', period_end=? WHERE id=?", s.Now(), tenant); err != nil {
			return err
		}
		return s.audit(t, tenant, "plan.revoked", map[string]any{"payment": paymentID, "reason": "refund"})
	})
	return out, err
}

// Revoke a tenant's plan.
func (s *Service) Revoke(tenantID, reason, by string) (Tenant, error) {
	if _, err := s.Tenant(tenantID); err != nil {
		return Tenant{}, err
	}
	err := s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("UPDATE tenants SET plan='free', status='revoked', period_end=? WHERE id=?", s.Now(), tenantID); err != nil {
			return err
		}
		return s.audit(t, tenantID, "plan.revoked", map[string]any{"reason": reason, "by": by})
	})
	if err != nil {
		return Tenant{}, err
	}
	return s.Tenant(tenantID)
}

// SetCustomLimits sets enterprise limits (whole numbers, 0 = unlimited).
func (s *Service) SetCustomLimits(tenantID string, limits map[string]int, by string) (Tenant, error) {
	for _, v := range limits {
		if v < 0 {
			return Tenant{}, bad(400, "limits must be whole numbers, 0 = unlimited")
		}
	}
	if _, err := s.Tenant(tenantID); err != nil {
		return Tenant{}, err
	}
	raw, _ := json.Marshal(limits)
	err := s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("UPDATE tenants SET custom_limits=? WHERE id=?", string(raw), tenantID); err != nil {
			return err
		}
		return s.audit(t, tenantID, "limits.set", map[string]any{"limits": limits, "by": by})
	})
	if err != nil {
		return Tenant{}, err
	}
	return s.Tenant(tenantID)
}

// IssueLicense signs a fresh licence for an active paid tenant; nil if they are on Free / lapsed.
func (s *Service) IssueLicense(tenantID string) (*string, error) {
	t, err := s.Tenant(tenantID)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	if t.Plan == "free" || t.Status != "active" || t.PeriodEnd+Grace <= now {
		return nil, nil
	}
	p, err := plans.Get(t.Plan)
	if err != nil {
		return nil, err
	}
	limits := map[string]int{}
	for k, v := range p.Limits {
		limits[k] = v
	}
	if t.CustomLimits != nil {
		var extra map[string]int
		if err := json.Unmarshal([]byte(*t.CustomLimits), &extra); err != nil {
			return nil, err
		}
		for k, v := range extra {
			limits[k] = v
		}
	}
	exp := t.PeriodEnd + Grace
	if now+LicenseMaxTTL < exp {
		exp = now + LicenseMaxTTL
	}
	tok, err := s.signer.Issue(t.ID, t.Name, p.ID, exp, limits, now)
	if err != nil {
		return nil, err
	}
	err = s.tx(func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO licenses VALUES (?,?,?,?,?,?)", "lic_"+randHex(8), t.ID, p.ID, tok, now, exp)
		return err
	})
	return &tok, err
}

// PublicPlans is the plan list for /v1/plans.
func PublicPlans() []plans.Plan {
	var out []plans.Plan
	for _, id := range plans.Order {
		out = append(out, plans.Plans[id])
	}
	return out
}
