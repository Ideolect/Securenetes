package billing

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// GST tax invoices. Every payment that unlocks a plan gets a tax invoice in the same transaction that records the
// payment, numbered without gaps per financial year; a refund gets a credit note against it. Plan prices include
// GST (18%, SAC 997331: licensing services for the right to use computer software). Within the seller's state the
// tax is CGST + SGST, to another state IGST, and a sale paid in a foreign currency is an export of services:
// zero-rated under a Letter of Undertaking (LUT) when the seller has one, otherwise with IGST.

// SAC is the service code on every invoice.
const SAC = "997331"

// GSTRate is the rate in percent.
const GSTRate = 18

// Seller is the business that issues the invoices (from the server's environment).
type Seller struct {
	GSTIN   string `json:"gstin"`
	Name    string `json:"name"`  // trade name
	Legal   string `json:"legal"` // legal name (proprietor)
	Address string `json:"address"`
	Phone   string `json:"phone,omitempty"`
	Email   string `json:"email,omitempty"`
	Prefix  string `json:"-"`             // invoice number prefix, e.g. RE
	LUT     string `json:"lut,omitempty"` // LUT ARN for exports without IGST ("" = exports carry IGST)
}

// Buyer is what a company gave for its invoices.
type Buyer struct {
	Name    string `json:"name"`
	GSTIN   string `json:"gstin,omitempty"`
	State   string `json:"state,omitempty"`   // two-digit GST state code
	Address string `json:"address,omitempty"` // billing address
	Email   string `json:"email,omitempty"`
}

// States are the GST state codes.
var States = map[string]string{"01": "Jammu and Kashmir", "02": "Himachal Pradesh", "03": "Punjab", "04": "Chandigarh",
	"05": "Uttarakhand", "06": "Haryana", "07": "Delhi", "08": "Rajasthan", "09": "Uttar Pradesh", "10": "Bihar",
	"11": "Sikkim", "12": "Arunachal Pradesh", "13": "Nagaland", "14": "Manipur", "15": "Mizoram", "16": "Tripura",
	"17": "Meghalaya", "18": "Assam", "19": "West Bengal", "20": "Jharkhand", "21": "Odisha", "22": "Chhattisgarh",
	"23": "Madhya Pradesh", "24": "Gujarat", "26": "Dadra and Nagar Haveli and Daman and Diu", "27": "Maharashtra",
	"29": "Karnataka", "30": "Goa", "31": "Lakshadweep", "32": "Kerala", "33": "Tamil Nadu", "34": "Puducherry",
	"35": "Andaman and Nicobar Islands", "36": "Telangana", "37": "Andhra Pradesh", "38": "Ladakh",
	"97": "Other Territory", "96": "Other Country"}

var (
	gstinRe  = regexp.MustCompile(`^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$`)
	prefixRe = regexp.MustCompile(`^[A-Z0-9]{1,4}$`)
)

// ValidGSTIN checks a GSTIN's form, state code and check digit.
func ValidGSTIN(g string) bool {
	if !gstinRe.MatchString(g) {
		return false
	}
	if _, ok := States[g[:2]]; !ok || g[:2] == "96" {
		return false
	}
	const cs = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	sum := 0
	for i := 0; i < 14; i++ {
		v := strings.IndexByte(cs, g[i]) * (1 + i%2)
		sum += v/36 + v%36
	}
	return cs[(36-sum%36)%36] == g[14]
}

// Check a seller's details before the server starts.
func (s *Seller) Check() error {
	switch {
	case !ValidGSTIN(s.GSTIN):
		return errors.New("SN_GST_GSTIN is not a valid GSTIN")
	case strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Address) == "":
		return errors.New("SN_GST_NAME and SN_GST_ADDRESS are needed on every invoice")
	case !prefixRe.MatchString(s.Prefix):
		return errors.New("SN_GST_PREFIX must be 1 to 4 capital letters or digits")
	}
	for _, v := range []string{s.Name, s.Legal, s.Address, s.Phone, s.Email, s.LUT} {
		if err := plain(v, 400); err != nil {
			return err
		}
	}
	return nil
}

func plain(s string, n int) error {
	if utf8.RuneCountInString(s) > n {
		return fmt.Errorf("longer than %d characters", n)
	}
	for _, r := range s {
		if r < 0x20 && r != '\n' || r == 0x7f {
			return errors.New("has a control character")
		}
	}
	return nil
}

// Invoice is one tax invoice or credit note. Amounts are in the smallest unit of Currency (paise, cents).
type Invoice struct {
	Number      string `json:"number"`
	Kind        string `json:"kind"` // invoice | credit
	Refers      string `json:"refers,omitempty"`
	Supply      string `json:"supply"` // b2b | b2c | export-lut | export-igst
	Issued      int64  `json:"issued"`
	Seller      Seller `json:"seller"`
	Buyer       Buyer  `json:"buyer"`
	Place       string `json:"place"` // place of supply: state code (96 = outside India)
	Plan        string `json:"plan"`
	Cycle       string `json:"cycle"`
	Description string `json:"description"`
	SAC         string `json:"sac"`
	Currency    string `json:"currency"`
	Total       int64  `json:"total"`
	Taxable     int64  `json:"taxable"`
	CGST        int64  `json:"cgst"`
	SGST        int64  `json:"sgst"`
	IGST        int64  `json:"igst"`
	Rate        int    `json:"rate"`
	Payment     string `json:"payment"` // provider:reference
}

const invoiceSchema = `
CREATE TABLE IF NOT EXISTS invoices (
    number TEXT PRIMARY KEY, kind TEXT NOT NULL, fy TEXT NOT NULL, seq INTEGER NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id), provider TEXT NOT NULL, payment_id TEXT NOT NULL,
    issued_at INTEGER NOT NULL, body TEXT NOT NULL,
    UNIQUE (kind, fy, seq), UNIQUE (kind, provider, payment_id));
CREATE INDEX IF NOT EXISTS invoices_tenant ON invoices(tenant_id, issued_at)`

var buyerMigrations = []string{
	"ALTER TABLE tenants ADD COLUMN bill_name TEXT NOT NULL DEFAULT ''",
	"ALTER TABLE tenants ADD COLUMN bill_gstin TEXT NOT NULL DEFAULT ''",
	"ALTER TABLE tenants ADD COLUMN bill_state TEXT NOT NULL DEFAULT ''",
	"ALTER TABLE tenants ADD COLUMN bill_address TEXT NOT NULL DEFAULT ''",
}

// FinancialYear names the Indian financial year (April to March, IST) a moment falls in, e.g. "2627".
func FinancialYear(unix int64) string {
	t := time.Unix(unix, 0).In(ist)
	y := t.Year()
	if t.Month() < time.April {
		y--
	}
	return fmt.Sprintf("%02d%02d", y%100, (y+1)%100)
}

// split divides a price that includes GST into its taxable value and the tax, to the paisa: the taxable value is
// rounded to the nearest paisa and the tax is the rest, so the parts always add up to what was paid.
func split(total int64, rate int) (taxable, tax int64) {
	taxable = (total*100*2 + int64(100+rate)) / (2 * int64(100+rate))
	return taxable, total - taxable
}

// buyerOf reads what a company gave for its invoices.
func buyerOf(q querier, tenantID string) (Buyer, error) {
	var b Buyer
	var billName string
	err := q.QueryRow("SELECT name, email, bill_name, bill_gstin, bill_state, bill_address FROM tenants WHERE id=?", tenantID).
		Scan(&b.Name, &b.Email, &billName, &b.GSTIN, &b.State, &b.Address)
	if billName != "" {
		b.Name = billName
	}
	return b, err
}

// SetBuyer saves a company's invoice details. A GSTIN makes its invoices B2B (and sets the state from it).
func (s *Service) SetBuyer(seat Seat, b Buyer) (Buyer, error) {
	if seat.Role != RoleOwner && seat.Role != RoleAdmin {
		return Buyer{}, bad(403, "only the owner or an admin can change the invoice details")
	}
	b.Name, b.GSTIN, b.State, b.Address = strings.TrimSpace(b.Name), strings.ToUpper(strings.TrimSpace(b.GSTIN)),
		strings.TrimSpace(b.State), strings.TrimSpace(b.Address)
	for _, f := range []struct {
		v string
		n int
	}{{b.Name, 200}, {b.Address, 400}} {
		if err := plain(f.v, f.n); err != nil {
			return Buyer{}, bad(400, "invoice details: %v", err)
		}
	}
	if b.GSTIN != "" {
		if !ValidGSTIN(b.GSTIN) {
			return Buyer{}, bad(400, "that GSTIN is not valid (check the 15 characters)")
		}
		b.State = b.GSTIN[:2]
	}
	if b.State != "" {
		if _, ok := States[b.State]; !ok || b.State == "96" {
			return Buyer{}, bad(400, "state must be a GST state code such as 24 (Gujarat)")
		}
	}
	err := s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("UPDATE tenants SET bill_name=?, bill_gstin=?, bill_state=?, bill_address=? WHERE id=?",
			b.Name, b.GSTIN, b.State, b.Address, seat.Tenant.ID); err != nil {
			return err
		}
		return s.audit(t, seat.Tenant.ID, "billing.details_changed", map[string]any{"by": seat.Name, "gstin": b.GSTIN != ""})
	})
	if err != nil {
		return Buyer{}, err
	}
	return buyerOf(s.db, seat.Tenant.ID)
}

// BuyerOf is a company's invoice details.
func (s *Service) BuyerOf(tenantID string) (Buyer, error) { return buyerOf(s.db, tenantID) }

func next(t *sql.Tx, kind, fy string) (int64, error) {
	var n int64
	err := t.QueryRow("SELECT COALESCE(MAX(seq), 0) + 1 FROM invoices WHERE kind=? AND fy=?", kind, fy).Scan(&n)
	return n, err
}

func numberOf(prefix, kind, fy string, seq int64) string {
	if kind == "credit" {
		prefix += "C"
	}
	return fmt.Sprintf("%s/%s/%05d", prefix, fy, seq) // at most 4+1/4/5 = 16 characters
}

// issueInvoice writes the tax invoice for a payment, inside the transaction that records it.
func (s *Service) issueInvoice(t *sql.Tx, o *order, provider, paymentID string, amount int64, currency string, now int64) error {
	if s.seller == nil || amount <= 0 {
		return nil
	}
	b, err := buyerOf(t, o.TenantID)
	if err != nil {
		return err
	}
	inv := Invoice{Kind: "invoice", Issued: now, Seller: *s.seller, Buyer: b, Plan: o.Plan, Cycle: o.Cycle, SAC: SAC,
		Currency: strings.ToUpper(currency), Total: amount, Rate: GSTRate, Payment: provider + ":" + paymentID,
		Description: fmt.Sprintf("Securenetes %s plan, %s subscription (right to use the software)", o.Plan, o.Cycle)}
	seller := s.seller.GSTIN[:2]
	switch {
	case inv.Currency != "INR": // paid from abroad: export of services
		inv.Place = "96"
		if s.seller.LUT != "" {
			inv.Supply, inv.Taxable, inv.Rate = "export-lut", amount, 0
		} else {
			inv.Supply = "export-igst"
			inv.Taxable, inv.IGST = split(amount, GSTRate)
		}
	default:
		inv.Supply, inv.Place = "b2c", b.State
		if b.GSTIN != "" {
			inv.Supply = "b2b"
		}
		if inv.Place == "" { // no address on record: the supplier's state is the place of supply
			inv.Place = seller
		}
		var tax int64
		inv.Taxable, tax = split(amount, GSTRate)
		if inv.Place == seller {
			inv.CGST = tax / 2
			inv.SGST = tax - inv.CGST
		} else {
			inv.IGST = tax
		}
	}
	return s.store(t, &inv, o.TenantID, provider, paymentID)
}

func (s *Service) store(t *sql.Tx, inv *Invoice, tenantID, provider, paymentID string) error {
	fy := FinancialYear(inv.Issued)
	seq, err := next(t, inv.Kind, fy)
	if err != nil {
		return err
	}
	inv.Number = numberOf(inv.Seller.Prefix, inv.Kind, fy, seq)
	body, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	if _, err := t.Exec("INSERT INTO invoices VALUES (?,?,?,?,?,?,?,?,?)", inv.Number, inv.Kind, fy, seq, tenantID,
		provider, paymentID, inv.Issued, string(body)); err != nil {
		return err
	}
	return s.audit(t, tenantID, "billing."+inv.Kind+"_issued", map[string]any{"number": inv.Number, "total": inv.Total,
		"currency": inv.Currency, "supply": inv.Supply})
}

// creditNote cancels a refunded payment's invoice, inside the refund's transaction.
func (s *Service) creditNote(t *sql.Tx, provider, paymentID string, now int64) error {
	var body, tenant string
	err := t.QueryRow("SELECT body, tenant_id FROM invoices WHERE kind='invoice' AND provider=? AND payment_id=?",
		provider, paymentID).Scan(&body, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // paid before invoices were issued, or no seller configured
	}
	if err != nil {
		return err
	}
	var done int
	if err := t.QueryRow("SELECT COUNT(*) FROM invoices WHERE kind='credit' AND provider=? AND payment_id=?",
		provider, paymentID).Scan(&done); err != nil || done > 0 {
		return err
	}
	var inv Invoice
	if err := json.Unmarshal([]byte(body), &inv); err != nil {
		return err
	}
	inv.Seller.Prefix, _, _ = strings.Cut(inv.Number, "/") // the series the invoice came from
	inv.Kind, inv.Refers, inv.Issued = "credit", inv.Number, now
	inv.Description = "Refund of " + inv.Number + ": " + inv.Description
	return s.store(t, &inv, tenant, provider, paymentID)
}

// Invoices lists a company's invoices and credit notes, newest first.
func (s *Service) Invoices(tenantID string) ([]Invoice, error) {
	return s.invoicesWhere("WHERE tenant_id=? ORDER BY issued_at DESC, number DESC", tenantID)
}

// InvoicesBetween lists every invoice and credit note issued in [from, to), oldest first (for the GST return).
func (s *Service) InvoicesBetween(from, to int64) ([]Invoice, error) {
	return s.invoicesWhere("WHERE issued_at >= ? AND issued_at < ? ORDER BY kind DESC, fy, seq", from, to)
}

func (s *Service) invoicesWhere(where string, args ...any) ([]Invoice, error) {
	rows, err := s.db.Query("SELECT body FROM invoices "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Invoice{}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var inv Invoice
		if err := json.Unmarshal([]byte(b), &inv); err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

// InvoiceOf returns one of a company's invoices (and nothing of another company's).
func (s *Service) InvoiceOf(tenantID, number string) (Invoice, error) {
	var b string
	err := s.db.QueryRow("SELECT body FROM invoices WHERE tenant_id=? AND number=?", tenantID, number).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return Invoice{}, bad(404, "no such invoice")
	}
	if err != nil {
		return Invoice{}, err
	}
	var inv Invoice
	return inv, json.Unmarshal([]byte(b), &inv)
}
