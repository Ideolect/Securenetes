package billing

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func seller() *Seller {
	return &Seller{GSTIN: "24IGPPP5628J1ZO", Name: "RUWAD ENTERPRISES", Legal: "MAHAMMADALI PALSANIYA",
		Address: "Plot 42, Ahemad Pura, Vaghrol, Ta. Sidhpur, Patan, Gujarat 384265", Prefix: "RE"}
}

func TestGSTINCheckDigit(t *testing.T) {
	for _, g := range []string{"24IGPPP5628J1ZO", "27AAPFU0939F1ZV", "29AAGCB7383J1Z4"} {
		if !ValidGSTIN(g) {
			t.Errorf("%s should be valid", g)
		}
	}
	for _, g := range []string{"24IGPPP5628J1ZP", "99IGPPP5628J1ZO", "24igppp5628j1zo", "24IGPPP5628J1Z", "96IGPPP5628J1ZO"} {
		if ValidGSTIN(g) {
			t.Errorf("%s should be invalid", g)
		}
	}
}

func TestSplitIncludesGSTToThePaisa(t *testing.T) {
	for _, total := range []int64{499900, 1099900, 2999900, 249900, 100, 1, 4799040} {
		taxable, tax := split(total, 18)
		if taxable+tax != total {
			t.Fatalf("%d: %d + %d", total, taxable, tax)
		}
		// the taxable value is the nearest paisa to total / 1.18
		exact := float64(total) / 1.18
		if d := float64(taxable) - exact; d > 0.5 || d < -0.5 {
			t.Fatalf("%d: taxable %d, exact %.3f", total, taxable, exact)
		}
	}
	if taxable, tax := split(499900, 18); taxable != 423644 || tax != 76256 {
		t.Fatalf("₹4,999 = ₹4,236.44 + ₹762.56, got %d + %d", taxable, tax)
	}
}

func TestMoneyAndWords(t *testing.T) {
	for v, want := range map[int64]string{499900: "4,999.00", 1234567890: "1,23,45,678.90", 5: "0.05", 100000000: "10,00,000.00"} {
		if got := money(v, "INR"); got != want {
			t.Errorf("%d: %s, want %s", v, got, want)
		}
	}
	if got := money(123456789, "USD"); got != "1,234,567.89" {
		t.Errorf("USD: %s", got)
	}
	if got := inWords(499950, "INR"); got != "Rupees Four Thousand Nine Hundred Ninety Nine and Paise Fifty Only" {
		t.Errorf("%s", got)
	}
	if got := inWords(1234567800, "INR"); got != "Rupees One Crore Twenty Three Lakh Forty Five Thousand Six Hundred Seventy Eight Only" {
		t.Errorf("%s", got)
	}
}

func TestFinancialYear(t *testing.T) {
	// the year turns at midnight India time on 1 April
	apr1 := time.Date(2027, 4, 1, 0, 0, 0, 0, ist).Unix()
	if FinancialYear(apr1-1) != "2627" || FinancialYear(apr1) != "2728" || FinancialYear(1_800_000_000) != "2627" {
		t.Fatal(FinancialYear(apr1-1), FinancialYear(apr1))
	}
}

// A payment gets a tax invoice in the same step that unlocks the plan; the tax follows where the buyer is.
func TestEveryPaymentGetsAnInvoice(t *testing.T) {
	e := setupWith(t, Options{Seller: seller()})
	p := price("starter", "monthly")
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", p, "UTR000111", "admin"); err != nil {
		t.Fatal(err)
	}
	invs, _ := e.svc.Invoices(e.t.ID)
	if len(invs) != 1 {
		t.Fatalf("%+v", invs)
	}
	in := invs[0]
	// no address on record: the supplier's state is the place of supply, so CGST + SGST
	if in.Number != "RE/2627/00001" || in.Supply != "b2c" || in.Place != "24" || in.Total != p ||
		in.Taxable+in.CGST+in.SGST != p || in.IGST != 0 || in.CGST != in.SGST || in.SAC != "997331" {
		t.Fatalf("%+v", in)
	}
	// a buyer in Maharashtra with a GSTIN: B2B and IGST
	owner := Seat{Tenant: e.t, Name: "owner", Role: RoleOwner}
	if _, err := e.svc.SetBuyer(owner, Buyer{Name: "Acme Infra Pvt Ltd", GSTIN: "27AAPFU0939F1ZV",
		Address: "Pune"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", p, "UTR000222", "admin"); err != nil {
		t.Fatal(err)
	}
	invs, _ = e.svc.Invoices(e.t.ID)
	b2b := invs[0]
	if b2b.Number != "RE/2627/00002" || b2b.Supply != "b2b" || b2b.Place != "27" || b2b.IGST+b2b.Taxable != p ||
		b2b.CGST != 0 || b2b.Buyer.GSTIN != "27AAPFU0939F1ZV" || b2b.Buyer.Name != "Acme Infra Pvt Ltd" {
		t.Fatalf("%+v", b2b)
	}
	// the first invoice keeps what the buyer was when it was issued
	if invs[1].Buyer.GSTIN != "" {
		t.Fatal("an issued invoice changed")
	}
	// a viewer cannot change the invoice details, and a bad GSTIN is refused
	if _, err := e.svc.SetBuyer(Seat{Tenant: e.t, Role: RoleViewer}, Buyer{Name: "x"}); status(err) != 403 {
		t.Fatal(err)
	}
	if _, err := e.svc.SetBuyer(owner, Buyer{GSTIN: "27AAPFU0939F1ZX"}); status(err) != 400 {
		t.Fatal(err)
	}
}

func TestExportInvoices(t *testing.T) {
	for _, lut := range []string{"", "AD2412260012345"} {
		s := seller()
		s.LUT = lut
		e := setupWith(t, Options{Seller: s})
		if err := e.svc.tx(func(tx *sql.Tx) error {
			return e.svc.issueInvoice(tx, &order{TenantID: e.t.ID, Plan: "pro", Cycle: "monthly"}, "paypal", "CAP-1", 13900, "usd", *e.clock)
		}); err != nil {
			t.Fatal(err)
		}
		invs, _ := e.svc.Invoices(e.t.ID)
		in := invs[0]
		if in.Place != "96" || in.Currency != "USD" || in.CGST+in.SGST != 0 {
			t.Fatalf("%+v", in)
		}
		if lut != "" && (in.Supply != "export-lut" || in.Taxable != 13900 || in.IGST != 0 || in.Rate != 0) {
			t.Fatalf("with LUT: %+v", in)
		}
		if lut == "" && (in.Supply != "export-igst" || in.Taxable+in.IGST != 13900 || in.IGST == 0) {
			t.Fatalf("without LUT: %+v", in)
		}
	}
}

func TestRefundIssuesACreditNoteOnce(t *testing.T) {
	e := setupWith(t, Options{Seller: seller()})
	p := price("pro", "monthly")
	if _, err := e.svc.RecordManualPayment(e.t.ID, "pro", "monthly", p, "UTR000333", "admin"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := e.svc.refund("manual", "UTR000333"); err != nil {
			t.Fatal(err)
		}
	}
	invs, _ := e.svc.Invoices(e.t.ID)
	if len(invs) != 2 || invs[0].Kind != "credit" || invs[0].Number != "REC/2627/00001" || invs[0].Refers != "RE/2627/00001" ||
		invs[0].Total != p {
		t.Fatalf("%+v", invs)
	}
	csvb, err := InvoicesCSV(invs)
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(strings.NewReader(string(csvb))).ReadAll()
	if len(rows) != 3 || !strings.HasPrefix(rows[1][15], "-") || rows[2][0] != "RE/2627/00001" {
		t.Fatalf("%q", rows)
	}
}

func TestNoSellerNoInvoice(t *testing.T) {
	e := setup(t)
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", price("starter", "monthly"), "UTR000444", "admin"); err != nil {
		t.Fatal(err)
	}
	if invs, _ := e.svc.Invoices(e.t.ID); len(invs) != 0 {
		t.Fatal(invs)
	}
	bad := seller()
	bad.GSTIN = "24IGPPP5628J1ZP"
	if _, err := Open(t.TempDir()+"/x.db", nil, Options{Seller: bad}); err == nil {
		t.Fatal("a wrong GSTIN was accepted")
	}
}

// The dashboard serves a company its own invoices only, to the owner and admins, as a page with no script.
func TestInvoicePageAndAPI(t *testing.T) {
	e := setupWith(t, Options{Seller: seller()})
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", price("starter", "monthly"), "UTR000555", "admin"); err != nil {
		t.Fatal(err)
	}
	inv, err := e.svc.InvoiceOf(e.t.ID, "RE/2627/00001")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := writeInvoice(w, inv); err != nil {
		t.Fatal(err)
	}
	page := w.Body.String()
	for _, want := range []string{"Tax invoice", "RE/2627/00001", "24IGPPP5628J1ZO", "997331", "CGST 9%", "SGST 9%",
		"4,999.00", "Rupees Four Thousand Nine Hundred Ninety Nine Only", "24 - Gujarat", "Authorised signatory"} {
		if !strings.Contains(page, want) {
			t.Errorf("invoice page lacks %q", want)
		}
	}
	if strings.Contains(page, "<script") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("the invoice page must carry no script")
	}
	other, _, _ := e.svc.CreateTenant("Other Co", "x@other.example", "")
	if _, err := e.svc.InvoiceOf(other.ID, "RE/2627/00001"); status(err) != 404 {
		t.Fatal("another company's invoice was served")
	}
	b, _ := json.Marshal(inv)
	if strings.Contains(string(b), "Prefix") {
		t.Fatal(string(b))
	}
	_ = http.StatusOK
}
