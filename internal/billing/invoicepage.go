package billing

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"
)

// money writes an amount in the smallest unit (paise, cents) the way an Indian invoice does: 12,34,567.89 for
// rupees, 1,234,567.89 for other currencies.
func money(v int64, currency string) string {
	neg := v < 0
	if neg {
		v = -v
	}
	whole, frac := v/100, v%100
	s := fmt.Sprint(whole)
	if currency == "INR" && len(s) > 3 {
		head, tail := s[:len(s)-3], s[len(s)-3:]
		var parts []string
		for len(head) > 2 {
			parts = append([]string{head[len(head)-2:]}, parts...)
			head = head[:len(head)-2]
		}
		parts = append([]string{head}, parts...)
		s = strings.Join(parts, ",") + "," + tail
	} else if len(s) > 3 {
		var parts []string
		for len(s) > 3 {
			parts = append([]string{s[len(s)-3:]}, parts...)
			s = s[:len(s)-3]
		}
		s = strings.Join(append([]string{s}, parts...), ",")
	}
	out := fmt.Sprintf("%s.%02d", s, frac)
	if neg {
		out = "-" + out
	}
	return out
}

var ones = []string{"", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve",
	"Thirteen", "Fourteen", "Fifteen", "Sixteen", "Seventeen", "Eighteen", "Nineteen"}
var tens = []string{"", "", "Twenty", "Thirty", "Forty", "Fifty", "Sixty", "Seventy", "Eighty", "Ninety"}

func below100(n int64) string {
	if n < 20 {
		return ones[n]
	}
	if n%10 == 0 {
		return tens[n/10]
	}
	return tens[n/10] + " " + ones[n%10]
}

func below1000(n int64) string {
	switch {
	case n == 0:
		return ""
	case n < 100:
		return below100(n)
	case n%100 == 0:
		return ones[n/100] + " Hundred"
	}
	return ones[n/100] + " Hundred " + below100(n%100)
}

// indianWords spells a whole number in the Indian system (crore, lakh, thousand).
func indianWords(n int64) string {
	if n == 0 {
		return "Zero"
	}
	var parts []string
	for _, u := range []struct {
		div  int64
		name string
	}{{10000000, "Crore"}, {100000, "Lakh"}, {1000, "Thousand"}} {
		if n >= u.div {
			q := n / u.div
			w := indianWords(q)
			if q < 1000 {
				w = below1000(q)
			}
			parts = append(parts, w+" "+u.name)
			n %= u.div
		}
	}
	if n > 0 {
		parts = append(parts, below1000(n))
	}
	return strings.Join(parts, " ")
}

// inWords: "Rupees Four Thousand Nine Hundred Ninety Nine and Paise Fifty Only".
func inWords(v int64, currency string) string {
	big, small := "Rupees", "Paise"
	if currency != "INR" {
		big, small = currency, "Cents"
	}
	s := big + " " + indianWords(v/100)
	if v%100 != 0 {
		s += " and " + small + " " + below100(v%100)
	}
	return s + " Only"
}

var supplyName = map[string]string{"b2b": "Supply to a registered person (B2B)", "b2c": "Supply to an unregistered person (B2C)",
	"export-lut":  "Export of services under LUT, without payment of IGST",
	"export-igst": "Export of services with payment of IGST"}

var invoiceTmpl = template.Must(template.New("inv").Funcs(template.FuncMap{
	"money": money, "words": inWords, "state": func(c string) string { return c + " - " + States[c] },
	"date":   func(u int64) string { return time.Unix(u, 0).In(ist).Format("02-01-2006") },
	"supply": func(s string) string { return supplyName[s] }, "half": func(r int) int { return r / 2 },
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{if eq .Kind "credit"}}Credit note{{else}}Tax invoice{{end}} {{.Number}}</title>
<style>
body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#16202b;margin:0;background:#eef1f4}
.page{max-width:820px;margin:24px auto;background:#fff;padding:36px 40px;border:1px solid #d7dde3}
h1{font-size:20px;margin:0 0 4px}.muted{color:#566372}.row{display:flex;gap:24px;justify-content:space-between;flex-wrap:wrap}
.box{flex:1 1 300px}table{width:100%;border-collapse:collapse;margin-top:18px}th,td{border:1px solid #d7dde3;padding:7px 9px;text-align:left;vertical-align:top}
th{background:#f4f6f8;font-weight:600}td.n,th.n{text-align:right;white-space:nowrap}.total td{font-weight:700}
.hint{max-width:820px;margin:0 auto 24px;color:#566372;font-size:13px;padding:0 8px}
@media print{body{background:#fff}.page{border:0;margin:0;padding:0}.hint{display:none}}
</style></head><body>
<p class="hint">To keep a PDF: your browser's Print, then Save as PDF.</p>
<div class="page">
<div class="row"><div class="box"><h1>{{if eq .Kind "credit"}}Credit note{{else}}Tax invoice{{end}}</h1>
<div class="muted">{{supply .Supply}}</div></div>
<div class="box" style="text-align:right"><div><b>No.</b> {{.Number}}</div><div><b>Date</b> {{date .Issued}}</div>
{{if .Refers}}<div><b>Against invoice</b> {{.Refers}}</div>{{end}}</div></div>
<div class="row" style="margin-top:20px"><div class="box"><b>From</b><br>{{.Seller.Name}}{{if .Seller.Legal}} (Proprietor: {{.Seller.Legal}}){{end}}<br>
{{.Seller.Address}}<br>GSTIN: {{.Seller.GSTIN}}<br>State: {{state (slice .Seller.GSTIN 0 2)}}{{if .Seller.Phone}}<br>Phone: {{.Seller.Phone}}{{end}}{{if .Seller.Email}}<br>{{.Seller.Email}}{{end}}</div>
<div class="box"><b>To</b><br>{{.Buyer.Name}}{{if .Buyer.Address}}<br>{{.Buyer.Address}}{{end}}<br>
{{if .Buyer.GSTIN}}GSTIN: {{.Buyer.GSTIN}}{{else}}Unregistered (no GSTIN){{end}}{{if .Buyer.Email}}<br>{{.Buyer.Email}}{{end}}<br>
Place of supply: {{state .Place}}</div></div>
<table><tr><th>Description</th><th>SAC</th><th class="n">Taxable value ({{.Currency}})</th>
{{if .CGST}}<th class="n">CGST {{half .Rate}}%</th><th class="n">SGST {{half .Rate}}%</th>{{end}}
{{if .IGST}}<th class="n">IGST {{.Rate}}%</th>{{end}}<th class="n">Total ({{.Currency}})</th></tr>
<tr><td>{{.Description}}<br><span class="muted">Payment {{.Payment}}</span></td><td>{{.SAC}}</td><td class="n">{{money .Taxable .Currency}}</td>
{{if .CGST}}<td class="n">{{money .CGST .Currency}}</td><td class="n">{{money .SGST .Currency}}</td>{{end}}
{{if .IGST}}<td class="n">{{money .IGST .Currency}}</td>{{end}}<td class="n">{{money .Total .Currency}}</td></tr></table>
<p><b>Amount in words:</b> {{words .Total .Currency}}</p>
{{if eq .Supply "export-lut"}}<p>Supply meant for export under Letter of Undertaking {{.Seller.LUT}}, without payment of IGST.</p>{{end}}
<p class="muted">Tax payable on reverse charge: No. The plan price includes GST.</p>
<p style="margin-top:36px">For {{.Seller.Name}}<br><br>Authorised signatory</p>
<p class="muted">This is a computer-generated document.</p>
</div></body></html>`))

const invoiceCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

// writeInvoice serves one invoice as a printable page (no script; the browser saves it as a PDF).
func writeInvoice(w http.ResponseWriter, inv Invoice) error {
	var b bytes.Buffer
	if err := invoiceTmpl.Execute(&b, inv); err != nil {
		return err
	}
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", invoiceCSP)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, err := w.Write(b.Bytes())
	return err
}

// InvoicesCSV writes invoices and credit notes as a table for the GST return (GSTR-1): one row each, credit notes
// as negative amounts.
func InvoicesCSV(invs []Invoice) ([]byte, error) {
	var b bytes.Buffer
	cw := csv.NewWriter(&b)
	_ = cw.Write([]string{"number", "kind", "refers", "date", "supply", "buyer", "buyer_gstin", "place_of_supply",
		"sac", "currency", "rate", "taxable", "cgst", "sgst", "igst", "total", "payment"})
	for _, inv := range invs {
		sign := int64(1)
		if inv.Kind == "credit" {
			sign = -1
		}
		m := func(v int64) string { return money(sign*v, "USD") } // plain 1,234.56 grouping is fine in a sheet
		_ = cw.Write([]string{inv.Number, inv.Kind, inv.Refers, time.Unix(inv.Issued, 0).In(ist).Format("2006-01-02"),
			inv.Supply, inv.Buyer.Name, inv.Buyer.GSTIN, inv.Place, inv.SAC, inv.Currency, fmt.Sprint(inv.Rate),
			strings.ReplaceAll(m(inv.Taxable), ",", ""), strings.ReplaceAll(m(inv.CGST), ",", ""),
			strings.ReplaceAll(m(inv.SGST), ",", ""), strings.ReplaceAll(m(inv.IGST), ",", ""),
			strings.ReplaceAll(m(inv.Total), ",", ""), inv.Payment})
	}
	cw.Flush()
	return b.Bytes(), cw.Error()
}
