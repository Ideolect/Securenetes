package billing

import (
	"html"
	"net/http"
	"strconv"
)

const returnCSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"

// returnPage is where Stripe and PayPal send the buyer back. The server confirms with the provider itself
// (Stripe: re-read the session; PayPal: capture the approved order). The licence is not shown here: the
// customer fetches it with their API key (`securenetes license pull`).
func returnPage(svc *Service, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	method, ref := q.Get("provider"), ""
	switch method {
	case "stripe":
		ref = q.Get("session_id")
	case "paypal":
		ref = q.Get("token") // PayPal sends the order id as ?token=
	}
	title, msg, ok := "Payment not confirmed", "Unknown payment provider.", false
	if ref != "" {
		a, err := svc.Confirm(method, ref, "", nil)
		switch {
		case err == nil:
			ok, title = true, "Unlocked"
			msg = "Plan " + a.Tenant.Plan + " is active for " + strconv.Itoa(a.Status.DaysRemaining) + " days, until " +
				istDate(a.Tenant.PeriodEnd) + ", on the company key you saved before paying. On each machine run " +
				"`securenetes license login` and paste that key; in CI set the secret SECURENETES_API_KEY. Renew before " +
				"the end and the new days follow these, on the same key."
		default:
			msg = err.Error() + ". If you paid, it unlocks automatically within a few minutes (server webhook); then run: securenetes license pull."
		}
	}
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", returnCSP)
	color := "#b00"
	if ok {
		color = "#070"
	}
	w.WriteHeader(200)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>Securenetes - ` + html.EscapeString(title) + `</title></head><body style="font:16px/1.5 system-ui,sans-serif;max-width:640px;margin:3rem auto;padding:0 1rem">` +
		`<h1 style="color:` + color + `">` + html.EscapeString(title) + `</h1><p>` + html.EscapeString(msg) + `</p><p><a href="/pay">Back to plans</a></p></body></html>`))
}
