package main

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/mzpworkspace/securenetes/internal/billing"
	"github.com/mzpworkspace/securenetes/internal/license"
)

const billingUsage = `securenetes billing: the vendor-side tool (your server, never a customer's cluster)

  securenetes billing keygen                         new licence signing key pair
  securenetes billing serve [--host H --port P]      billing API + /pay page (put TLS in front)
  securenetes billing tenant-create NAME EMAIL [--type T]
  securenetes billing record-payment TENANT PLAN CYCLE AMOUNT_PAISE REFERENCE
  securenetes billing revoke TENANT --reason R
  securenetes billing license TENANT                 print a fresh licence

Environment: SN_DB (default securenetes-billing.db), SN_SIGNING_KEY + SN_SIGNING_KID (from keygen),
SN_ADMIN_TOKEN (32+ chars), RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET / RAZORPAY_WEBHOOK_SECRET (optional;
without them only manual payments work).`

func need(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", refuse("set "+name+" (see `securenetes billing help`).", name+" is missing.")
}

func billingService() (*billing.Service, error) {
	key, err := need("SN_SIGNING_KEY")
	if err != nil {
		return nil, err
	}
	kid, err := need("SN_SIGNING_KID")
	if err != nil {
		return nil, err
	}
	signer, err := license.NewSigner(key, kid)
	if err != nil {
		return nil, refuse("run `securenetes billing keygen` and set its output.", err.Error())
	}
	var provider billing.Provider
	if id := os.Getenv("RAZORPAY_KEY_ID"); id != "" {
		ks, err := need("RAZORPAY_KEY_SECRET")
		if err != nil {
			return nil, err
		}
		wh, err := need("RAZORPAY_WEBHOOK_SECRET")
		if err != nil {
			return nil, err
		}
		rp, err := billing.NewRazorpay(id, ks, wh)
		if err != nil {
			return nil, err
		}
		provider = rp
	}
	db := os.Getenv("SN_DB")
	if db == "" {
		db = "securenetes-billing.db"
	}
	return billing.Open(db, signer, provider)
}

func who() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "cli"
}

func cmdBilling(c *ctx, args []string) (int, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(c.stdout, billingUsage)
		return exitOK, nil
	}
	sub, rest := args[0], args[1:]
	if sub == "keygen" {
		priv, pub, err := license.GenerateKeypair()
		if err != nil {
			return 0, err
		}
		kid := time.Now().UTC().Format("sn-2006-01")
		fmt.Fprintln(c.stdout, "# 1. Server-only values (keep out of git, put them in your secret manager):")
		fmt.Fprintf(c.stdout, "SN_SIGNING_KID=%s\nSN_SIGNING_KEY=%s\n\n", kid, priv)
		fmt.Fprintln(c.stdout, "# 2. Paste into internal/license/license.go PublicKeys and ship a new build:")
		fmt.Fprintf(c.stdout, "\t%q: %q,\n", kid, pub)
		return exitOK, nil
	}
	svc, err := billingService()
	if err != nil {
		return 0, err
	}
	defer svc.Close()
	fail := func(err error) (int, error) {
		fmt.Fprintf(c.stderr, "error: %v\n", err)
		return exitFail, nil
	}
	switch sub {
	case "serve":
		o, err := parse(spec{strs: map[string]string{"host": "127.0.0.1", "port": "8080"}}, rest, nil)
		if err != nil {
			return 0, err
		}
		admin, err := need("SN_ADMIN_TOKEN")
		if err != nil {
			return 0, err
		}
		h, err := billing.Handler(svc, admin)
		if err != nil {
			return fail(err)
		}
		addr := o.str("host") + ":" + o.str("port")
		fmt.Fprintf(c.stdout, "Securenetes billing on http://%s (put TLS in front)\n", addr)
		srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
		return fail(srv.ListenAndServe())
	case "tenant-create":
		o, err := parse(spec{strs: map[string]string{"type": ""}, minPos: 2, usage: "tenant-create NAME EMAIL [--type T]"}, rest, nil)
		if err != nil {
			return 0, err
		}
		t, key, err := svc.CreateTenant(o.pos[0], o.pos[1], o.str("type"))
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, map[string]any{"tenant": t, "api_key": key})
		fmt.Fprintln(c.stderr, "Give the API key to the customer now; it is not stored and cannot be shown again.")
	case "record-payment":
		o, err := parse(spec{minPos: 5, usage: "record-payment TENANT PLAN CYCLE AMOUNT_PAISE REFERENCE"}, rest, nil)
		if err != nil {
			return 0, err
		}
		amt, err := strconv.ParseInt(o.pos[3], 10, 64)
		if err != nil {
			return 0, usageErr("AMOUNT_PAISE must be a whole number")
		}
		a, err := svc.RecordManualPayment(o.pos[0], o.pos[1], o.pos[2], amt, o.pos[4], who())
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, a)
	case "revoke":
		o, err := parse(spec{strs: map[string]string{"reason": ""}, minPos: 1, usage: "revoke TENANT --reason R"}, rest, nil)
		if err != nil {
			return 0, err
		}
		if o.str("reason") == "" {
			return 0, usageErr("--reason is required")
		}
		t, err := svc.Revoke(o.pos[0], o.str("reason"), who())
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, t)
	case "license":
		o, err := parse(spec{minPos: 1, usage: "license TENANT"}, rest, nil)
		if err != nil {
			return 0, err
		}
		tok, err := svc.IssueLicense(o.pos[0])
		if err != nil {
			return fail(err)
		}
		if tok == nil {
			return fail(fmt.Errorf("tenant has no active paid plan"))
		}
		fmt.Fprintln(c.stdout, *tok)
	default:
		return 0, usageErr("unknown billing command " + sub)
	}
	return exitOK, nil
}
