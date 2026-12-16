package billing

import (
	"bytes"
	_ "embed"
	"regexp"
)

// freePage is /pay while plans.OpenAccess makes everything free: get a key, use a key, or sign in with email.
//
//go:embed free.html
var freePage []byte

var (
	pricingSection = regexp.MustCompile(`(?s)<section class="band" id="pricing".*?</section>`)
	pricingScript  = regexp.MustCompile(`(?s)<script>\s*"use strict";\s*// Prices come from the billing server.*?</script>`)
)

const freeSection = `<section class="band" id="pricing" aria-labelledby="price-h" style="padding-top:0">
    <div class="wrap">
      <h2 id="price-h">Free for everyone</h2>
      <p class="lede">Every feature, with no limits and nothing to pay: finding the holes, proving each fix on the mirror, applying it, the lock, the gate, live defence, the AI hunters on the AI you connect, the team dashboard and the Mirror Proof Certificate.</p>
      <div class="below">
        <span>One company key per email. Lost it? Sign in with your email.</span>
        <a class="btn go" href="/pay">Get it free</a>
      </div>
    </div>
  </section>`

// openHome is the product page with every plan and price taken out, for the free release.
func openHome(home []byte) []byte {
	h := pricingSection.ReplaceAll(home, []byte(freeSection))
	h = pricingScript.ReplaceAll(h, nil)
	for _, r := range [][2]string{
		{"Choose a plan", "Get it free"},
		{`<a href="#pricing">Pricing</a>`, `<a href="#pricing">Free</a>`},
		{"Pick a plan, pay, and switch Securenetes on", "Get a free key and switch Securenetes on"},
		{`<a href="/pay">Plans and payment</a>`, `<a href="/pay">Get your free key</a>`},
		{"Every paid plan comes with the Mirror Proof Certificate.", "Every company gets the Mirror Proof Certificate."},
		{"80% of yearly net profit goes to public benefit.", "Non-profit and free for everyone, under the Apache License 2.0."},
	} {
		h = bytes.ReplaceAll(h, []byte(r[0]), []byte(r[1]))
	}
	return h
}
