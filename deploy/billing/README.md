# Billing server on your VPS: ₹1 / $1 real payment test

**SOLUTION:** run `securenetes billing serve` on your VPS behind Caddy (automatic HTTPS). Turn on each
payment method with its environment variables, pay ₹1 (or $1) with the hidden one-day test plan, then
`securenetes license pull` on your laptop unlocks the paid features for one day.

What each method needs:

| Method | Currency | Confirmed by | Needs |
|---|---|---|---|
| UPI direct (your own UPI ID) | INR | **you**: `securenetes billing upi-confirm` after you see the money in the bank | `SN_UPI_VPA` |
| Razorpay (UPI, cards, netbanking) | INR | signed webhook + API re-fetch, automatic | Razorpay account with KYC, live keys |
| Stripe Checkout (**off for now**: not accepting Indian accounts) | INR, USD | signed webhook + session re-fetch, automatic | leave `STRIPE_*` unset until the founder says to bind Stripe |
| PayPal | USD only | server-side capture + webhook verified by PayPal's API | PayPal Business REST app; buyers **outside India** |

PayPal ended India-to-India payments on 1 April 2021, so a buyer in India cannot pay an Indian PayPal
account. Test PayPal with a non-India PayPal account (or a sandbox buyer). USD prices live in
`internal/plans/plans.go`: Starter $59, Pro $129, Enterprise $349 a month (yearly 20% off).

The pay page (`/pay`) shows rupees to visitors in India and dollars everywhere else (from the browser's time zone;
the visitor can switch, and `?currency=inr|usd` forces one). Until a USD method (PayPal) is configured, a visitor
outside India sees the dollar prices and is told that paying in dollars is not switched on yet.

## 1. Build and copy (from your laptop)

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
scp securenetes you@vps:/usr/local/bin/securenetes
```

## 2. Signing key (on the VPS, once)

```sh
securenetes billing keygen
```

It prints `SN_SIGNING_KID` / `SN_SIGNING_KEY` (server-only) and the `go build -ldflags ...` line that builds
**the customer binary** with your public key. Build your own laptop's binary with that line too, or it will
stay on Free (it does not trust a key it was not built with).

## 3. `/etc/securenetes/billing.env` (mode 0600, owner `securenetes`)

```sh
SN_DB=/var/lib/securenetes/billing.db
SN_SIGNING_KID=...                 # from keygen
SN_SIGNING_KEY=...                 # from keygen
SN_ADMIN_TOKEN=...                 # openssl rand -base64 36
SN_PUBLIC_URL=https://billing.example.com
SN_ENABLE_TEST_PLAN=1              # remove after the test
SN_LAUNCH_UNTIL=2027-01-08         # launch: every sign-up until the end of this day (IST) gets a free month of Pro
SN_UPI_VPA=yourid@bank             # your UPI ID
SN_UPI_NAME=Your Business Name
# RAZORPAY_KEY_ID=... RAZORPAY_KEY_SECRET=... RAZORPAY_WEBHOOK_SECRET=...
# Stripe: off for now (leave STRIPE_* unset)
# PAYPAL_CLIENT_ID=... PAYPAL_CLIENT_SECRET=... PAYPAL_WEBHOOK_ID=... PAYPAL_LIVE=1
# GST tax invoices (one per payment, a credit note per refund); these are not secret
SN_GST_GSTIN=24ABCDE1234F1Z5       # your GSTIN (checked on start)
SN_GST_NAME=Trade Name
SN_GST_LEGAL=Proprietor Name       # optional
SN_GST_ADDRESS=Full address with PIN
SN_GST_PHONE=+91 ...               # optional
SN_GST_PREFIX=SN                   # invoices SN/2627/00001, credit notes SNC/2627/00001
# SN_GST_LUT=AD240...              # LUT number: exports billed without IGST
```

Each month, run `securenetes billing invoices --month 2026-12 > gst-2026-12.csv` as the service user with the
same environment as the server: every invoice and credit note of the month, ready for GSTR-1.

Keys go only in this file. Never paste them in chat, a ticket or git.

## 4. systemd + Caddy

```sh
sudo useradd --system --home /var/lib/securenetes --create-home securenetes
sudo cp deploy/billing/securenetes-billing.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now securenetes-billing
# Caddy (https://caddyserver.com/docs/install), /etc/caddy/Caddyfile:
#   billing.example.com {
#     reverse_proxy 127.0.0.1:8080
#   }
sudo systemctl reload caddy
curl https://billing.example.com/healthz          # {"ok":true}
```

## 5. Webhooks (in each provider's dashboard)

| Provider | URL | Events |
|---|---|---|
| Razorpay | `https://billing.example.com/v1/webhooks/razorpay` | `payment.captured`, `order.paid`, `refund.processed` (set the webhook secret = `RAZORPAY_WEBHOOK_SECRET`) |
| Stripe (later) | `https://billing.example.com/v1/webhooks/stripe` | `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `charge.refunded` (signing secret = `STRIPE_WEBHOOK_SECRET`) |
| PayPal | `https://billing.example.com/v1/webhooks/paypal` | `PAYMENT.CAPTURE.COMPLETED`, `PAYMENT.CAPTURE.REFUNDED`, `PAYMENT.CAPTURE.REVERSED` (its webhook id = `PAYPAL_WEBHOOK_ID`) |

PayPal API credentials: developer.paypal.com → log in with the business account → Apps & Credentials →
Live → create a REST app → client id + secret. The business email itself is not used by the API.

## 6. The ₹1 test

1. Open `https://billing.example.com/pay`, pick **1 day (payment test)** and a method. Under *Your company* choose
   **New company**, give a name and email, press *Pay*: your `snk_...` key shows once. Copy it, tick *I have saved
   my key*, *Continue to pay*. (Admin-made keys still work: `securenetes billing tenant-create NAME EMAIL`.)
2. **UPI direct:** tap *Open UPI app* (or pay ₹1 to the UPI ID shown), enter the 12-digit UTR, *I have paid*.
   On the VPS: `securenetes billing upi-pending`, check the UTR and ₹1 in your bank app, then
   `securenetes billing upi-confirm ORDER UTR`.
   **Razorpay / Stripe / PayPal:** pay; it unlocks by itself (return page + webhook).
3. On your laptop (binary built with your key):
   ```sh
   export SECURENETES_BILLING_URL=https://billing.example.com
   securenetes license login && securenetes license status    # paste the key; plan: test, 1 day left
   securenetes fix examples/vulnerable                         # a paid feature now runs
   ```
4. Refund the ₹1 from the provider dashboard: the webhook revokes the plan (Razorpay / Stripe / PayPal).
5. Remove `SN_ENABLE_TEST_PLAN=1` and restart: the test plan is no longer sold.
