"""Billing logic: payment verified -> tenant's plan unlocked -> signed licence.

Flow (like a Claude Pro upgrade, per company instead of per person):
  1. start_checkout   tenant picks plan+cycle; WE set the amount from plans.py
                      and create the provider order.
  2. customer pays    in Razorpay Checkout (UPI / card / netbanking).
  3. confirm_checkout browser sends back order_id, payment_id, signature; we
     or webhook       check the signature, re-fetch the payment from Razorpay,
                      and match amount + currency + order + tenant. The webhook
                      does the same server-to-server, so a closed tab still
                      unlocks. Whichever arrives first activates; the other is
                      a no-op.
  4. activate         plan + period_end updated, licence signed and stored.
  5. license pull     the CLI / gate fetches the licence with the tenant API key.

Bank transfer / UPI to your account: record_manual_payment (admin only), same
amount checks, the UTR / reference number can be used once.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid

from ..license import Signer
from ..plans import CYCLES, FREE, get_plan
from .store import Store

GRACE = 7 * 86400              # licence stays valid this long after the paid period ends
LICENSE_MAX_TTL = 35 * 86400   # licences are short-lived so refunds and revokes take effect


class BillingError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


class BillingService:
    def __init__(self, store: Store, signer: Signer, provider=None, now=time.time):
        self.store, self.signer, self.provider, self._now = store, signer, provider, now

    def now(self) -> int:
        return int(self._now())

    def _audit(self, c, tenant_id: str | None, action: str, **detail) -> None:
        c.execute("INSERT INTO audit VALUES (?,?,?,?)", (self.now(), tenant_id, action, json.dumps(detail)))

    # ---------- tenants ----------

    def create_tenant(self, name: str, email: str, tenant_type: str = "") -> tuple[dict, str]:
        if not name.strip() or "@" not in email:
            raise BillingError("tenant needs a name and a valid email")
        api_key = "snk_" + secrets.token_urlsafe(32)
        tid = "tn_" + uuid.uuid4().hex[:16]
        with self.store.tx() as c:
            c.execute("INSERT INTO tenants (id,name,email,tenant_type,api_key_hash,created_at) VALUES (?,?,?,?,?,?)",
                      (tid, name.strip(), email.strip().lower(), tenant_type, hash_key(api_key), self.now()))
            self._audit(c, tid, "tenant.created", name=name)
        return self.tenant(tid), api_key   # the API key is shown once and never stored in clear

    def tenant(self, tenant_id: str) -> dict:
        t = self.store.one("SELECT * FROM tenants WHERE id=?", tenant_id)
        if not t:
            raise BillingError("tenant not found", 404)
        t.pop("api_key_hash", None)
        return t

    def tenant_by_key(self, api_key: str) -> dict:
        if not api_key or not api_key.startswith("snk_"):
            raise BillingError("missing or malformed API key", 401)
        t = self.store.one("SELECT id FROM tenants WHERE api_key_hash=?", hash_key(api_key))
        if not t:
            raise BillingError("invalid API key", 401)
        return self.tenant(t["id"])

    # ---------- checkout ----------

    def start_checkout(self, tenant_id: str, plan_id: str, cycle: str) -> dict:
        if not self.provider:
            raise BillingError("online payments are not configured", 503)
        plan = get_plan(plan_id)
        if cycle not in CYCLES:
            raise BillingError(f"cycle must be one of {', '.join(CYCLES)}")
        amount = plan.price(cycle)   # server-side price; the client never sends an amount
        tenant = self.tenant(tenant_id)
        oid = "ord_" + uuid.uuid4().hex[:16]
        provider_order_id = self.provider.create_order(
            amount, plan.currency, oid, {"tenant_id": tenant_id, "plan": plan.id, "cycle": cycle})
        with self.store.tx() as c:
            c.execute("INSERT INTO orders (id,tenant_id,plan,cycle,amount,currency,provider,provider_order_id,created_at)"
                      " VALUES (?,?,?,?,?,?,?,?,?)",
                      (oid, tenant_id, plan.id, cycle, amount, plan.currency, self.provider.name,
                       provider_order_id, self.now()))
            self._audit(c, tenant_id, "order.created", order=oid, plan=plan.id, cycle=cycle, amount=amount)
        return {"order_id": oid, "provider": self.provider.name, "provider_order_id": provider_order_id,
                "key_id": getattr(self.provider, "key_id", ""), "amount": amount, "currency": plan.currency,
                "plan": plan.id, "cycle": cycle, "name": tenant["name"], "email": tenant["email"]}

    def confirm_checkout(self, tenant_id: str, provider_order_id: str, payment_id: str, signature: str) -> dict:
        if not self.provider:
            raise BillingError("online payments are not configured", 503)
        order = self.store.one("SELECT * FROM orders WHERE provider_order_id=? AND provider=?",
                               provider_order_id, self.provider.name)
        # Same answer for "no such order" and "someone else's order": no order-id probing.
        if not order or order["tenant_id"] != tenant_id:
            raise BillingError("order not found", 404)
        if not self.provider.verify_checkout(provider_order_id, payment_id, signature):
            raise BillingError("payment signature does not match", 400)
        pay = self.provider.fetch_payment(payment_id)
        self._check_payment(order, pay, payment_id)
        return self._activate(order, self.provider.name, payment_id, pay["amount"], pay["currency"], "checkout")

    def handle_webhook(self, raw_body: bytes, signature: str, event_id: str) -> str:
        if not self.provider:
            raise BillingError("online payments are not configured", 503)
        if not self.provider.verify_webhook(raw_body, signature):
            raise BillingError("webhook signature does not match", 401)
        try:
            body = json.loads(raw_body)
        except json.JSONDecodeError:
            raise BillingError("webhook body is not JSON") from None
        ev = self.provider.parse_event(body if isinstance(body, dict) else {})
        if event_id and self.store.one("SELECT 1 AS x FROM webhook_events WHERE provider=? AND event_id=?",
                                       self.provider.name, event_id):
            return "duplicate"
        result = self._apply_event(ev)
        # Recorded only after success: a crash mid-way lets the provider's retry finish the job.
        if event_id:
            with self.store.tx() as c:
                c.execute("INSERT OR IGNORE INTO webhook_events VALUES (?,?,?)",
                          (self.provider.name, event_id, self.now()))
        return result

    def _apply_event(self, ev: dict) -> str:
        if ev["type"] == "paid":
            order = self.store.one("SELECT * FROM orders WHERE provider_order_id=? AND provider=?",
                                   ev.get("order_id") or "", self.provider.name)
            if not order:
                return "unknown-order"   # not one of ours (or a test event); acknowledge, do nothing
            try:
                self._check_payment(order, ev, ev.get("payment_id") or "")
            except BillingError as exc:
                # Permanent mismatch: answer 200 so it is not retried forever, keep the evidence.
                with self.store.tx() as c:
                    self._audit(c, order["tenant_id"], "payment.rejected", order=order["id"],
                                payment=ev.get("payment_id"), reason=str(exc))
                return f"rejected: {exc}"
            self._activate(order, self.provider.name, ev["payment_id"], ev["amount"], ev["currency"], "webhook")
            return "activated"
        if ev["type"] == "refund":
            return self._refund(self.provider.name, ev.get("payment_id") or "")
        return "ignored"

    @staticmethod
    def _check_payment(order: dict, pay: dict, payment_id: str) -> None:
        if pay.get("status") != "captured":
            raise BillingError(f"payment is {pay.get('status')!r}, not captured", 402)
        if pay.get("order_id") != order["provider_order_id"]:
            raise BillingError("payment belongs to a different order", 400)
        if pay.get("amount") != order["amount"] or (pay.get("currency") or "").upper() != order["currency"]:
            raise BillingError("paid amount does not match the plan price", 400)
        if not payment_id:
            raise BillingError("payment id missing", 400)

    # ---------- manual payments (UPI / NEFT / RTGS straight to your account) ----------

    def record_manual_payment(self, tenant_id: str, plan_id: str, cycle: str, amount: int,
                              reference: str, recorded_by: str) -> dict:
        plan = get_plan(plan_id)
        if cycle not in CYCLES:
            raise BillingError(f"cycle must be one of {', '.join(CYCLES)}")
        if amount != plan.price(cycle):
            raise BillingError(f"amount {amount} does not match {plan.id}/{cycle} price {plan.price(cycle)} (paise)")
        reference = (reference or "").strip().upper()
        if len(reference) < 6:
            raise BillingError("give the bank UTR / UPI reference number")
        self.tenant(tenant_id)
        oid = "ord_" + uuid.uuid4().hex[:16]
        with self.store.tx() as c:
            c.execute("INSERT INTO orders (id,tenant_id,plan,cycle,amount,currency,provider,created_at)"
                      " VALUES (?,?,?,?,?,?,?,?)",
                      (oid, tenant_id, plan.id, cycle, amount, plan.currency, "manual", self.now()))
        order = self.store.one("SELECT * FROM orders WHERE id=?", oid)
        return self._activate(order, "manual", reference, amount, plan.currency, "manual", recorded_by)

    # ---------- activation ----------

    def _activate(self, order: dict, provider: str, payment_id: str, amount: int, currency: str,
                  source: str, recorded_by: str = "") -> dict:
        now = self.now()
        with self.store.tx() as c:
            dup = c.execute("SELECT order_id FROM payments WHERE provider=? AND payment_id=?",
                            (provider, payment_id)).fetchone()
            if dup:
                if dup["order_id"] != order["id"]:
                    raise BillingError("this payment reference was already used", 409)
                already = True
            else:
                c.execute("INSERT INTO payments VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (provider, payment_id, order["id"], order["tenant_id"], amount, currency.upper(),
                           "captured", source, recorded_by, now))
                moved = c.execute("UPDATE orders SET status='paid', paid_at=? WHERE id=? AND status='created'",
                                  (now, order["id"])).rowcount
                already = moved == 0
                if already:   # a second, different payment for an order that is already paid
                    self._audit(c, order["tenant_id"], "payment.extra_for_paid_order", order=order["id"],
                                payment=payment_id, action="refund it")
            if not already:
                t = dict(c.execute("SELECT * FROM tenants WHERE id=?", (order["tenant_id"],)).fetchone())
                days = CYCLES[order["cycle"]] * 86400
                same_plan_active = t["plan"] == order["plan"] and t["status"] == "active" and t["period_end"] > now
                # Renewal of the same plan stacks; a plan change starts a fresh period (no proration in the MVP).
                period_end = (t["period_end"] if same_plan_active else now) + days
                c.execute("UPDATE tenants SET plan=?, status='active', period_end=? WHERE id=?",
                          (order["plan"], period_end, order["tenant_id"]))
                self._audit(c, order["tenant_id"], "plan.activated", order=order["id"], plan=order["plan"],
                            payment=payment_id, source=source, period_end=period_end, by=recorded_by)
        return {"activated": not already, "license": self.issue_license(order["tenant_id"]),
                "tenant": self.tenant(order["tenant_id"])}

    def _refund(self, provider: str, payment_id: str) -> str:
        with self.store.tx() as c:
            p = c.execute("SELECT * FROM payments WHERE provider=? AND payment_id=?", (provider, payment_id)).fetchone()
            if not p:
                return "unknown-payment"
            c.execute("UPDATE payments SET status='refunded' WHERE provider=? AND payment_id=?", (provider, payment_id))
            c.execute("UPDATE tenants SET plan='free', status='revoked', period_end=? WHERE id=?",
                      (self.now(), p["tenant_id"]))
            self._audit(c, p["tenant_id"], "plan.revoked", payment=payment_id, reason="refund")
        return "revoked"

    def revoke(self, tenant_id: str, reason: str, by: str) -> dict:
        self.tenant(tenant_id)
        with self.store.tx() as c:
            c.execute("UPDATE tenants SET plan='free', status='revoked', period_end=? WHERE id=?",
                      (self.now(), tenant_id))
            self._audit(c, tenant_id, "plan.revoked", reason=reason, by=by)
        return self.tenant(tenant_id)

    def set_custom_limits(self, tenant_id: str, limits: dict, by: str) -> dict:
        if not all(isinstance(v, int) and v >= 0 for v in limits.values()):
            raise BillingError("limits must be whole numbers, 0 = unlimited")
        self.tenant(tenant_id)
        with self.store.tx() as c:
            c.execute("UPDATE tenants SET custom_limits=? WHERE id=?", (json.dumps(limits), tenant_id))
            self._audit(c, tenant_id, "limits.set", limits=limits, by=by)
        return self.tenant(tenant_id)

    # ---------- licences ----------

    def issue_license(self, tenant_id: str) -> str | None:
        """Sign a fresh licence for an active paid tenant; None if they are on Free / lapsed."""
        t = self.tenant(tenant_id)
        now = self.now()
        if t["plan"] == FREE.id or t["status"] != "active" or t["period_end"] + GRACE <= now:
            return None
        plan = get_plan(t["plan"])
        limits = dict(plan.limits)
        limits.update(json.loads(t["custom_limits"] or "{}"))
        exp = min(t["period_end"] + GRACE, now + LICENSE_MAX_TTL)
        token = self.signer.issue(tenant_id=t["id"], tenant_name=t["name"], plan_id=plan.id,
                                  expires_at=exp, limits=limits, now=now)
        with self.store.tx() as c:
            c.execute("INSERT INTO licenses VALUES (?,?,?,?,?,?)",
                      ("lic_" + uuid.uuid4().hex[:16], t["id"], plan.id, token, now, exp))
        return token
