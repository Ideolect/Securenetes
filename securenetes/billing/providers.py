"""Payment providers. Razorpay is wired in (INR, UPI, cards, netbanking).

A provider does three things and nothing else:
  create_order(amount, currency, receipt, notes) -> provider order id
  verify_checkout(order_id, payment_id, signature) -> bool    (browser callback)
  verify_webhook(raw_body, signature) -> bool                  (server-to-server)
  fetch_payment(payment_id) -> {"order_id", "amount", "currency", "status"}

Only the fetched / webhook-signed facts are trusted. The browser's word that
"payment succeeded" is never enough on its own.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.request


def _hmac_hex(secret: str, msg: bytes) -> str:
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class Razorpay:
    name = "razorpay"
    API = "https://api.razorpay.com/v1"

    def __init__(self, key_id: str, key_secret: str, webhook_secret: str):
        if not (key_id and key_secret and webhook_secret):
            raise ValueError("Razorpay needs key id, key secret and webhook secret")
        self.key_id, self._secret, self._wh_secret = key_id, key_secret, webhook_secret

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        auth = base64.b64encode(f"{self.key_id}:{self._secret}".encode()).decode()
        req = urllib.request.Request(
            f"{self.API}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read(1 << 20))

    def create_order(self, amount: int, currency: str, receipt: str, notes: dict) -> str:
        return self._call("POST", "/orders", {"amount": amount, "currency": currency,
                                               "receipt": receipt[:40], "notes": notes})["id"]

    def verify_checkout(self, order_id: str, payment_id: str, signature: str) -> bool:
        expected = _hmac_hex(self._secret, f"{order_id}|{payment_id}".encode())
        return hmac.compare_digest(expected, signature or "")

    def verify_webhook(self, raw_body: bytes, signature: str) -> bool:
        return hmac.compare_digest(_hmac_hex(self._wh_secret, raw_body), signature or "")

    def fetch_payment(self, payment_id: str) -> dict:
        p = self._call("GET", f"/payments/{payment_id}")
        return {k: p.get(k) for k in ("id", "order_id", "amount", "currency", "status")}

    @staticmethod
    def parse_event(body: dict) -> dict:
        """Normalise a Razorpay webhook to {type, payment_id, order_id, amount, currency, status}."""
        event = body.get("event", "")
        payload = body.get("payload") or {}
        pay = (payload.get("payment") or {}).get("entity") or {}
        if event.startswith("refund."):
            ref = (payload.get("refund") or {}).get("entity") or {}
            return {"type": "refund", "payment_id": ref.get("payment_id") or pay.get("id"),
                    "amount": ref.get("amount"), "currency": ref.get("currency")}
        if event in ("payment.captured", "order.paid"):
            return {"type": "paid", "payment_id": pay.get("id"), "order_id": pay.get("order_id"),
                    "amount": pay.get("amount"), "currency": pay.get("currency"), "status": pay.get("status")}
        return {"type": "ignored", "event": event}
