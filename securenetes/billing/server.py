"""Billing HTTP API (runs on YOUR server, never in a customer's cluster).

Public
  GET  /healthz
  GET  /v1/plans
  GET  /pay                                 upgrade page (Razorpay Checkout)
  POST /v1/webhooks/razorpay                signed by Razorpay
Tenant  (Authorization: Bearer snk_...)
  GET  /v1/me
  POST /v1/checkout            {plan, cycle}
  POST /v1/checkout/confirm    {razorpay_order_id, razorpay_payment_id, razorpay_signature}
  GET  /v1/license
Admin   (Authorization: Bearer $SN_ADMIN_TOKEN)
  POST /v1/admin/tenants                    {name, email, tenant_type}
  POST /v1/admin/payments                   {tenant_id, plan, cycle, amount, reference}
  POST /v1/admin/tenants/<id>/revoke        {reason}
  POST /v1/admin/tenants/<id>/limits        {max_resources, max_clusters, ...}

Put it behind a TLS reverse proxy with rate limiting.
"""
from __future__ import annotations

import hmac
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..plans import PLANS
from .service import BillingError, BillingService

MAX_BODY = 64 * 1024
PAY_PAGE = (Path(__file__).parent / "pay.html").read_text()
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
PAY_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com; "
           "frame-src https://api.razorpay.com https://checkout.razorpay.com; "
           "connect-src 'self' https://lumberjack.razorpay.com; img-src 'self' data: https:; "
           "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")


def public_plans() -> list[dict]:
    return [{"id": p.id, "name": p.name, "for": p.tenant_type, "features": list(p.features),
             "limits": p.limits, "prices": p.prices, "currency": p.currency} for p in PLANS.values()]


def make_handler(svc: BillingService, admin_token: str):
    if len(admin_token or "") < 32:
        raise ValueError("SN_ADMIN_TOKEN must be at least 32 characters")

    class Handler(BaseHTTPRequestHandler):
        server_version = "securenetes-billing"
        sys_version = ""

        # ----- plumbing -----
        def _send(self, status: int, body, ctype="application/json", extra=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _raw(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            if n < 0 or n > MAX_BODY:
                raise BillingError("request body too large", 413)
            return self.rfile.read(n)

        def _json(self) -> dict:
            try:
                body = json.loads(self._raw() or b"{}")
            except json.JSONDecodeError:
                raise BillingError("body must be JSON") from None
            if not isinstance(body, dict):
                raise BillingError("body must be a JSON object")
            return body

        def _bearer(self) -> str:
            h = self.headers.get("Authorization", "")
            return h[7:].strip() if h.startswith("Bearer ") else ""

        def _tenant(self) -> dict:
            return svc.tenant_by_key(self._bearer())

        def _admin(self) -> str:
            if not hmac.compare_digest(self._bearer().encode(), admin_token.encode()):
                raise BillingError("admin token required", 401)
            return "admin"

        def _run(self, fn):
            try:
                fn()
            except BillingError as e:
                self._send(e.status, {"error": str(e)})
            except (ValueError, KeyError, TypeError) as e:
                self._send(400, {"error": f"bad request: {e}"})
            except Exception as e:  # never leak internals to the caller
                print(f"billing: internal error on {self.path}: {e!r}", file=sys.stderr)
                self._send(500, {"error": "internal error"})

        # ----- routes -----
        def do_GET(self):  # noqa: N802
            self._run(self._get)

        def do_POST(self):  # noqa: N802
            self._run(self._post)

        def _get(self):
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                return self._send(200, {"ok": True})
            if path == "/v1/plans":
                return self._send(200, {"plans": public_plans()})
            if path == "/pay":
                return self._send(200, PAY_PAGE.encode(), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": PAY_CSP})
            if path == "/v1/me":
                return self._send(200, {"tenant": self._tenant()})
            if path == "/v1/license":
                t = self._tenant()
                token = svc.issue_license(t["id"])
                if not token:
                    raise BillingError("no active paid plan: pay at /pay to unlock", 402)
                return self._send(200, {"license": token, "plan": t["plan"]})
            raise BillingError("not found", 404)

        def _post(self):
            path = self.path.split("?", 1)[0]
            if path == "/v1/webhooks/razorpay":
                raw = self._raw()
                result = svc.handle_webhook(raw, self.headers.get("X-Razorpay-Signature", ""),
                                            self.headers.get("X-Razorpay-Event-Id", ""))
                return self._send(200, {"result": result})
            if path == "/v1/checkout":
                t, b = self._tenant(), self._json()
                return self._send(201, svc.start_checkout(t["id"], str(b.get("plan")), str(b.get("cycle", "monthly"))))
            if path == "/v1/checkout/confirm":
                t, b = self._tenant(), self._json()
                out = svc.confirm_checkout(t["id"], str(b.get("razorpay_order_id", "")),
                                           str(b.get("razorpay_payment_id", "")), str(b.get("razorpay_signature", "")))
                return self._send(200, out)
            if path == "/v1/admin/tenants":
                self._admin()
                b = self._json()
                tenant, key = svc.create_tenant(str(b.get("name", "")), str(b.get("email", "")),
                                                str(b.get("tenant_type", "")))
                return self._send(201, {"tenant": tenant, "api_key": key,
                                        "note": "give this API key to the customer now; it is not shown again"})
            if path == "/v1/admin/payments":
                by = self._admin()
                b = self._json()
                return self._send(200, svc.record_manual_payment(
                    str(b["tenant_id"]), str(b["plan"]), str(b.get("cycle", "monthly")), int(b["amount"]),
                    str(b.get("reference", "")), by))
            m = re.fullmatch(r"/v1/admin/tenants/(tn_[0-9a-f]{16})/(revoke|limits)", path)
            if m:
                by = self._admin()
                b = self._json()
                if m[2] == "revoke":
                    return self._send(200, svc.revoke(m[1], str(b.get("reason", "")), by))
                return self._send(200, svc.set_custom_limits(m[1], {str(k): v for k, v in b.items()}, by))
            raise BillingError("not found", 404)

        def log_message(self, fmt, *args):  # no request bodies or keys in logs
            print(f"billing: {self.command} {self.path.split('?', 1)[0]} {args[1] if len(args) > 1 else ''}",
                  file=sys.stderr)

    return Handler


def serve(svc: BillingService, admin_token: str, host: str = "127.0.0.1", port: int = 8080) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(svc, admin_token))
    print(f"Securenetes billing on http://{host}:{port} (put TLS in front)")
    httpd.serve_forever()
