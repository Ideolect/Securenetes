"""Admission gate: a ValidatingAdmissionWebhook server.

Kubernetes sends every create/update here before it is stored. We run the
rules on that one object and deny it when it has a finding at or above the
block level, or any finding of a locked rule.

Kubernetes only calls webhooks over HTTPS. Pass --cert/--key (for example
from cert-manager); plain HTTP is for local testing only.
"""
from __future__ import annotations

import json
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer

from .rules import RULES_BY_ID, SEVERITY_ORDER, scan

MAX_BODY = 3 * 1024 * 1024  # Kubernetes objects are capped near 1.5 MiB; leave headroom


def review(admission_review: dict, block_level: str = "high", locked: set[str] | None = None) -> dict:
    req = admission_review.get("request") or {}
    obj = req.get("object") or {}
    findings = scan([obj]) if obj else []
    locked = locked or set()
    # Cluster-scoped rules (e.g. SN015) need other objects; one object alone can't prove them, so warn only.
    judgeable = [f for f in findings if RULES_BY_ID[f.rule_id].scope == "object"]
    blocking = [f for f in judgeable
                if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[block_level] or f.rule_id in locked]
    response = {"uid": req.get("uid", ""), "allowed": not blocking}
    if blocking:
        msg = "; ".join(f"{f.rule_id} {f.detail}" for f in blocking[:5])
        response["status"] = {"code": 403, "message": f"Securenetes blocked this change: {msg}"}
    elif findings:
        response["warnings"] = [f"{f.rule_id} {f.detail}"[:250] for f in findings[:5]]
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": response}


LICENSE_LAPSED = "Securenetes licence expired: this change was NOT checked. Renew to turn the gate back on."


def lapsed(admission_review: dict) -> dict:
    uid = (admission_review.get("request") or {}).get("uid", "")
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
            "response": {"uid": uid, "allowed": True, "warnings": [LICENSE_LAPSED]}}


def serve(port: int = 8443, cert: str | None = None, key: str | None = None,
          block_level: str = "high", locked: set[str] | None = None, entitlement=None) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length", 0))
                if length < 0 or length > MAX_BODY:
                    raise ValueError(f"request body must be 0..{MAX_BODY} bytes")
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("AdmissionReview must be a JSON object")
                if entitlement is not None and not entitlement.still_valid():
                    out = json.dumps(lapsed(body)).encode()
                else:
                    out = json.dumps(review(body, block_level, locked)).encode()
                self.send_response(200)
            except (ValueError, KeyError) as exc:
                out = json.dumps({"error": str(exc)}).encode()
                self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self):  # noqa: N802  health check
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    httpd = HTTPServer(("0.0.0.0", port), Handler)
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"Securenetes admission gate on :{port} ({'https' if cert else 'http, testing only'})")
    httpd.serve_forever()
