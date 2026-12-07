"""securenetes-billing: the vendor-side tool (your server, not the customer's).

  securenetes-billing keygen                       new licence signing key pair
  securenetes-billing serve [--host --port]        billing API + /pay page
  securenetes-billing tenant-create NAME EMAIL [--type T]
  securenetes-billing record-payment TENANT PLAN CYCLE AMOUNT_PAISE REFERENCE
  securenetes-billing revoke TENANT --reason R
  securenetes-billing license TENANT               print a fresh licence

Configuration (environment):
  SN_DB                  SQLite file (default securenetes-billing.db)
  SN_SIGNING_KEY         base64 Ed25519 private key from keygen   (secret)
  SN_SIGNING_KID         key id that matches securenetes/keys.py
  SN_ADMIN_TOKEN         admin API token, 32+ chars               (secret)
  RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET   (secrets; optional,
                         without them only manual payments work)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from ..license import Signer, generate_keypair
from .providers import Razorpay
from .service import BillingError, BillingService
from .store import Store


def _need(name: str) -> str:
    v = os.environ.get(name, "")
    if not v:
        sys.exit(f"SOLUTION: set {name} (see `securenetes-billing --help`).\n    problem:  {name} is missing.")
    return v


def build_service() -> BillingService:
    signer = Signer(_need("SN_SIGNING_KEY"), _need("SN_SIGNING_KID"))
    provider = None
    if os.environ.get("RAZORPAY_KEY_ID"):
        provider = Razorpay(os.environ["RAZORPAY_KEY_ID"], _need("RAZORPAY_KEY_SECRET"),
                            _need("RAZORPAY_WEBHOOK_SECRET"))
    return BillingService(Store(os.environ.get("SN_DB", "securenetes-billing.db")), signer, provider)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="securenetes-billing", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s = sub.add_parser("tenant-create")
    s.add_argument("name")
    s.add_argument("email")
    s.add_argument("--type", default="", help="e.g. small business, infra business")
    s = sub.add_parser("record-payment", help="bank transfer / UPI received directly")
    for a in ("tenant", "plan", "cycle"):
        s.add_argument(a)
    s.add_argument("amount", type=int, help="in paise, must equal the plan price")
    s.add_argument("reference", help="bank UTR / UPI reference, usable once")
    s = sub.add_parser("revoke")
    s.add_argument("tenant")
    s.add_argument("--reason", required=True)
    s = sub.add_parser("license")
    s.add_argument("tenant")
    a = p.parse_args(argv)

    if a.cmd == "keygen":
        priv, pub = generate_keypair()
        kid = time.strftime("sn-%Y-%m")
        print("# 1. Server secret (keep out of git, put in your secret manager):")
        print(f"SN_SIGNING_KID={kid}\nSN_SIGNING_KEY={priv}\n")
        print("# 2. Paste into securenetes/keys.py PUBLIC_KEYS and ship a new build:")
        print(f'    "{kid}": "{pub}",')
        return 0

    svc = build_service()
    try:
        if a.cmd == "serve":
            from .server import serve
            serve(svc, _need("SN_ADMIN_TOKEN"), a.host, a.port)
        elif a.cmd == "tenant-create":
            t, key = svc.create_tenant(a.name, a.email, a.type)
            print(json.dumps({"tenant": t, "api_key": key}, indent=2))
            print("Give the API key to the customer now; it is not stored and cannot be shown again.",
                  file=sys.stderr)
        elif a.cmd == "record-payment":
            out = svc.record_manual_payment(a.tenant, a.plan, a.cycle, a.amount, a.reference,
                                            os.environ.get("USER", "cli"))
            print(json.dumps(out, indent=2))
        elif a.cmd == "revoke":
            print(json.dumps(svc.revoke(a.tenant, a.reason, os.environ.get("USER", "cli")), indent=2))
        elif a.cmd == "license":
            token = svc.issue_license(a.tenant)
            if not token:
                raise BillingError("tenant has no active paid plan")
            print(token)
    except (BillingError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
