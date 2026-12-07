import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from securenetes.billing.providers import Razorpay
from securenetes.billing.server import make_handler
from securenetes.billing.service import GRACE, BillingError, BillingService
from securenetes.billing.store import Store
from securenetes.cli import main
from securenetes.license import LicenseError, Signer, generate_keypair, load_entitlement, verify
from securenetes.plans import get_plan
from securenetes.webhook import LICENSE_LAPSED, lapsed

from conftest import KID
from test_securenetes import VULN

KEY_SECRET, WH_SECRET, ADMIN = "rzp_secret", "wh_secret", "a" * 40
DAY = 86400


class FakeRazorpay(Razorpay):
    """Real signature checks; the network calls are replaced by an in-memory Razorpay."""

    def __init__(self):
        super().__init__("rzp_test_key", KEY_SECRET, WH_SECRET)
        self.orders, self.payments, self.n = {}, {}, 0

    def create_order(self, amount, currency, receipt, notes):
        self.n += 1
        oid = f"order_{self.n}"
        self.orders[oid] = {"amount": amount, "currency": currency}
        return oid

    def fetch_payment(self, payment_id):
        return self.payments[payment_id]

    # test helpers
    def pay(self, order_id, amount=None, status="captured"):
        pid = f"pay_{len(self.payments) + 1}"
        o = self.orders[order_id]
        self.payments[pid] = {"id": pid, "order_id": order_id, "amount": amount or o["amount"],
                              "currency": o["currency"], "status": status}
        sig = hmac.new(KEY_SECRET.encode(), f"{order_id}|{pid}".encode(), hashlib.sha256).hexdigest()
        return pid, sig

    def webhook(self, event, payment_id):
        body = json.dumps({"event": event, "payload": {"payment": {"entity": self.payments[payment_id]}}}).encode()
        return body, hmac.new(WH_SECRET.encode(), body, hashlib.sha256).hexdigest()


class Clock:
    def __init__(self):
        self.t = 1_800_000_000

    def __call__(self):
        return self.t


@pytest.fixture
def env(tmp_path, signer):
    clock, rzp = Clock(), FakeRazorpay()
    svc = BillingService(Store(tmp_path / "b.db"), signer, rzp, now=clock)
    tenant, key = svc.create_tenant("Acme Infra", "ops@acme.example", "infra business")
    return svc, rzp, clock, tenant, key


# ---------- licence ----------

def test_licence_unlocks_plan_features(signer):
    tok = signer.issue(tenant_id="t", tenant_name="T", plan_id="startup", expires_at=int(time.time()) + 60)
    e = load_entitlement(tok)
    assert e.plan == "startup" and e.allows("fix") and not e.allows("gate")


def test_edited_licence_is_rejected(signer):
    tok = signer.issue(tenant_id="t", tenant_name="T", plan_id="startup", expires_at=int(time.time()) + 60)
    head, payload, sig = tok.split(".")
    import base64
    p = json.loads(base64.urlsafe_b64decode(payload + "=="))
    p["plan"], p["features"] = "infra", ["gate"]
    forged = ".".join([head, base64.urlsafe_b64encode(json.dumps(p).encode()).rstrip(b"=").decode(), sig])
    with pytest.raises(LicenseError, match="signature"):
        verify(forged)
    assert load_entitlement(forged).plan == "free"


def test_licence_signed_by_unknown_key_is_rejected():
    rogue = Signer(generate_keypair()[0], KID)   # right key id, wrong key
    tok = rogue.issue(tenant_id="t", tenant_name="T", plan_id="infra", expires_at=int(time.time()) + 60)
    with pytest.raises(LicenseError):
        verify(tok)


def test_expired_licence_falls_back_to_free(signer):
    tok = signer.issue(tenant_id="t", tenant_name="T", plan_id="infra", expires_at=int(time.time()) - 1)
    e = load_entitlement(tok)
    assert e.plan == "free" and "expired" in e.problem


def test_free_plan_gets_solution_and_exit_4(capsys):
    assert main(["fix", str(VULN), "-o", "/tmp/x"]) == 4
    err = capsys.readouterr().err
    assert err.startswith("SOLUTION: upgrade to Startup")


def test_plan_limit_on_resources(signer, tmp_path, capsys):
    tok = signer.issue(tenant_id="t", tenant_name="T", plan_id="startup", expires_at=int(time.time()) + 60,
                       limits={"max_resources": 2})
    assert main(["--license", tok, "scan", str(VULN)]) == 4
    assert "over the startup limit of 2" in capsys.readouterr().err


def test_startup_cannot_run_gate(signer):
    tok = signer.issue(tenant_id="t", tenant_name="T", plan_id="startup", expires_at=int(time.time()) + 60)
    assert main(["--license", tok, "gate", "--port", "0"]) == 4


def test_gate_fails_open_when_licence_lapses():
    out = lapsed({"request": {"uid": "u1"}})
    assert out["response"] == {"uid": "u1", "allowed": True, "warnings": [LICENSE_LAPSED]}


def test_license_activate_and_status(signer, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("securenetes.license.DEFAULT_PATH", tmp_path / "lic")
    tok = signer.issue(tenant_id="t", tenant_name="Acme", plan_id="business", expires_at=int(time.time()) + 60)
    assert main(["license", "activate", tok]) == 0
    assert (tmp_path / "lic").stat().st_mode & 0o077 == 0
    assert load_entitlement().plan == "business"
    assert main(["license", "activate", tok[:-4] + "AAAA"]) == 4


# ---------- payment -> unlock ----------

def test_checkout_unlocks_tenant(env):
    svc, rzp, clock, t, _ = env
    o = svc.start_checkout(t["id"], "startup", "monthly")
    assert o["amount"] == get_plan("startup").price("monthly")
    pid, sig = rzp.pay(o["provider_order_id"])
    res = svc.confirm_checkout(t["id"], o["provider_order_id"], pid, sig)
    assert res["activated"] and res["tenant"]["plan"] == "startup"
    assert res["tenant"]["period_end"] == clock.t + 30 * DAY
    lic = verify(res["license"], now=clock.t)
    assert lic["tenant"] == t["id"] and "fix" in lic["features"] and "gate" not in lic["features"]


def test_bad_signature_is_rejected(env):
    svc, rzp, _, t, _ = env
    o = svc.start_checkout(t["id"], "business", "monthly")
    pid, _sig = rzp.pay(o["provider_order_id"])
    with pytest.raises(BillingError, match="signature"):
        svc.confirm_checkout(t["id"], o["provider_order_id"], pid, "0" * 64)
    assert svc.tenant(t["id"])["plan"] == "free"


def test_underpaid_or_uncaptured_payment_is_rejected(env):
    svc, rzp, _, t, _ = env
    o = svc.start_checkout(t["id"], "infra", "monthly")
    pid, sig = rzp.pay(o["provider_order_id"], amount=100)
    with pytest.raises(BillingError, match="amount"):
        svc.confirm_checkout(t["id"], o["provider_order_id"], pid, sig)
    pid, sig = rzp.pay(o["provider_order_id"], status="authorized")
    with pytest.raises(BillingError, match="not captured"):
        svc.confirm_checkout(t["id"], o["provider_order_id"], pid, sig)
    assert svc.tenant(t["id"])["plan"] == "free"


def test_cannot_confirm_another_tenants_order(env):
    svc, rzp, _, victim, _ = env
    attacker, _ = svc.create_tenant("Evil", "e@evil.example")
    o = svc.start_checkout(victim["id"], "infra", "monthly")
    pid, sig = rzp.pay(o["provider_order_id"])
    with pytest.raises(BillingError, match="not found"):
        svc.confirm_checkout(attacker["id"], o["provider_order_id"], pid, sig)
    assert svc.tenant(attacker["id"])["plan"] == "free"


def test_payment_replayed_on_another_order_does_not_unlock(env):
    svc, rzp, _, t, _ = env
    o1 = svc.start_checkout(t["id"], "startup", "monthly")
    pid, sig = rzp.pay(o1["provider_order_id"])
    svc.confirm_checkout(t["id"], o1["provider_order_id"], pid, sig)
    o2 = svc.start_checkout(t["id"], "infra", "yearly")
    with pytest.raises(BillingError):   # signature is bound to order 1
        svc.confirm_checkout(t["id"], o2["provider_order_id"], pid, sig)
    assert svc.tenant(t["id"])["plan"] == "startup"


def test_checkout_and_webhook_activate_once(env):
    svc, rzp, clock, t, _ = env
    o = svc.start_checkout(t["id"], "business", "monthly")
    pid, sig = rzp.pay(o["provider_order_id"])
    svc.confirm_checkout(t["id"], o["provider_order_id"], pid, sig)
    end = svc.tenant(t["id"])["period_end"]
    body, wsig = rzp.webhook("payment.captured", pid)
    assert svc.handle_webhook(body, wsig, "evt_1") == "activated"
    assert svc.confirm_checkout(t["id"], o["provider_order_id"], pid, sig)["activated"] is False
    assert svc.tenant(t["id"])["period_end"] == end      # not extended twice
    assert svc.handle_webhook(body, wsig, "evt_1") == "duplicate"


def test_webhook_alone_unlocks_when_browser_closed(env):
    svc, rzp, _, t, _ = env
    o = svc.start_checkout(t["id"], "infra", "yearly")
    pid, _ = rzp.pay(o["provider_order_id"])
    body, wsig = rzp.webhook("payment.captured", pid)
    assert svc.handle_webhook(body, wsig, "evt_9") == "activated"
    assert svc.tenant(t["id"])["plan"] == "infra" and svc.issue_license(t["id"])


def test_webhook_with_bad_signature_is_refused(env):
    svc, rzp, _, t, _ = env
    o = svc.start_checkout(t["id"], "infra", "monthly")
    pid, _ = rzp.pay(o["provider_order_id"])
    body, _ = rzp.webhook("payment.captured", pid)
    with pytest.raises(BillingError) as e:
        svc.handle_webhook(body, "f" * 64, "evt_x")
    assert e.value.status == 401 and svc.tenant(t["id"])["plan"] == "free"


def test_refund_revokes_and_stops_new_licences(env):
    svc, rzp, _, t, _ = env
    o = svc.start_checkout(t["id"], "business", "monthly")
    pid, sig = rzp.pay(o["provider_order_id"])
    svc.confirm_checkout(t["id"], o["provider_order_id"], pid, sig)
    body = json.dumps({"event": "refund.processed",
                       "payload": {"refund": {"entity": {"payment_id": pid, "amount": 1, "currency": "INR"}}}}).encode()
    wsig = hmac.new(WH_SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert svc.handle_webhook(body, wsig, "evt_r") == "revoked"
    assert svc.tenant(t["id"])["plan"] == "free" and svc.issue_license(t["id"]) is None


def test_renewal_stacks_and_licence_is_short_lived(env):
    svc, _, clock, t, _ = env
    price = get_plan("startup").price("yearly")
    svc.record_manual_payment(t["id"], "startup", "yearly", price, "UTR000111", "admin")
    svc.record_manual_payment(t["id"], "startup", "yearly", price, "UTR000222", "admin")
    assert svc.tenant(t["id"])["period_end"] == clock.t + 730 * DAY
    lic = verify(svc.issue_license(t["id"]), now=clock.t)
    assert lic["exp"] == clock.t + 35 * DAY      # refresh with `license pull`
    clock.t += 731 * DAY + GRACE
    assert svc.issue_license(t["id"]) is None


def test_manual_payment_checks_amount_and_reference(env):
    svc, _, _, t, _ = env
    with pytest.raises(BillingError, match="does not match"):
        svc.record_manual_payment(t["id"], "infra", "monthly", 100, "UTR123456", "admin")
    price = get_plan("startup").price("monthly")
    svc.record_manual_payment(t["id"], "startup", "monthly", price, "utr123456", "admin")
    with pytest.raises(BillingError, match="already used"):
        svc.record_manual_payment(t["id"], "startup", "monthly", price, "UTR123456", "admin")


def test_custom_limits_go_into_licence(env):
    svc, _, clock, t, _ = env
    svc.record_manual_payment(t["id"], "infra", "monthly", get_plan("infra").price("monthly"), "UTR999999", "a")
    svc.set_custom_limits(t["id"], {"max_clusters": 40}, "admin")
    assert verify(svc.issue_license(t["id"]), now=clock.t)["limits"]["max_clusters"] == 40


# ---------- HTTP API ----------

def test_http_api_end_to_end(env):
    svc, rzp, clock, _, _ = env
    clock.t = int(time.time())
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc, ADMIN))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(method, path, body=None, token=None, headers=None):
        req = urllib.request.Request(base + path, method=method,
                                     data=json.dumps(body).encode() if isinstance(body, dict) else body,
                                     headers={**({"Authorization": f"Bearer {token}"} if token else {}),
                                              **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    try:
        assert call("POST", "/v1/admin/tenants", {"name": "X", "email": "x@x.io"}, token="wrong")[0] == 401
        st, out = call("POST", "/v1/admin/tenants", {"name": "Beta", "email": "b@beta.io"}, token=ADMIN)
        assert st == 201
        key = out["api_key"]
        assert call("GET", "/v1/license", token=key)[0] == 402           # not paid yet
        assert call("GET", "/v1/license", token="snk_nope")[0] == 401
        st, o = call("POST", "/v1/checkout", {"plan": "business", "cycle": "monthly", "amount": 1}, token=key)
        assert st == 201 and o["amount"] == get_plan("business").price("monthly")   # client amount ignored
        pid, sig = rzp.pay(o["provider_order_id"])
        st, res = call("POST", "/v1/checkout/confirm", {"razorpay_order_id": o["provider_order_id"],
                                                        "razorpay_payment_id": pid, "razorpay_signature": sig},
                       token=key)
        assert st == 200 and res["tenant"]["plan"] == "business"
        st, lic = call("GET", "/v1/license", token=key)
        assert st == 200 and verify(lic["license"])["plan"] == "business"
        assert call("POST", "/v1/webhooks/razorpay", b"{}", headers={"X-Razorpay-Signature": "x"})[0] == 401
        assert call("GET", "/v1/plans")[0] == 200
    finally:
        httpd.shutdown()
