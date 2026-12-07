"""Control plane API: webhook signatures, install binding, tenant isolation, reports."""
import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from securenetes_api.db import DB
from securenetes_api.main import Settings, create_app

WH, STATE, ADMIN = "w" * 40, "s" * 40, "a" * 40


class Clock:
    t = 1_800_000_000

    def __call__(self):
        return self.t


@pytest.fixture
def env():
    clock = Clock()
    app = create_app(Settings({"GITHUB_WEBHOOK_SECRET": WH, "SN_STATE_SECRET": STATE, "SN_ADMIN_TOKEN": ADMIN}),
                     DB(":memory:"), now=clock)
    c = TestClient(app)

    def tenant(name):
        r = c.post("/v1/admin/tenants", json={"name": name}, headers={"Authorization": f"Bearer {ADMIN}"})
        assert r.status_code == 201
        return {"Authorization": f"Bearer {r.json()['api_key']}"}

    seq = iter(range(10_000))

    def hook(event, body, sig=None, delivery=None):
        raw = json.dumps(body).encode()
        sig = sig or "sha256=" + hmac.new(WH.encode(), raw, hashlib.sha256).hexdigest()
        return c.post("/v1/github/webhook", content=raw, headers={
            "X-Hub-Signature-256": sig, "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery or f"d-{next(seq)}"})

    return c, clock, tenant, hook


def install(c, clock, tenant_headers, hook, inst=42, account="acme"):
    state = c.get("/v1/github/install-url", headers=tenant_headers).json()["url"].split("state=")[1]
    clock.t += 5
    hook("installation", {"action": "created", "installation": {"id": inst, "account": {"login": account}}})
    return c.post("/v1/github/setup", json={"installation_id": inst, "state": state.replace("%2F", "/")},
                  headers=tenant_headers)


def pr_event(inst=42, repo="acme/shop", sha="a" * 40, action="opened"):
    return {"action": action, "installation": {"id": inst}, "repository": {"full_name": repo},
            "pull_request": {"number": 7, "head": {"sha": sha}}}


def test_settings_refuse_weak_secrets():
    with pytest.raises(RuntimeError):
        Settings({"GITHUB_WEBHOOK_SECRET": "short", "SN_STATE_SECRET": STATE, "SN_ADMIN_TOKEN": ADMIN})


def test_webhook_rejects_bad_signature_and_dedupes(env):
    c, clock, tenant, hook = env
    assert hook("ping", {"zen": "x"}, sig="sha256=" + "0" * 64).status_code == 401
    assert hook("ping", {"zen": "x"}, delivery="same").json()["result"] == "ignored"
    assert hook("ping", {"zen": "x"}, delivery="same").json()["result"] == "duplicate"


def test_install_binding_and_pr_queues_job(env):
    c, clock, tenant, hook = env
    acme = tenant("Acme")
    assert install(c, clock, acme, hook).json()["bound"] is True
    assert hook("pull_request", pr_event()).json()["result"] == "queued"
    assert hook("pull_request", pr_event(action="closed")).json()["result"] == "ignored"
    repos = c.get("/v1/repos", headers=acme).json()["repos"]
    assert repos == [{"full_name": "acme/shop", "holes": None, "critical_high": None, "queued": 1}]


def test_events_from_unlinked_installations_are_ignored(env):
    c, clock, tenant, hook = env
    hook("installation", {"action": "created", "installation": {"id": 9, "account": {"login": "x"}}})
    assert "not linked" in hook("pull_request", pr_event(inst=9)).json()["result"]


def test_cannot_claim_someone_elses_installation(env):
    c, clock, tenant, hook = env
    acme, evil = tenant("Acme"), tenant("Evil")
    install(c, clock, acme, hook)
    state = c.get("/v1/github/install-url", headers=evil).json()["url"].split("state=")[1]
    r = c.post("/v1/github/setup", json={"installation_id": 42, "state": state}, headers=evil)
    assert r.status_code == 403


def test_state_is_bound_to_tenant_and_expires(env):
    c, clock, tenant, hook = env
    acme, evil = tenant("Acme"), tenant("Evil")
    state = c.get("/v1/github/install-url", headers=acme).json()["url"].split("state=")[1]
    clock.t += 5
    hook("installation", {"action": "created", "installation": {"id": 5, "account": {"login": "a"}}})
    assert c.post("/v1/github/setup", json={"installation_id": 5, "state": state}, headers=evil).status_code == 403
    clock.t += 4000
    assert c.post("/v1/github/setup", json={"installation_id": 5, "state": state}, headers=acme).status_code == 403


def test_reports_are_tenant_isolated(env):
    c, clock, tenant, hook = env
    acme, evil = tenant("Acme"), tenant("Evil")
    install(c, clock, acme, hook)
    hook("pull_request", pr_event())
    rep = {"repo": "acme/shop", "sha": "a" * 40, "total": 3, "critical_high": 1, "fixable": 2, "markdown": "## r"}
    assert c.post("/v1/reports", json=rep, headers=evil).status_code == 404
    assert c.post("/v1/reports", json=rep, headers=acme).status_code == 201
    assert c.get("/v1/repos/acme/shop/reports", headers=evil).status_code == 404
    got = c.get("/v1/repos/acme/shop/reports", headers=acme).json()["reports"]
    assert got[0]["total"] == 3
    assert c.get("/v1/repos", headers=acme).json()["repos"][0]["queued"] == 0


def test_uninstall_unlinks(env):
    c, clock, tenant, hook = env
    acme = tenant("Acme")
    install(c, clock, acme, hook)
    hook("installation", {"action": "deleted", "installation": {"id": 42, "account": {"login": "acme"}}})
    assert c.get("/v1/repos", headers=acme).json()["repos"] == []
    assert "not linked" in hook("pull_request", pr_event()).json()["result"]


def test_requires_auth(env):
    c, *_ = env
    assert c.get("/v1/repos").status_code == 401
    assert c.post("/v1/admin/tenants", json={"name": "x"}).status_code == 401
