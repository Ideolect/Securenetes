"""Securenetes control plane API (FastAPI).

GitHub App flow
  1. Dashboard asks GET /v1/github/install-url  -> GitHub install link with a signed `state` for this tenant.
  2. Customer installs the app; GitHub sends a signed `installation` webhook (stored, unclaimed).
  3. GitHub redirects to the dashboard with installation_id + state; dashboard calls POST /v1/github/setup.
     The installation is bound to the tenant only if: the state signature is valid and fresh, the signed
     webhook for that installation already arrived, and nobody claimed it before.
  4. Every push / pull_request webhook (signature checked, delivery id de-duplicated) queues a scan job.
  5. The runner (customer CI action or hosted worker) posts its report to POST /v1/reports.

Auth
  - GitHub -> API: HMAC-SHA256 of the raw body with the webhook secret (X-Hub-Signature-256).
  - Dashboard / runner -> API: Bearer tenant key (stored hashed).
  - Admin: Bearer admin token (creates tenants).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from .db import DB

STATE_TTL = 3600
MAX_BODY = 5 * 1024 * 1024


class Settings:
    def __init__(self, env=os.environ):
        self.webhook_secret = env.get("GITHUB_WEBHOOK_SECRET", "")
        self.state_secret = env.get("SN_STATE_SECRET", "")
        self.admin_token = env.get("SN_ADMIN_TOKEN", "")
        self.app_slug = env.get("GITHUB_APP_SLUG", "securenetes")
        self.db_path = env.get("SN_API_DB", "securenetes-api.db")
        for name in ("webhook_secret", "state_secret", "admin_token"):
            if len(getattr(self, name)) < 32:
                raise RuntimeError(f"{name.upper()} must be set to 32+ random characters")


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _sign(secret: str, msg: str) -> str:
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


class TenantIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class SetupIn(BaseModel):
    installation_id: int
    state: str = Field(max_length=500)


class ReportIn(BaseModel):
    repo: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    sha: str = Field(pattern=r"^[0-9a-f]{7,40}$")
    total: int = Field(ge=0)
    critical_high: int = Field(ge=0)
    fixable: int = Field(ge=0)
    markdown: str = Field(max_length=200_000)


def create_app(settings: Settings | None = None, db: DB | None = None, now=time.time) -> FastAPI:
    s = settings or Settings()
    store = db or DB(s.db_path)
    app = FastAPI(title="Securenetes API", version="0.1.0", docs_url=None, redoc_url=None)

    # ---------- auth helpers ----------

    def bearer(authorization: str = Header(default="")) -> str:
        return authorization[7:].strip() if authorization.startswith("Bearer ") else ""

    def tenant(token: str = Depends(bearer)) -> dict:
        t = store.one("SELECT id, name FROM tenants WHERE key_hash=?", _hash(token)) if token else None
        if not t:
            raise HTTPException(401, "invalid tenant key")
        return t

    def admin(token: str = Depends(bearer)) -> None:
        if not hmac.compare_digest(token.encode(), s.admin_token.encode()):
            raise HTTPException(401, "admin token required")

    # ---------- basics ----------

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/v1/admin/tenants", status_code=201, dependencies=[Depends(admin)])
    def create_tenant(body: TenantIn):
        key = "snk_" + secrets.token_urlsafe(32)
        tid = "tn_" + uuid.uuid4().hex[:16]
        with store.tx() as c:
            c.execute("INSERT INTO tenants VALUES (?,?,?,?)", (tid, body.name, _hash(key), int(now())))
        return {"tenant_id": tid, "api_key": key, "note": "shown once; store it now"}

    # ---------- GitHub App ----------

    @app.get("/v1/github/install-url")
    def install_url(t: dict = Depends(tenant)):
        ts = str(int(now()))
        state = f"{t['id']}.{ts}.{_sign(s.state_secret, t['id'] + '.' + ts)}"
        return {"url": f"https://github.com/apps/{s.app_slug}/installations/new?{urlencode({'state': state})}"}

    @app.post("/v1/github/setup")
    def setup(body: SetupIn, t: dict = Depends(tenant)):
        try:
            tid, ts, sig = body.state.split(".")
        except ValueError:
            raise HTTPException(400, "bad state") from None
        if tid != t["id"] or not hmac.compare_digest(sig, _sign(s.state_secret, f"{tid}.{ts}")):
            raise HTTPException(403, "state does not belong to you")
        if not ts.isdigit() or now() - int(ts) > STATE_TTL:
            raise HTTPException(403, "state expired: start the install again")
        with store.tx() as c:
            inst = c.execute("SELECT * FROM installations WHERE id=? AND deleted=0", (body.installation_id,)).fetchone()
            if not inst:
                raise HTTPException(409, "GitHub has not confirmed this installation yet; retry in a few seconds")
            if inst["tenant_id"] and inst["tenant_id"] != t["id"]:
                raise HTTPException(403, "installation already belongs to another account")
            if int(inst["created_at"]) < int(ts) - 60:
                raise HTTPException(403, "installation is older than this install attempt")
            c.execute("UPDATE installations SET tenant_id=? WHERE id=?", (t["id"], body.installation_id))
        return {"installation_id": body.installation_id, "account": inst["account"], "bound": True}

    @app.post("/v1/github/webhook", status_code=202)
    async def webhook(request: Request, x_hub_signature_256: str = Header(default=""),
                      x_github_event: str = Header(default=""), x_github_delivery: str = Header(default="")):
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "payload too large")
        expected = "sha256=" + hmac.new(s.webhook_secret.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, x_hub_signature_256):
            raise HTTPException(401, "bad signature")
        if not x_github_delivery:
            raise HTTPException(400, "missing delivery id")
        with store.tx() as c:
            if c.execute("SELECT 1 FROM deliveries WHERE id=?", (x_github_delivery,)).fetchone():
                return {"result": "duplicate"}
            c.execute("INSERT INTO deliveries VALUES (?,?)", (x_github_delivery, int(now())))
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            raise HTTPException(400, "body is not JSON") from None
        return {"result": _handle(x_github_event, ev)}

    def _handle(event: str, ev: dict) -> str:
        inst = (ev.get("installation") or {}).get("id")
        if event == "installation":
            account = ((ev.get("installation") or {}).get("account") or {}).get("login", "")
            with store.tx() as c:
                if ev.get("action") == "created":
                    c.execute("INSERT OR IGNORE INTO installations (id, account, created_at) VALUES (?,?,?)",
                              (inst, account, int(now())))
                elif ev.get("action") == "deleted":
                    c.execute("UPDATE installations SET deleted=1, tenant_id=NULL WHERE id=?", (inst,))
            return f"installation {ev.get('action')}"
        if event not in ("push", "pull_request"):
            return "ignored"
        if not store.one("SELECT 1 AS x FROM installations WHERE id=? AND deleted=0 AND tenant_id IS NOT NULL", inst):
            return "ignored: installation not linked to a paying account"
        repo = (ev.get("repository") or {}).get("full_name")
        if event == "pull_request":
            if ev.get("action") not in ("opened", "synchronize", "reopened"):
                return "ignored"
            pr = ev["pull_request"]
            sha, number = pr["head"]["sha"], pr["number"]
        else:
            sha, number = ev.get("after"), None
            if not sha or set(sha) == {"0"}:
                return "ignored: branch deleted"
        with store.tx() as c:
            c.execute("INSERT OR IGNORE INTO repos (installation_id, full_name) VALUES (?,?)", (inst, repo))
            rid = c.execute("SELECT id FROM repos WHERE installation_id=? AND full_name=?", (inst, repo)).fetchone()[0]
            c.execute("INSERT OR IGNORE INTO jobs (repo_id, sha, pr, event, created_at) VALUES (?,?,?,?,?)",
                      (rid, sha, number, event, int(now())))
        return "queued"

    # ---------- dashboard / runner ----------

    def _owned_repo(t: dict, full_name: str) -> dict:
        r = store.one("SELECT r.* FROM repos r JOIN installations i ON i.id=r.installation_id "
                      "WHERE r.full_name=? AND i.tenant_id=? AND i.deleted=0", full_name, t["id"])
        if not r:
            raise HTTPException(404, "repo not found")   # same answer for "not yours": no probing
        return r

    @app.get("/v1/repos")
    def repos(t: dict = Depends(tenant)):
        return {"repos": store.all(
            "SELECT r.full_name, (SELECT total FROM reports WHERE repo_id=r.id ORDER BY id DESC LIMIT 1) AS holes, "
            "(SELECT critical_high FROM reports WHERE repo_id=r.id ORDER BY id DESC LIMIT 1) AS critical_high, "
            "(SELECT COUNT(*) FROM jobs WHERE repo_id=r.id AND status='queued') AS queued "
            "FROM repos r JOIN installations i ON i.id=r.installation_id WHERE i.tenant_id=? AND i.deleted=0 "
            "ORDER BY r.full_name", t["id"])}

    @app.post("/v1/reports", status_code=201)
    def post_report(body: ReportIn, t: dict = Depends(tenant)):
        r = _owned_repo(t, body.repo)
        with store.tx() as c:
            c.execute("INSERT INTO reports (repo_id, sha, total, critical_high, fixable, body, created_at) "
                      "VALUES (?,?,?,?,?,?,?)", (r["id"], body.sha, body.total, body.critical_high, body.fixable,
                                                 body.markdown, int(now())))
            c.execute("UPDATE jobs SET status='done' WHERE repo_id=? AND sha=?", (r["id"], body.sha))
        return {"stored": True}

    @app.get("/v1/repos/{owner}/{name}/reports")
    def list_reports(owner: str, name: str, t: dict = Depends(tenant)):
        r = _owned_repo(t, f"{owner}/{name}")
        return {"reports": store.all("SELECT sha, total, critical_high, fixable, created_at, body FROM reports "
                                     "WHERE repo_id=? ORDER BY id DESC LIMIT 50", r["id"])}

    return app
