# Securenetes API (control plane)

FastAPI service behind the dashboard and the GitHub App.

```bash
pip install -r requirements.txt
export GITHUB_WEBHOOK_SECRET=... SN_STATE_SECRET=... SN_ADMIN_TOKEN=...   # 32+ random characters each
uvicorn --factory securenetes_api.main:create_app --port 8000
```

| Endpoint | Who | What |
|---|---|---|
| `POST /v1/github/webhook` | GitHub | Signed (`X-Hub-Signature-256`), de-duplicated by delivery id; installs and PR/push events queue scan jobs |
| `GET /v1/github/install-url` | dashboard | Install link with a signed, 1-hour `state` for this tenant |
| `POST /v1/github/setup` | dashboard | Binds an installation once: valid fresh state + signed install webhook + not claimed before |
| `GET /v1/repos` | dashboard | Repos with latest holes and queued scans |
| `POST /v1/reports` | runner | Store a scan report for a repo the tenant owns |
| `GET /v1/repos/{owner}/{name}/reports` | dashboard | Report history |
| `POST /v1/admin/tenants` | admin | Create a tenant; the API key is shown once and stored hashed |

Storage is SQLite for development (`SN_API_DB`); the SQL is plain enough to move to Postgres.

Next: GitHub OAuth sign-in (replace API-key sign-in and also prove the user can see the installation),
hosted worker that pulls queued jobs, billing (engine/securenetes/billing) merged into this service.
