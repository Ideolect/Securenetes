# Securenetes architecture

One product. Each language does the job it is best at, and every part talks through one versioned
contract. No logic is written twice.

```
            customer infra                                   Securenetes cloud / self-hosted
 ┌─────────────────────────────────────┐        ┌──────────────────────────────────────────────┐
 │ DATA PLANE  (Go, single binary)     │        │ BRAIN  (Python)                              │
 │  scan    rules SN001-SN042, CI/CD,  │ JSON   │  attack graph, choke points                  │
 │          deps, IaC  ──────────────────────▶ │  intel: ATT&CK, 133+ tools, catalog packs    │
 │  gate    admission webhook          │ schemas│  heal plans, respond plans, knowledge, AI    │
 │  agent   collectors (K8s, AD, cloud)│        │  reports, mirror/prove orchestration         │
 │  enforce respond: quarantine, WAF,  │ ◀────────  policies to apply (HealPlan)              │
 │          KubeArmor/Tetragon apply   │        ├──────────────────────────────────────────────┤
 └─────────────────────────────────────┘        │ CONTROL PLANE  (Python API today)            │
                                                │  tenants, licences, billing, GitHub app      │
 CI (GitHub/GitLab Action) runs the Go binary   ├──────────────────────────────────────────────┤
 and posts the brain's report                   │ FRONTEND  (Next.js / TypeScript)  web/       │
                                                └──────────────────────────────────────────────┘
```

## Rules of the house

1. **Contract first.** `schemas/` holds the JSON Schemas (Finding, ScanResult, ...). Go and Python both
   read and write exactly these shapes; a change to a shape is a schema version bump.
2. **Rules live in Go only.** The data plane is the only place a rule is implemented. The brain reads the
   data plane's ScanResult; it never re-implements a rule.
3. **Migration, not duplication.** The Python rule code (`engine/securenetes/rules*.py`) is the reference the
   Go port was checked against (`go/parity.py`, byte-identical on real-world manifests). Next step: the
   Python brain calls the Go binary for findings (fallback to the Python rules only when the binary is
   absent), then the Python rule code is retired. Until then CI keeps both identical.
4. **Python stays the brain.** Graph analysis, intel, knowledge, AI features and orchestration remain in
   Python, where the ecosystem is strongest.
5. **Everything that runs in the customer's infra is Go**: small, static, no interpreter, signed.
6. **One version, one release.** The Go binary, Python brain, API and web ship together with one version,
   an SBOM and signatures.

## Where things are

| Layer | Folder | Language |
|---|---|---|
| Data plane | `go/` | Go |
| Brain + current CLI | `engine/` | Python |
| Control plane API | `api/` | Python (FastAPI) |
| CI integration | `action/` | composite Action + Python helper |
| Frontend | `web/` | Next.js |
| Contracts | `schemas/` | JSON Schema |
