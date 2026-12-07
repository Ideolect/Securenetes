# Securenetes

Kubernetes and CI/CD holes, found and closed for good. Every finding leads with its **solution**.

Attack → defence → heal in one loop: map the infra as a graph, find the attack paths, pick the fewest fixes
that cut them all (choke points), verify each fix, and lock it so the hole never comes back.

## Repository layout

| Folder | What it is | Run |
|---|---|---|
| [`engine/`](engine/) | The core: 41 Kubernetes rules (all OWASP K8s Top 10, incl. databases), 10 CI/CD rules (9/10 OWASP CI/CD Top 10), dependency scan (npm, composer, pip via OSV), attack graph to company data, choke points, ATT&CK intel (133 red-team tools), knowledge index, mirror dual gate, licences, billing server | `pip install ./engine` then `securenetes --help` |
| [`action/`](action/) | GitHub Action: scans each PR, comments the fix first, fails on high/critical or a locked regression, can open a fix PR | `uses: mzpworkspace/securenetes/action@main` |
| [`api/`](api/) | Control plane (FastAPI): GitHub App webhooks, install binding, scan jobs, reports, tenants | `uvicorn --factory securenetes_api.main:create_app` |
| [`web/`](web/) | Dashboard (Next.js): repos, reports, connect GitHub, plans | `npm install && npm run dev` |
| [`deploy/`](deploy/) | Admission gate for a cluster | `kubectl apply -f deploy/` |

## Use it in a repo today

```yaml
# .github/workflows/securenetes.yml in the customer's repo
name: securenetes
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262   # v4
      - uses: mzpworkspace/securenetes/action@main
        with:
          k8s-path: k8s
          cicd-path: .github
          deps-path: .
          license: ${{ secrets.SECURENETES_LICENSE }}
```

The code never leaves the customer's CI: the runner sends only findings to the API.

## Tests

```bash
cd engine && pytest -q     # rules, graph, choke points, intel, billing, CI/CD, report
cd action && pytest -q     # PR comment, action.yml safety
cd api && pytest -q        # webhook signatures, install binding, tenant isolation
cd web && npm run build    # dashboard builds
```

## Licence

Proprietary, all rights reserved. See [LICENSE](LICENSE). Contributors sign the [CLA](CLA.md).
"Kubernetes" is a registered trademark of The Linux Foundation. Securenetes is not affiliated with or endorsed by
The Linux Foundation or the CNCF.
