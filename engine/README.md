# Securenetes

Kubernetes holes, found and closed for good. Every finding leads with its **solution**.

Securenetes runs the Cyber Intelligence loop on every change ("switch"):

1. **Map** – turn manifests (later: the live cluster) into a graph of workloads, services, service accounts, roles and secrets.
2. **Visualize** – an HTML attack graph; red edges are real attack paths.
3. **Probe** – 41 deterministic rules covering all of the OWASP Kubernetes Top 10, plus attack paths from the internet to secrets, the node, or cluster-admin.
4. **Switch detect** – compare old vs new infra; report only the holes this change added.
5. **Fix fit** – write patched YAML and a regression test; each fix is verified by re-scanning.
6. **Regression lock** – rules a fix removed are locked; CI and the admission gate refuse them forever.

## Quick start

```bash
pip install .
securenetes scan examples/vulnerable                 # findings, solution first, + attack paths
securenetes fix examples/vulnerable -o fixed         # patched YAML + test_securenetes_regression.py
securenetes lock examples/vulnerable fixed           # lock what the fix fully removed
securenetes switch examples/hardened examples/v2     # what did this change add?
securenetes viz examples/vulnerable -o report.html   # attack graph page
securenetes gate --port 8443 --cert tls.crt --key tls.key   # admission webhook
```

Exit codes: `0` ok · `1` a fix could not be verified · `2` findings at/above `--fail-on` · `3` a locked rule came back · `4` your plan does not include this (the message starts with the fix).

## Cyber intelligence: how they'd attack, how we heal

`securenetes intel PATH` turns findings and attack paths into MITRE ATT&CK terms. For each technique it says:
**open** (a finding in this infra gives the attacker what it needs, with the heal list first), **closed** (checked,
nothing found) or **gap** (not checked yet, shown so coverage stays honest).

```bash
securenetes intel k8s/                    # open techniques, heal first, attack paths hop by hop
securenetes intel k8s/ --tool LinPEAS     # what one red-team tool could do here, and what stops it
securenetes intel --tools                 # coverage of the red-team tool list
```

- `intel/techniques.py`: 33 ATT&CK techniques that work against Kubernetes, each tied to the rules whose findings
  are its precondition, plus where it would be detected.
- `intel/tools.py`: all 134 entries (133 tools) of [A-poc/RedTeam-Tools](https://github.com/A-poc/RedTeam-Tools),
  each with its tactic, scope (`k8s`, `cloud`, `windows-ad`, `human`, `physical`) and techniques. Names and mappings
  only; no tool code is shipped or run. 52 tools are relevant inside Kubernetes and all 52 are fully mapped to
  rules (SN035-SN038 closed the last gaps: subdomain takeover, image signing, secrets in layers, open registry).
- Healing is the same engine as `fix`: closing the findings removes the technique's precondition, and the
  regression lock keeps it closed.

### Heal map: what stands behind each fix

Every ATT&CK technique also has heal layers: open tools that prevent, detect or clean up what gets through anyway
(a zero-day, a hidden parameter, a stolen token). Securenetes chooses and configures them from its findings and
ships them as pull requests; it does not replace them. Layers follow the Securenetes loop, innermost first:

| Stage | Tools | Default autonomy |
|---|---|---|
| 1 close | Securenetes fix | auto (verified PR) |
| 2 lock | Securenetes gate, Kyverno | auto / audit first |
| 3 contain | NetworkPolicy generated from the attack graph | audit first |
| 4 shield | Coraza or SafeLine WAF, KubeArmor, Tetragon (prevent) | audit first; kills need approval |
| 5 detect | Falco, Tetragon (detect), API audit logs | auto |
| 6 respond | Copacetic image patching, secret rotation, pod respawn, Velociraptor | approval for anything destructive |

```bash
securenetes intel --heal                    # the full map, technique by technique
securenetes intel k8s/ --heal               # heal plan for the techniques open in your infra, close first
securenetes intel k8s/ --tool sqlmap        # recon, fuzzing and exploit-dev tools are mapped too
```

Kill, quarantine and isolate actions are never automatic: on a false alarm they would take production down.

### Choke points: fix the fewest things, close every path

`securenetes chokepoints PATH` joins every target (Secrets, node escape, cluster-admin) into one sink and runs a
minimum cut (max-flow) from `internet`. Each link costs what it costs the business to remove it: auto-fixable
links (token automount, privileged) are cheap, links the app needs (Service to its pods) are expensive. The answer
is the cheapest set of fixes after which no attack path is left, each with its rule and resource, and the tests
prove that removing those links leaves zero paths.

### Benchmark: Kubernetes Goat

`python bench/goat.py /path/to/kubernetes-goat` scores detection on the 13 vulnerable Goat scenarios.
Baseline (Dec 2026): 6/13 caught fully. After SN035-SN038: **7/13 fully, 4 partly**. #1 and #15 are caught by
SN037 once `scan --cve` runs Trivy on the images; #3 and #9 need `helm` on PATH (charts are now rendered
automatically); #10 and #12 need runtime (Falco). Run it every release.

### Knowledge index and `ask`

`securenetes knowledge build --scan k8s/ [--import repos.jsonl]` puts every rule, ATT&CK technique, red-team tool
and current finding into one SQLite full-text index. Big tool collections are indexed by meaning (name, tactic,
techniques, description), not by loading their code, so thousands of repos stay fast. `securenetes ask "..."`
answers fixes first, marks the ones open in your infra, and names every source it used. An LLM may later
rephrase these answers, but never decides them.

### Mirror proof: T0 → T1 → T2 and the dual gate

`securenetes verify k8s/ [--twin-context twin]` checks the auto-fix before it ships:

| Tier | Check | Speed |
|---|---|---|
| T0 | rule stops firing after the patch | ms |
| T1 | `kubectl apply --dry-run=server` on a twin cluster (k3s / vcluster / kind) | seconds |
| T2 | a `Prober` replays the attack on a canaried copy, before and after, plus a health probe | tens of seconds |

A heal ships only if T1 passes and, when T2 runs, `exploit_retest == BLOCKED` and `health == PASS`. A finding is
*proven* only when the T2 attack read a canary; otherwise it stays *advisory*. `securenetes mirror k8s/ -o twin/`
writes the manifests with every secret value swapped for a traceable canary, so no real secret reaches the twin.
The Firecracker/KVM prober (snapshot restore per attack path) plugs into the `Prober` interface in `mirror.py`.

### Phase 3 design notes (mirror proof)

- **Canary secrets:** the mirror never gets real secret values. Each Secret is replaced by a unique canary; if an
  attack in the mirror reads a canary, the finding is marked *proven*.
- **Dual gate:** a heal leaves the mirror only when `exploit_retest == BLOCKED` and `health_probe == PASS`.
- The mirror is a kind/vcluster copy of the manifests with schema-only, synthetic data: similar to production, never
  an exact copy, and no customer data leaves their side.

## Dependencies (JavaScript, PHP, Python)

`securenetes deps .` reads `package-lock.json`, `composer.lock`, `requirements*.txt` (pinned `==`), `poetry.lock`
and `Pipfile.lock`, and checks every exact version against [OSV](https://osv.dev). Only package names and versions
leave the machine. One finding per package: how many known holes, the worst ones, and the one version that closes
them all. `--fix` bumps pinned `requirements.txt` lines, but only inside the same major version; major upgrades and
npm/composer bumps come as exact commands to run and test. `--offline` lists packages without the lookup.

## Plans and payment unlock

A company pays once per cycle, Securenetes verifies the payment, and every machine and cluster holding that company's licence unlocks, the same way a Pro upgrade works but per tenant.

Free shows every hole; paid closes them and keeps them closed.

| Plan | For | Unlocks | Limits |
|---|---|---|---|
| Free | anyone trying it | every scan (Kubernetes, CI/CD, dependencies, databases), report, attack paths, ATT&CK intel, choke-point count, `ask` 3/day | 100 resources, 1 repo |
| Startup | small business | + auto-fix, fix PRs, regression lock, switch, full choke points, unlimited `ask` | 500 resources, 1 cluster |
| Business | production clusters | + admission gate, mirror verify (dual gate) | 5,000 resources, 5 clusters |
| Infra | infra / platform business | everything | unlimited (custom limits per deal) |

Prices and plans live in `securenetes/plans.py`.

**How the unlock is verified**

1. The customer picks a plan on `/pay`. The server sets the amount from `plans.py` and creates the Razorpay order; an amount sent by the browser is ignored.
2. After payment, the server checks the Razorpay signature, fetches the payment again from Razorpay, and matches status `captured`, amount, currency, order and tenant. The signed webhook does the same server-to-server, so closing the tab still unlocks. Each payment id activates once.
3. The server signs a licence (Ed25519) with the plan's features and limits. The CLI and gate verify it offline with the public key in `securenetes/keys.py`; editing the plan inside the licence breaks the signature.
4. Bank transfer or UPI straight to your account: `securenetes-billing record-payment` (admin), with the same price check; each UTR can be used once.
5. Refunds (webhook) and `revoke` drop the tenant to Free. Licences last at most 35 days, so `securenetes license pull` renews them and a revoke takes effect at the next renewal.

**Customer side**

```bash
export SECURENETES_BILLING_URL=https://billing.your-domain SECURENETES_API_KEY=snk_...
securenetes license pull       # or: securenetes license activate <token>
securenetes license status
```

CI: put the licence in the repo secret `SECURENETES_LICENSE`. Cluster: store it in the `securenetes-license` Secret (see `deploy/admission-gate.yaml`). If a licence lapses while the gate is running, the gate lets changes through with a warning instead of blocking deploys.

**Your side (billing server)**

```bash
securenetes-billing keygen            # private key -> secret manager, public key -> securenetes/keys.py
securenetes-billing serve --port 8080 # behind TLS + rate limiting; Razorpay webhook -> /v1/webhooks/razorpay
securenetes-billing tenant-create "Acme Infra" ops@acme.in --type "infra business"
```

It reads `SN_DB`, `SN_SIGNING_KID`, `SN_SIGNING_KEY`, `SN_ADMIN_TOKEN` and, for online payments, `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET` from the environment. In the Razorpay dashboard, subscribe the webhook to `payment.captured`, `order.paid` and `refund.processed`.

## Rules

| ID | Problem | Severity | Auto-fix |
|---|---|---|---|
| SN001 | Privileged container | critical | yes |
| SN002 | Privilege escalation allowed | medium | yes |
| SN003 | May run as root | medium | yes |
| SN004 | hostPath volume | high | manual |
| SN005 | hostNetwork / hostPID / hostIPC | high | yes |
| SN006 | Unpinned image tag | low | manual |
| SN007 | No cpu/memory limits | low | yes |
| SN008 | Writable root filesystem | low | yes |
| SN009 | Dangerous Linux capabilities | high | yes |
| SN010 | Secret in plain env | high | manual |
| SN011 | Service account token auto-mount | medium | yes |
| SN012 | Wildcard RBAC | high | manual |
| SN013 | cluster-admin binding | critical | manual |
| SN014 | LoadBalancer / NodePort exposure | medium | manual |
| SN015 | Namespace without NetworkPolicy | medium | manual |
| SN016 | No seccomp profile | medium | yes |
| SN017 | hostPort binding | medium | manual |
| SN018 | Unmasked procMount / unsafe sysctls | high | manual |
| SN019 | Image with critical/high CVEs (`scan --cve`, Trivy) | high | manual |
| SN020 | RBAC escalation verbs (escalate, bind, impersonate, pod create/exec, nodes/proxy, token create) | high | manual |
| SN021 | Role bound to anonymous / all users | critical | manual |
| SN022 | Namespace without Pod Security Admission | medium | yes |
| SN023 | API server audit logging off | high | manual |
| SN024 | Audit policy records nothing | medium | manual |
| SN025 | Anonymous / static-file API authentication | critical | manual |
| SN026 | Long-lived credentials (legacy SA token Secret, kubeconfig with secrets) | high | manual |
| SN027 | NetworkPolicy open to all / egress reaches cloud metadata | medium | manual |
| SN028 | Secret committed to manifests | high | manual |
| SN029 | Secret-looking key in a ConfigMap | high | manual |
| SN030 | API server misconfigured (AlwaysAllow, insecure port, profiling, NodeRestriction, etcd encryption) | high | manual |
| SN031 | Kubelet anonymous / AlwaysAllow / read-only port | critical | manual |
| SN032 | etcd without TLS or client certificates | critical | manual |
| SN033 | Removed Kubernetes API version | high | manual |
| SN034 | Kubernetes version past end of life | high | manual |
| SN035 | Subdomain takeover risk (ExternalName to claimable host, dangling Ingress) | high | manual |
| SN036 | Image neither digest-pinned nor signature-verified | medium | manual |
| SN037 | Secret baked into an image layer (`scan --cve`, Trivy) | critical | manual |
| SN038 | Image registry without authentication | high | manual |
| SN039 | Database exposed outside the cluster (LoadBalancer/NodePort) | critical | manual |
| SN040 | Database without authentication (Redis, Postgres trust, Mongo no auth, empty MySQL root...) | critical | manual |
| SN041 | Database open to every pod (no restricting NetworkPolicy) | high | manual |

Databases are recognised by image (postgres, mysql, mariadb, mongo, redis, elasticsearch, ...) or by the port
they listen on. The attack graph adds a `Data/<ns>/<db>` target behind each one, so attack paths and choke
points now end at the company's data.

### OWASP Kubernetes Top 10 coverage

`securenetes coverage` prints the live scoreboard (`--json` for machines). Today all ten 2022 risks are covered; the
test suite fails if a risk loses its last rule or a new rule is not mapped.

| Risk | Rules |
|---|---|
| K01 Insecure workload configurations | SN001-005, SN007-009, SN016-018 |
| K02 Supply chain | SN006, SN019, SN036-038 |
| K03 Overly permissive RBAC | SN011-013, SN020, SN021 |
| K04 No centralized policy | SN022 + admission gate |
| K05 Logging and monitoring | SN023, SN024 |
| K06 Broken authentication | SN021, SN025, SN026, SN030, SN031 |
| K07 Network segmentation | SN014, SN015, SN017, SN027, SN035 |
| K08 Secrets management | SN010, SN011, SN026, SN028-030, SN032, SN037 |
| K09 Cluster components | SN030-032 |
| K10 Outdated components | SN019, SN033, SN034 |

Control-plane rules (SN023, SN025, SN030-032, SN034) read static pod manifests, `KubeletConfiguration` and audit
`Policy` files when they are in the scanned folder (for example a copy of `/etc/kubernetes/manifests`). The live
cluster collector (Phase 2) will feed the same objects automatically. SN034 uses the upstream end-of-life table in
`rules_k.py`: add one line each Kubernetes release.

The admission gate blocks only on rules that one object can prove. Cluster-scoped rules such as SN015 come back
as warnings, so locking them can't reject every deploy.

Auto-fixes are written as new files for a pull request, never applied to a live cluster. Review them: `readOnlyRootFilesystem` and `runAsNonRoot` can break apps that write to disk or need root, and default limits (500m / 512Mi) are a starting point.

## Wiring it in

- **CI:** `.github/workflows/securenetes.yml` blocks PRs that add high/critical holes and uploads the attack graph.
- **Cluster:** `deploy/admission-gate.yaml` (needs cert-manager). Start with `failurePolicy: Ignore`, move to `Fail` once tuned.

## Layout

```
securenetes/loader.py     manifests -> objects
securenetes/rules.py      SN001-SN015, each with check, fix and solution
securenetes/rules_k.py    SN016-SN034: rest of the OWASP K8s Top 10 (control plane, kubelet, etcd, RBAC escalation...)
securenetes/coverage.py   rule -> OWASP K01-K10 map and scoreboard
securenetes/images.py     image CVE backend for SN019 (Trivy)
securenetes/intel/        ATT&CK techniques, red-team tool map, intel engine
securenetes/graph.py      infra graph + attack paths
securenetes/fixer.py      auto-fix, verification, regression test generator
securenetes/switch.py     change diff + regression lock
securenetes/visualize.py  HTML attack graph
securenetes/webhook.py    admission gate
securenetes/cli.py        command line
securenetes/plans.py      tenant plans, features, limits, prices
securenetes/license.py    signed licence: issue, verify, entitlement checks
securenetes/keys.py       public keys trusted to sign licences
securenetes/billing/      vendor-side server: Razorpay + manual payments, tenants, licences
```

## Next (see the blueprint)

Phase 2: live cluster collector, scheduled Trivy scans (the `--cve` hook is in), alerts. Phase 3: sandbox proof in a kind cluster, Falco runtime, LLM assist for triage only.

Only scan systems you own or are authorized to test.

## License

Proprietary, all rights reserved. See [LICENSE](LICENSE). Invited contributors: read [CONTRIBUTING.md](CONTRIBUTING.md) and sign the [CLA](CLA.md) before your first pull request.

"Kubernetes" is a registered trademark of The Linux Foundation. Securenetes is not affiliated with or endorsed by The Linux Foundation or the CNCF.
