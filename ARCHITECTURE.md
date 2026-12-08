# Securenetes architecture

**One plugin, many packs.** The plugin is one static Go binary. Inside it every domain is a pack.
Switched on, it analyzes the folder or system, each pack says whether it fits, and only the packs that
fit run: scan -> heal (a copy) -> mirror (test attack and heal on a duplicate) -> lock -> apply.

```
 securenetes on <path>                         (one Go binary = the plugin)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ analyze ─▶ every pack: "do I fit?"  (internal/pack: Match)               │
 │ select  ─▶ packs that fit switch on                                      │
 │   kubernetes  cicd  deps  containers  databases | cloud  hosts  AD  iot   │
 │   (ready)     (porting ...........................)  (collector needed)  │
 │ scan    ─▶ each pack's rules           heal ─▶ healed copy, re-scanned   │
 │ mirror  ─▶ API-server twin + Docker attack/heal    lock ─▶ never again   │
 │ apply   ─▶ real files only after the mirror passed                       │
 └──────────────────────────────────────────────────────────────────────────┘
   control plane (licences, billing, GitHub app)   frontend: Next.js (web/)
```

## Rules of the house

1. **Go replaces Python.** New work is written in Go. Each Python piece (`engine/`) moves into a Go pack at
   byte-identical parity (`tools/parity.py`, CI job `go`), and that piece's Python code is deleted in the same
   PR. Until then the Python version keeps working.
2. **A pack is a plug**: `Match` (does it fit, from the files), `Scan`, `Heal`. Adding a domain = adding a
   pack; the plugin picks it up with no other change.
3. **Contracts**: `schemas/` holds the shapes every part reads and writes (ScanResult v1 today).
4. **Licences** are verified offline in the binary (Ed25519, same tokens as the billing server issues).
5. **Honesty**: a pack that is detected but not yet in the binary says `porting`; a domain that needs a
   collector says which one. Never shown as covered.

## Where things are

| Part | Folder | Status |
|---|---|---|
| Plugin (Go binary), packs, rules, licence | `cmd/`, `internal/` (repo root) | kubernetes pack ready; others porting |
| Python CLI (being retired pack by pack) | `engine/` | full features today, incl. mirror/prove/respond |
| Control plane API | `api/` | Python today, moves to Go |
| CI integration | `action/` | moves to the Go binary |
| Frontend | `web/` | Next.js |
| Contracts | `schemas/` | JSON Schema |

## Port status (Python -> Go)

| piece | Go | parity |
|---|---|---|
| plugin core: packs, analyze/select, `securenetes on` (scan, heal copy, lock) | done | heal closes the same 52 holes as Python |
| licence (Ed25519 offline, Free fallback, plan gating) | done | Python-issued licences verify in Go; forged/expired refused |
| YAML loader (List kinds, repeated keys, `<<` merges, YAML 1.1 `yes/on`, UTF-16, Helm charts) | done | yes |
| kubernetes pack: rules SN001–SN042 + fixes | done | yes: 3,919 real-world findings identical |
| SN019 / SN037 image scanning (Trivy) | reports nothing until Trivy is wired, same as Python without `--cve` | – |
| cicd, deps, containers packs | porting | – |
| mirror (API-server twin, Docker attack/heal), respond, apply | porting | – |
| graph, choke points, intel/heal/catalog, knowledge, reports | porting | – |
| control plane API, billing, Action | porting | – |

Parity corpus (CI job `go`): our examples, `testdata/` edge cases, Kubernetes Goat, kubernetes/examples,
GoogleCloudPlatform/microservices-demo, Argo CD.

Bugs the parity work found and fixed in **both** engines: a templated (non-mapping) container entry crashed
the Python scan; a `roleRef` with a null name crashed SN021; UTF-16 manifests were silently skipped by Python
(an attacker could hide a manifest by re-encoding it). The Python scan now also skips one malformed object
with a warning instead of stopping.

## Build and run

```sh
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
./securenetes scan engine/examples/vulnerable
python3 tools/parity.py ./securenetes ../testdata
```

Measured on 8,370 real manifest files, all 42 rules, same 37,470 findings:
Python 69.4 s, Go 3.7 s (18x; 2 CPUs; parsing runs on every core, cross-object rules use a per-scan index).
