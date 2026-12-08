# Securenetes plugin (Go)

**Go replaces Python.** This binary is the plugin: one static file, many packs inside. `securenetes on <path>`
analyzes the folder, switches on only the packs that fit, scans, heals a copy and locks; the mirror and apply
stages come next. Each Python piece moves here at byte-identical parity and is then deleted from `engine/`.
See `../ARCHITECTURE.md`.

## Status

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

Parity corpus (CI job `go`): our examples, `go/testdata` edge cases, Kubernetes Goat, kubernetes/examples,
GoogleCloudPlatform/microservices-demo, Argo CD.

Bugs the parity work found and fixed in **both** engines: a templated (non-mapping) container entry crashed
the Python scan; a `roleRef` with a null name crashed SN021; UTF-16 manifests were silently skipped by Python
(an attacker could hide a manifest by re-encoding it). The Python scan now also skips one malformed object
with a warning instead of stopping.

## Build and run

```sh
cd go
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
./securenetes scan ../engine/examples/vulnerable
python3 parity.py ./securenetes ../go/testdata      # from the repo root: python3 go/parity.py go/securenetes
```

Measured on 8,370 real manifest files, all 42 rules, same 37,470 findings:
Python 69.4 s, Go 3.7 s (18x; 2 CPUs; parsing runs on every core, cross-object rules use a per-scan index).
