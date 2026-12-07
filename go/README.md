# Securenetes engine in Go

Securenetes has two engines, and both stay: Go is the fast single binary (no Python on the customer's machine,
native Kubernetes libraries, parallel scanning, small distroless images); Python keeps every feature working.

## How both stay correct

1. A piece of the Python engine (`engine/securenetes/`) is ported to Go.
2. `go/parity.py` runs both engines on our examples, edge cases and real-world manifests
   (Kubernetes Goat, kubernetes/examples, microservices-demo, Argo CD). Every finding must be byte-identical.
   CI job `go` enforces it on every PR.
3. A fix or a new rule goes into both engines in the same PR, so they never drift.

## Status

| piece | Go | parity |
|---|---|---|
| YAML loader (List kinds, repeated keys, `<<` merges, YAML 1.1 `yes/on`, UTF-16, Helm charts) | done | yes |
| rules SN001–SN042 (all Kubernetes rules) + fixes | done | yes: 3,919 real-world findings identical |
| SN019 / SN037 image scanning (Trivy) | reports nothing until Trivy is wired, same as Python without `--cve` | – |
| CI/CD rules, dependency scan | next | – |
| attack graph, choke points, intel, heal, respond | next | – |
| mirror, prove, gate (admission webhook), licence, billing | next | – |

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
