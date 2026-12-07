# Securenetes engine in Go

Go is Securenetes' main language from now on: one static binary (no Python on the customer's machine),
native Kubernetes libraries, parallel scanning, small distroless images.

## How the move works (nothing breaks on the way)

1. Port a piece of the Python engine (`engine/securenetes/`) to Go.
2. `go/parity.py` runs both engines on our examples, edge cases and real-world manifests
   (Kubernetes Goat, kubernetes/examples). Every finding must be byte-identical. CI job `go` enforces it.
3. Only when a piece is at parity does the Go version replace the Python one.

## Status

| piece | Go | parity |
|---|---|---|
| YAML loader (List kinds, duplicate keys, `<<` merges, YAML 1.1 `yes/on`) | done | yes |
| rules SN001–SN015 + fixes | done | yes (877 real-world findings) |
| rules SN016–SN042, CI/CD, deps, DB | next | – |
| attack graph, choke points, intel, heal, respond | next | – |
| mirror, prove, gate (admission webhook), licence, billing | next | – |

## Build and run

```sh
cd go
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
./securenetes scan ../engine/examples/vulnerable
python3 parity.py ./securenetes ../go/testdata      # from the repo root: python3 go/parity.py go/securenetes
```

Measured on 8,370 real manifest files, same 15 rules, same 24,810 findings:
Python 13.0 s, Go 2.2 s (2 CPUs; parsing runs on every core).
