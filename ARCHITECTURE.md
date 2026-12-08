# Securenetes architecture

**One plugin, many packs.** The plugin is one static Go binary. Inside it every domain is a pack.
Switched on, it analyzes the folder or system, each pack says whether it fits, and only the packs that
fit run: scan -> heal (a copy) -> mirror (test attack and heal on a duplicate) -> lock -> apply.

```
 securenetes on <path>                         (one Go binary = the plugin)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ analyze ─▶ every pack: "do I fit?"  (go/internal/pack: Match)            │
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
   byte-identical parity (`go/parity.py`, CI job `go`), and that piece's Python code is deleted in the same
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
| Plugin (Go binary), packs, rules, licence | `go/` | kubernetes pack ready; others porting |
| Python CLI (being retired pack by pack) | `engine/` | full features today, incl. mirror/prove/respond |
| Control plane API | `api/` | Python today, moves to Go |
| CI integration | `action/` | moves to the Go binary |
| Frontend | `web/` | Next.js |
| Contracts | `schemas/` | JSON Schema |
