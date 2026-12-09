# Securenetes: read this first

This file is the standing brief from the founder (Mhdali Palsaniya). Every change must follow it.
Do not ask him to repeat these points.

## What Securenetes is

- A cyber-security intelligence product for the **whole world's infrastructure**, not only Kubernetes: startups up
  to large infra companies, Kubernetes, CI/CD, code and dependencies (JS, PHP, Python), databases, containers, cloud,
  Windows / Active Directory, Linux and Windows hosts, email and people, physical, IoT.
- Loop: **attack > defence > heal**. Find the hole, prove it, heal it with a tested fix, lock it so it
  never comes back. On every new code or config change it re-checks and fixes automatically.

## Two jobs, always both

- **Bind the holes:** find every hole in the customer's infra, heal it with a tested fix, lock it.
- **Fight back live:** while an attack is happening, Securenetes fights it at runtime, not only
  reports it: WAF (Coraza/SafeLine) on the edge, RASP in the app, eBPF enforcement and quarantine
  (Tetragon/KubeArmor), moving-target defence, live patching (kpatch/Copacetic), respawning a
  compromised workload from a clean image (MicroVM/pod), and evidence capture (Velociraptor).
  Destructive responses need approval; containment that only blocks can run automatically.
- The goal is the world's most capable form of this product. Never settle for an MVP version.

## The core (never change this shape)

1. **One core, many packs, one plugin.** All packs (startup to infra) ship inside one plugin.
   When it is switched on it **auto-switches**: it detects what kind of infra and business this is
   (`securenetes auto <path>`, `internal/pack`) and turns on the packs that fit.
   Wherever it is placed, it must fit there and perform without manual setup.
   The core is the skeleton (this shape), not a feature; packs are the features it switches on. Beside it, never
   mixed in: the **MCP group** (`internal/mcp`, `mcp/`) only relays what the core says to AI agents (Claude, Cursor,
   Gemini, others); it is the open door, Free and limited (no plan, no licence through MCP), no logic of its own,
   never applies; `boundary_test.go` keeps them apart.
2. **Map the company -> build a mirror (duplicate) -> test attack and heal in the mirror -> apply the
   same fix to the real company -> lock it.** Never test attacks on the real/prod system; the mirror
   refuses any context with "prod".
   The founder's rule, in his words: the mirror always sits in the middle. Attacks only ever hit the
   duplicate (same to same, down to the small details), never the live network. After the attack, the
   heal fills the holes in the original, and Securenetes stays active beside the original to keep
   confidentiality, integrity and availability, defending and fighting back.
3. **Intelligence layer**: every red-team tool (A-poc/RedTeam-Tools, 133 tools) maps to ATT&CK
   techniques, and every technique has heal layers (close -> lock -> contain -> shield -> detect ->
   respond). New tools or techniques must keep this true; tests enforce it.
4. **Knowledge grows every day, many tools at once.** Not only the 133 A-poc tools: new packs
   (IoT/OT first, in `internal/intel/catalog/*.yaml`, or any folder in
   `$SECURENETES_CATALOG`) add attack tools, techniques and heal tools with no code change. A pack is
   refused if any tool or technique would be left without a heal plan (and a prevent layer).
   Attackers bring many tools together, so `securenetes intel --tool A B C ...` answers with one
   combined heal plan against all of them.
5. **Honesty**: a domain Securenetes cannot read yet is shown as "collector needed" with its heal plan, never covered.
6. Every message to the user leads with **SOLUTION:** first.

## What really runs today (tested on real systems, in CI on every PR)

- **`securenetes on <path>`: the core in one switch** (one Go binary, full loop incl. the real mirror): analyze ->
  select packs -> scan -> heal (to a copy) -> defend -> mirror (API-server twin + Docker attack/heal) -> lock -> apply
  (`--apply`, only after the mirror passed). Free runs it once; the guard (lock, gate, live defence) is a plan's.
- `securenetes prove`: real containers duplicate the company's databases and web apps on an isolated Docker network;
  attack -> heal -> re-attack -> health. A heal ships only when all three gates pass.
- Linux hosts and the network between them: `securenetes collect host` reads a host without changing it (no password
  hashes, no keys; also addresses, listening sockets, live flows, host firewall). `prove DIR` rebuilds each host on
  the same OS release (accounts, SSH/sudo files, setuid bits, modes) and the network (same subnets and addresses, a
  router at the hosts' gateway, an attacker per segment), attacks, runs the real heal scripts inside, attacks again and
  checks health, incl. business flows (`internal/host`, `prove/host.go`, `network.go`). CI: Ubuntu 24.04, Debian 12,
  Amazon Linux 2023, Rocky 9, Alpine 3.20, 3 segments. Scripts reach live hosts only with `--apply`. Not read: routers
  between segments. A heal may change only what it declares (integrity gate).
- AWS (`internal/aws`, `prove/aws.go`): `collect aws` reads an account read-only (no secrets), 17 rules; `prove` rebuilds
  it in an AWS API twin (LocalStack 4.14.0, no network), runs the real heal script (AWS CLI), reads it back with the same
  collector, integrity gate. Config-level proof; live account NOT RUN yet. Not yet: GCP, Azure, AD, Windows hosts.
- AI hunters (`hunt`, `on`): parallel LLM attackers, mirror only; a claim counts only if Securenetes re-runs it and sees
  the canary; then heal, re-attack, replay without a model (`internal/agent`), via Securenetes AI (per-plan budget).
  Scripted-model mirror test only; live model NOT RUN yet.
- `verify`/`respond --twin-context sn-mirror`: a real API server (`tools/mirror-plane.sh`, Pod Security "restricted",
  Tetragon/KubeArmor CRDs) judges every fix and runtime policy; `respond` also quarantines, WAFs and plans respawns.
- Anything not yet tested on a real system must say so; never claim it works.

## Plans

- Free = the whole loop once, on the company's own machine: find every hole with its detail, heal, prove on the
  mirror (attack -> heal -> re-attack), apply, report; small limits. The mirror is never sold or metered.
- Starter ₹4,999 / Pro ₹10,999 / Enterprise ₹29,999 per month; yearly is always 20% off 12 months. A plan keeps
  Securenetes on guard inside the company while it pays: lock, gate (pehra), live defence and fight-back for
  availability, integrity, consistency, AI hunters, certificate. Plans differ only in limits (resources, clusters, repos, AI budget).
  Prices live in `internal/plans/plans.go`. Never name other companies or compare with them in product or docs.
- Comeback offer: a new company that left without paying and came back gets 50% off its first monthly payment
  (₹2,499 / ₹5,499 / ₹14,999) for 48 hours; existing customers never get it (`internal/billing/offer.go`).
- Gift with every paid plan (only one): the **Mirror Proof Certificate**. `securenetes certify` runs the mirror
  (attack -> heal -> re-attack -> health, plus the API-server twin); only when every heal is proven, the billing
  server signs it (SNC1, vendor Ed25519 key) and serves a public page `/c/<id>`; anyone checks it offline with
  `securenetes certificate verify`. The page says honestly that the tests ran on the company's side.
- Sharing: a company's share code (`billing referral`); when a shared company joins, the sharer gets +50% capacity
  for its current billing period; when that company buys any plan, the sharer's plan gets +15 days (once per
  shared company). The shared company gets nothing extra.
- 80% of yearly net profit goes to public benefit.

## Working rules

- **Go only. One plugin = one Go binary** (`cmd/`, `internal/`, `go.mod`; `ARCHITECTURE.md`). The Python engine
  was ported at parity (3,719 real-world findings identical, golden files) and deleted: do not add Python back.
  Every domain is a pack (`internal/pack`) that says from the files whether it fits; `on` switches on only those.
  Gate, control-plane API, billing and the Action's PR comment are the same binary.
- Product depth comes before the trademark. Auto-fix only when safe (e.g. same-major dependency bumps); destructive actions need approval.
- Run `gofmt -l cmd internal` (must be empty), `go vet ./...` and `go test ./...` before every push; CI must be
  green. Real mirror: `tools/mirror-plane.sh start` then `SN_MIRROR_CONTEXT=sn-mirror SN_DOCKER_MIRROR=1 go test ./...`.
- Reply to the founder in Hinglish.
