# Securenetes: read this first

This file is the standing brief from the founder (Mhdali Palsaniya). Every change must follow it.
Do not ask him to repeat these points.

## What Securenetes is

- A cyber-security intelligence product for the **whole world's infrastructure**, not only Kubernetes:
  startups up to large infra companies, Kubernetes, CI/CD, code and dependencies (JS, PHP, Python),
  databases, containers, cloud, Windows / Active Directory, Linux and Windows hosts, email and people,
  physical, IoT.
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
   (`securenetes auto <path>`, `engine/securenetes/detect.py`) and turns on the packs that fit.
   Wherever it is placed, it must fit there and perform without manual setup.
2. **Map the company -> build a mirror (duplicate) -> test attack and heal in the mirror -> apply the
   same fix to the real company -> lock it.** Never test attacks on the real/prod system; the mirror
   refuses any context with "prod".
3. **Intelligence layer**: every red-team tool (A-poc/RedTeam-Tools, 133 tools) maps to ATT&CK
   techniques, and every technique has heal layers (close -> lock -> contain -> shield -> detect ->
   respond). New tools or techniques must keep this true; tests enforce it.
4. **Knowledge grows every day, many tools at once.** Not only the 133 A-poc tools: new packs
   (IoT/OT first, in `engine/securenetes/intel/catalog/*.yaml`, or any folder in
   `$SECURENETES_CATALOG`) add attack tools, techniques and heal tools with no code change. A pack is
   refused if any tool or technique would be left without a heal plan (and a prevent layer).
   Attackers bring many tools together, so `securenetes intel --tool A B C ...` answers with one
   combined heal plan against all of them.
5. **Honesty**: a domain that Securenetes cannot read yet is shown as "collector needed" with its heal
   plan, never as covered.
6. Every message to the user leads with **SOLUTION:** first.

## What really runs today (tested on real systems, in CI on every PR)

- **`securenetes on <path>`: the core in one switch** (Python today with the full mirror; the Go plugin
  runs analyze/select/scan/heal/lock for the packs already in Go). analyze -> select the packs that fit -> scan ->
  heal (to a copy) -> defend (runtime defences) -> mirror (real API-server twin + Docker attack/heal) ->
  lock -> apply (`--apply`, only after the mirror passed). Plan limits decide how far it goes
  (Free stops after scan with a heal preview). `engine/securenetes/onboard.py`.

- `securenetes prove`: real containers duplicate the company's databases and web apps on an isolated
  Docker network; attack -> heal -> re-attack -> health. A heal ships only when all three gates pass.
- `securenetes verify --twin-context sn-mirror` and `respond --twin-context sn-mirror`: a real
  Kubernetes API server (`engine/tools/mirror-plane.sh`, etcd + kube-apiserver, Pod Security
  "restricted", real Tetragon/KubeArmor CRDs) judges every fix and runtime policy before it ships.
- `securenetes respond`: KubeArmor, Tetragon, NetworkPolicy quarantine/egress, OWASP CRS WAF and a
  respawn plan, grouped by autonomy (auto / audit / approval).
- Anything not yet tested on a real system must say so; never claim it works.

## Plans

- Free: impressive but limited (scan, viz, json, intel; small limits).
- Startup ₹2,099 / Business ₹10,999 / Infra ₹25,999 per month: paid gets "max enrich"
  (fix, lock, choke points, gate, mirror). Prices live in `engine/securenetes/plans.py`.
- 80% of yearly net profit goes to public benefit.

## Working rules

- **Go replaces Python. One plugin = one Go binary** (repo root: `cmd/`, `internal/`, `go.mod`;
  `ARCHITECTURE.md`). Inside it, every domain is a pack (`internal/pack`): each pack says from the files whether it fits, and
  `securenetes on` switches on only the packs that fit, then scans, heals, tests in the mirror and locks.
  Python (`engine/`) is retired pack by pack: a pack moves to Go at byte-identical parity
  (`tools/parity.py`, CI job `go`), and that pack's Python code is deleted in the same PR. Until a pack is in
  Go, its Python version keeps working; never break a working feature on the way.

- Product depth comes before the trademark.
- Auto-fix only when it is safe (e.g. dependency bumps stay within the same major version);
  destructive actions need approval.
- Run `cd engine && python3 -m pytest -q` before every push; CI must be green.
- Reply to the founder in Hinglish.
