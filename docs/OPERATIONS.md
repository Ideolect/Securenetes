# Operations: signing keys, repo controls, release self-scan

The founder-facing runbook for the keys that sign licences and certificates, and for the GitHub controls that
protect this repository. Agent-authored portions are marked with how they were verified; items only the founder
can do are listed as decisions, never silently assumed done.

## Signing keys

Securenetes signs two kinds of documents with Ed25519 keys (`internal/license`): licences (`SN1.…`) and
certificates (`SNC1.…`). The prefix is part of what is signed, so one kind can never be passed off as the other.
Customers' binaries trust only the public keys compiled into the build (`PublicKeys` in
`internal/license/license.go`, plus an optional build-time key via `-ldflags -X …BuildKID/BuildPublicKey`).
Private keys exist only on the founder's side.

| Key | Used for | Issued? |
|---|---|---|
| Licence signing (`SN1`) | Paid licences served by the billing server (`SN_SIGNING_KEY` + `SN_SIGNING_KID` env, server only) | Yes — current kid `sn-2026-12`, public key in `PublicKeys` |
| Certificate signing (`SNC1`) | Mirror Proof Certificates (`securenetes certify`) | Shares the licence Signer today (`SignDoc`); give it its own kid at its first ceremony (below) if separation is wanted |
| Orchestra server key | The orchestration plane (task T03, not built yet) | Not issued — generate at T03 build-out following this runbook |
| Release signing | Signing release artifacts (task T36, tool choice pending the founder) | Not issued — decide the tool (e.g. cosign/minisign) in T36, then follow this runbook |

### Generation ceremony (offline)

1. On an offline/trusted machine (never a shared CI runner, never committed): `securenetes billing keygen`.
   It prints `SN_SIGNING_KID` (format `sn-YYYY-MM`) and the private key. Treat the terminal output as secret:
   no chat, no tickets, no screenshots.
2. Put the private key **only** in the secret store (next section) and the server's environment
   (`SN_SIGNING_KEY`, `SN_SIGNING_KID`). The public key goes into `PublicKeys` (or the release build's
   `-ldflags`) — public keys are safe to commit.
3. Make the threshold backup (next section), then wipe the generation machine's copies.
4. Record the ceremony in the table at the bottom of this file.

### Storage (founder decides; costs are indicative — confirm current pricing)

- **Hardware token / password manager (recommended today):** the private key lives in the founder's password
  manager and/or on a hardware-backed vault. One-time hardware cost, no monthly fee. Works with the current
  raw-Ed25519 design unchanged.
- **Cloud KMS:** note that AWS KMS asymmetric keys do not offer Ed25519 sign/verify and never export raw
  private keys, so KMS cannot hold today's keys as-is. Adopting KMS would mean a deliberate curve/signer
  change (a code task, not just storage). Do not buy KMS for this purpose without that decision.
- **Split backup (required either way):** split the private key into 2-of-3 Shamir shares at the ceremony
  (standard Shamir tooling operated by the founder, not a Securenetes dependency). Shares are held by the
  founder in separate locations; any two reconstruct, one alone reveals nothing. Test reconstruction once a
  year on a scratch machine.

### Rotation

1. Generate a new key pair and kid (`sn-YYYY-MM` of the new month; never reuse a kid).
2. Ship a release whose binary trusts **both** keys (add the new public key to `PublicKeys` or the build
   `-ldflags`). Switch the server to sign with the new kid only after that release exists.
3. Keep the old public key until every licence/certificate issued under it has expired, then remove it in a
   later release.
4. On suspected compromise: generate a new key immediately, ship a binary that trusts **only** the new key,
   revoke/reissue server-side, and record the incident in the ceremony table. Licences signed by the old kid
   stop verifying in the new binary — that is the point.

## Repository controls

Applied by API on 2026-12-19 and verified by read-back (agent-verified, founder to re-check in the UI):

- [x] **Branch protection on `main`:** pull request required (0 approvals — solo maintainer), status checks
      `go`, `mirror`, `realworld`, `scan` must pass, conversation resolution required, force pushes and
      deletions blocked, admins not enforced (emergency bypass stays possible).
- [x] **Vulnerability alerts** on; **automated security fixes / Dependabot security updates** on.
- [x] **Secret scanning** on, including **push protection**, validity checks and non-provider patterns.
- [x] **Private vulnerability reporting** on — the channel named in `SECURITY.md` and
      `.well-known/security.txt` works.
- [x] **CODEOWNERS** (`.github/CODEOWNERS`) and **Dependabot** config (`.github/dependabot.yml`: gomod,
      github-actions, docker weekly) in the repo. Dependabot *version* PRs still deserve a human look before
      merging; security updates are the automated ones above.

Founder decisions deliberately **not** applied by the agent:

- [ ] **Linear history:** off. This repo's history is merge commits; turning it on forces squash/rebase merges
      from now on. Enable in Settings → Branches when the squash habit is wanted (`require_linear_history`).
- [ ] **Signed commits required:** off until the founder's signing is set up (SSH signing:
      `git config gpg.format ssh`, `user.signingkey` = the SSH public key added to GitHub, `commit.gpgsign true`;
      add the signing key in Settings → SSH and GPG keys), then enable via a branch ruleset with
      "Require signed commits". Agent-made commits are unsigned today and would be blocked by it.
- [ ] **More required checks** (`bench`, `fuzz (…)`, CodeQL): add once their names have stayed stable for a
      few weeks; `bench` in particular can flake on runner variance.
- [ ] **Bug bounty:** none at this time (`SECURITY.md` says so). Revisit when volume justifies a platform.

## Release self-scan gate

Every release (`release.yml`) now runs the just-built binary on this repository before publishing, failing the
release on high or critical findings:

- `securenetes cicd .github/workflows --fail-on high` — the workflows themselves (action pinning, permissions,
  secrets usage).
- `securenetes scan deploy --fail-on high` — the deployment manifests this repo ships. Known mediums today:
  SN027 and SN036 in `deploy/` (customer templates; the image is the documented `YOUR_ORG` placeholder).
- `govulncheck` (pinned) over all Go packages: Go modules are this repo's only dependencies. The npm, Composer
  and pip files under `examples/deps` are test fixtures, vulnerable on purpose, so no deps check runs over them
  (offline it would check no advisory at all, and online it would always fail).

Not yet covered: secrets-in-history scanning (task T38, not built yet). Until T38 lands, the gate makes no
claim about history — push protection (above) is the current control there.

## Ceremony record

Fill one row per key generation/rotation. Never write key material in this table.

| Date | Key | Kid | Generated by | Witness | Storage | Backup shares |
|---|---|---|---|---|---|---|
| | licence (`SN1`) | `sn-2026-12` (in `PublicKeys`) | | | | |
