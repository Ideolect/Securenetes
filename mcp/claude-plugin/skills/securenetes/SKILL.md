---
name: securenetes
description: Use when the person asks to secure, harden, audit or heal their infrastructure, repo, Kubernetes YAML, CI/CD pipelines, dependencies, Linux hosts or AWS account, or asks what is open to attackers. Runs the Securenetes MCP tools in the right order.
---

# Securenetes

Securenetes finds the holes in infrastructure, proves each heal on a duplicate (never the live system) and locks
it. Its tools are the `securenetes_*` MCP tools of this plugin.

## Order

1. `securenetes_auto` on the repo root: which packs fit, how many holes each sees, which need a collector.
2. The pack tools for the detail: `securenetes_scan` (Kubernetes, databases), `securenetes_cicd`,
   `securenetes_deps`. For a live Linux host or AWS account, `securenetes_collect` first (read-only).
3. `securenetes_intel` for the ATT&CK view and the layered heal plan; with attack tool names it gives one plan
   against all of them together.
4. `securenetes_on` for the whole loop into a copy (heal, runtime defences, mirror, lock), and
   `securenetes_prove` to attack, heal and re-attack the duplicates in Docker.
5. `securenetes_coverage` when the person asks what Securenetes covers.

## Rules

- Lead every answer with **SOLUTION:**, then the problem.
- Never change real files or live systems. No tool applies anything; give the person the exact command, e.g.
  `securenetes on . --apply` or `sh heal-aws-123456789012.sh --apply`, and say it runs only after the mirror passed.
- Report what a tool says it could not read ("collector needed", "unread", "NOT RUN") as not covered, never as safe.
- If a tool answers that the plan does not include something, say which plan does and stop.
