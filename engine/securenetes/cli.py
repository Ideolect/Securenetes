"""securenetes command line.

  securenetes scan   PATH...            findings + attack paths (solution first)
  securenetes fix    PATH... -o OUT     patched YAML + regression test
  securenetes switch OLD NEW            what a change added, removed, or brought back
  securenetes lock   BEFORE AFTER       lock rules that a fix fully removed
  securenetes viz    PATH... -o FILE    HTML attack graph report
  securenetes gate   [--port --cert --key]   admission webhook server
  securenetes license status|activate|pull    plan this machine is on
  securenetes coverage                        OWASP Kubernetes Top 10 scoreboard
  securenetes intel  PATH... [--tool NAME]    how an attacker would use your holes, and the heal
  securenetes intel  --tools                  red-team tool coverage (A-poc/RedTeam-Tools)
  securenetes chokepoints PATH...             fewest fixes that cut every attack path
  securenetes knowledge build [--scan --import]  build the knowledge index
  securenetes ask "QUESTION"                  answer from the index, fixes first
  securenetes mirror PATH -o OUT              canaried copy of manifests for the twin
  securenetes verify PATH [--twin-context C]  dual-gate check of the heal before it ships
  securenetes cicd PATH [--fix -o OUT]        CI/CD pipeline holes (GitHub Actions, GitLab CI)
  securenetes report --k8s P --cicd P         Markdown PR report, solution first
  securenetes deps PATH [--fix]               vulnerable npm / composer / pip packages (OSV)

Paid features are unlocked by a signed licence (see license.py); without one
you are on the Free plan. Exit code 4 = your plan does not include that.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__, images
from . import cicd, deps, report
from .chokepoints import choke_points
from .plans import cheapest_plan_with
from .knowledge import DEFAULT_DB, Knowledge
from .mirror import KubectlTwin, canary, verify_heal
from .coverage import report as coverage_report
from .intel import engine as intel
from .intel.tools import SOURCE
from .fixer import fix_docs, regression_test_source, write_docs, write_in_place
from .graph import attack_paths, build_graph
from .license import DEFAULT_PATH, LicenseError, NotEntitled, load_entitlement, save_token, verify
from .loader import load_docs as _load_docs
from .rules import SEVERITY_ORDER, at_or_above, scan
from .switch import LOCK_FILE, compare, load_lock, lockable, save_lock
from .visualize import render
from .webhook import serve

LEVELS = list(SEVERITY_ORDER)
EXIT_NOT_ENTITLED = 4

_ent = None  # Entitlement for this run, set in main()


def load_docs(paths):
    docs = _load_docs(paths)
    _ent.check_limit("max_resources", len(docs))
    return docs


def _print_findings(findings, out=None):
    out = out or sys.stdout
    for f in findings:
        print(f"[{f.severity.upper():8}] {f.rule_id} {f.resource}", file=out)
        print(f"    SOLUTION: {f.solution}", file=out)
        print(f"    problem:  {f.detail}", file=out)


def cmd_scan(a) -> int:
    _ent.require("scan")
    if a.json:
        _ent.require("json")
    if a.cve:
        if not images.trivy_available():
            raise NotEntitled("SOLUTION: install Trivy (https://trivy.dev) or drop --cve.\n"
                              "    problem:  --cve needs the trivy binary on PATH.")
        images.use(images.trivy)
    docs = load_docs(a.paths)
    findings = scan(docs)
    paths = attack_paths(build_graph(docs))
    if a.json:
        print(json.dumps({"findings": [f.to_dict() for f in findings], "attack_paths": paths}, indent=2))
    else:
        _print_findings(findings)
        print(f"\n{len(findings)} findings in {len(docs)} resources.")
        if paths:
            print(f"\n{len(paths)} attack paths from the internet:")
            for p in paths:
                print("  " + " -> ".join(p))
    locked = load_lock(a.lock)
    regress = [f for f in findings if f.rule_id in locked]
    if regress:
        print(f"\nREGRESSION: {len(regress)} findings of locked rules came back.", file=sys.stderr)
        return 3
    return 2 if a.fail_on and at_or_above(findings, a.fail_on) else 0


def cmd_fix(a) -> int:
    _ent.require("fix")
    docs = load_docs(a.paths)
    fixed, rep = fix_docs(docs)
    out = Path(a.out)
    if a.in_place:
        changed = {f.source for f in rep.fixed}
        for p in write_in_place([d for d in fixed if d.get("_source") in changed]):
            print(f"fixed in place {p}")
    else:
        for p in write_docs(fixed, out):
            print(f"wrote {p}")
    out.mkdir(parents=True, exist_ok=True)
    test_file = out / "test_securenetes_regression.py"
    test_file.write_text(regression_test_source(rep))
    print(f"wrote {test_file}")
    print(f"\nfixed and verified: {len(rep.fixed)}   fix failed: {len(rep.failed)}   needs manual work: {len(rep.manual)}")
    if rep.manual:
        print("\nManual fixes (solution first):")
        _print_findings(rep.manual)
    return 1 if rep.failed else 0


def cmd_switch(a) -> int:
    _ent.require("switch")
    old, new = scan(load_docs([a.old])), scan(load_docs([a.new]))
    rep = compare(old, new, load_lock(a.lock))
    print(f"switch: {len(rep.new)} new holes, {len(rep.resolved)} closed, {len(rep.unchanged)} unchanged")
    if rep.new:
        print("\nNew holes (solution first):")
        _print_findings(rep.new)
    if rep.regressions:
        print("\nREGRESSION: locked rules fired again:")
        _print_findings(rep.regressions)
        return 3
    return 2 if a.fail_on and at_or_above(rep.new, a.fail_on) else 0


def cmd_lock(a) -> int:
    _ent.require("lock")
    rules = lockable(scan(load_docs([a.before])), scan(load_docs([a.after]))) | load_lock(a.lock)
    save_lock(rules, a.lock)
    print(f"locked {len(rules)} rules in {a.lock}: {', '.join(sorted(rules)) or 'none'}")
    return 0


def cmd_viz(a) -> int:
    _ent.require("viz")
    docs = load_docs(a.paths)
    g = build_graph(docs)
    Path(a.out).write_text(render(g, scan(docs), attack_paths(g)))
    print(f"wrote {a.out}")
    return 0


def cmd_gate(a) -> int:
    _ent.require("gate")
    serve(a.port, a.cert, a.key, a.block_level, load_lock(a.lock), entitlement=_ent)
    return 0


def cmd_cicd(a) -> int:
    _ent.require("scan")
    pipes = cicd.load_pipelines(a.paths)
    if a.fix:
        _ent.require("fix")
        fixed, closed, after = cicd.fix_pipelines(pipes)
        out = Path(a.out)
        changed = {f.source for f in closed}
        for p in fixed:
            if a.in_place:
                if p["path"] in changed:
                    Path(p["path"]).write_text(cicd.dump_pipeline(p))
                    print(f"fixed in place {p['path']}")
                continue
            name = Path(p["path"]).name
            dest = out / ".github" / "workflows" / name if ".github/workflows" in p["path"] else out / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(cicd.dump_pipeline(p))
            print(f"wrote {dest}")
        manual = after
        print(f"\nfixed and verified: {len(closed)}   still open (manual): {len(manual)}")
        if manual:
            print("\nManual fixes (solution first):")
            _print_findings(manual)
        return 0
    findings = cicd.scan_pipelines(pipes)
    if a.json:
        print(json.dumps({"pipelines": [p["path"] for p in pipes], "findings": [f.to_dict() for f in findings]},
                         indent=2))
    else:
        _print_findings(findings)
        print(f"\n{len(findings)} findings in {len(pipes)} pipeline files.")
    return 2 if a.fail_on and at_or_above(findings, a.fail_on) else 0


def cmd_deps(a) -> int:
    _ent.require("scan")
    lookup = (lambda pkgs: {}) if a.offline else None
    findings, pkgs, hits = deps.scan_dependencies(a.paths, lookup=lookup)
    if a.offline:
        print(f"offline: found {len(pkgs)} pinned packages; advisories were not checked.", file=sys.stderr)
    if a.fix:
        _ent.require("fix")
        for f in deps.fix_requirements(findings, pkgs, hits):
            print(f"bumped pins in {f}")
        after, _, _ = deps.scan_dependencies(a.paths, lookup=lambda p: hits)
        fixed = len(findings) - len(after)
        print(f"fixed and verified: {fixed}   still open (manual): {len(after)}")
        findings = after
    if a.json:
        print(json.dumps({"packages": len(pkgs), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        _print_findings(findings)
        print(f"\n{len(findings)} vulnerable dependencies in {len(pkgs)} pinned packages.")
    return 2 if a.fail_on and at_or_above(findings, a.fail_on) else 0


def cmd_auto(a) -> int:
    """Detect what kind of infrastructure this is and run every pack that fits."""
    _ent.require("scan")
    from . import detect
    prof = detect.detect(a.paths)
    res = detect.run(a.paths, prof, online=a.online)
    if a.json:
        _ent.require("json")
        res["evidence"] = prof.packs
        print(json.dumps(res, indent=2))
        return 0
    if not prof.packs:
        print("SOLUTION: point auto at the repo root (Kubernetes YAML, pipelines, lockfiles, Terraform, AD exports).")
        return 0
    print(f"SOLUTION: run the packs below; infra profile looks like: {res['profile']}")
    for pack, info in res["packs"].items():
        if info.get("status") == "collector needed":
            print(f"  {pack:<11} detected -> heal plan ready ({info['techniques']} techniques, "
                  f"{info['heal_steps']} heal steps); detection needs: {info['collector']}")
        else:
            print(f"  {pack:<11} " + ", ".join(f"{k}={v}" for k, v in info.items()))
    if "databases" in prof.packs:
        print(f"  databases   found in the cluster: {', '.join(Path(x).name for x in prof.packs['databases'])}")
    return 0


def cmd_respond(a) -> int:
    """Fight back live: runtime defences for every open technique, quarantine and respawn for compromised workloads."""
    _ent.require("gate")
    import yaml
    from . import respond
    docs = load_docs(a.paths)
    try:
        p = respond.plan(docs, compromised=a.compromised)
    except KeyError as e:
        raise NotEntitled(f"SOLUTION: name a workload as Kind/namespace/name, e.g. Deployment/shop/web.\n"
                          f"    problem:  {e} is not a workload in these manifests.") from None
    checked = "not checked (pass --twin-context to validate on the mirror first)"
    if a.twin_context:
        twin = KubectlTwin(a.twin_context)
        crds = Path(__file__).resolve().parents[1] / "tools" / "crds"
        if crds.is_dir():
            twin.install_crds(crds)
        twin.prepare(docs)
        ok, msg = twin.dry_run(p["objects"])
        if not ok:
            raise NotEntitled(f"SOLUTION: do not apply; the mirror refused these defences.\n    problem:  {msg[-600:]}")
        checked = f"accepted by the mirror's real API server ({a.twin_context})"
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    groups: dict[str, list[dict]] = {}
    for o in p["objects"]:
        groups.setdefault(o["metadata"]["annotations"]["securenetes.io/autonomy"], []).append(o)
    for autonomy, objs in groups.items():
        (out / f"{autonomy}.yaml").write_text(yaml.safe_dump_all(objs, sort_keys=False))
    if p["respond"]:
        (out / "respawn-plan.json").write_text(json.dumps(p["respond"], indent=2))
    if a.json:
        print(json.dumps({**p, "validated": checked}, indent=2))
        return 0
    print(f"SOLUTION: apply {out / 'auto.yaml'} now (it only blocks or watches); review audit.yaml and approval.yaml.")
    for autonomy in ("auto", "audit", "approval"):
        objs = groups.get(autonomy, [])
        if objs:
            counts: dict[str, int] = {}
            for o in objs:
                counts[o["kind"]] = counts.get(o["kind"], 0) + 1
            print(f"  {autonomy:8} {len(objs):3} objects  (" + ", ".join(f"{k} {n}" for k, n in sorted(counts.items())) + ")")
    for r in p["respond"]:
        print(f"  respawn  {r['workload']} [approval]: " + " -> ".join(r["steps"]))
    print(f"  validation: {checked}")
    return 0


def cmd_prove(a) -> int:
    """Duplicate databases and internet-facing apps in Docker; attack, heal, attack again, check health."""
    _ent.require("mirror")
    from .dockermirror import DockerMirror, prove
    docs = load_docs(a.paths)
    try:
        mirror = DockerMirror(a.docker)
    except FileNotFoundError as exc:
        raise NotEntitled("SOLUTION: install Docker (or pass --docker 'sudo docker') to run the mirror.\n"
                          f"    problem:  {exc}") from None
    if not mirror.available():
        raise NotEntitled("SOLUTION: start the Docker daemon, then run prove again.\n"
                          "    problem:  docker is installed but not reachable.")
    with mirror as m:
        proofs = prove(docs, m, waf=not a.no_waf)
    if a.json:
        print(json.dumps([p.to_dict() for p in proofs], indent=2))
        return 0 if all(p.proven for p in proofs) else 1
    if not proofs:
        print("SOLUTION: nothing to prove here: no database without auth and no internet-facing web workload.")
        return 0
    good = sum(p.proven for p in proofs)
    print(f"SOLUTION: ship the {good} proven heal(s); hold the rest. Mirror: real containers, canary passwords, "
          f"isolated network, removed after the run.")
    for p in proofs:
        mark = "PROVEN" if p.proven else "HOLD  "
        print(f"  {mark} {p.target:28} {p.hole:38} attack {p.attack_before} -> {p.attack_after}, "
              f"health {p.health_after}  | heal: {p.heal}")
    return 0 if good == len(proofs) else 1


def cmd_on(a) -> int:
    """Switch Securenetes on: analyze, select packs, scan, heal, test in the mirror, lock, apply."""
    _ent.require("scan")
    from . import onboard
    r = onboard.run(a.paths, _ent, Path(a.out), twin_context=a.twin_context, docker=a.docker,
                    apply=a.apply, online=a.online, lock_path=a.lock)
    if a.json:
        print(json.dumps(r.to_dict(), indent=2))
    else:
        first = next((s for s in r.stages if s.status in ("failed", "locked")), None)
        if r.applied:
            print("SOLUTION: done. The heal passed the mirror and is now in your real files; holes are locked.")
        elif first and first.status == "locked":
            print(f"SOLUTION: {first.summary}. Upgrade with `securenetes license` or see /pricing.")
        elif first:
            print(f"SOLUTION: {first.summary}.")
        else:
            print(f"SOLUTION: review the heal in {a.out}, then run `securenetes on {' '.join(a.paths)} --apply`.")
        marks = {"done": "OK  ", "skipped": "--  ", "failed": "FAIL", "locked": "PLAN"}
        for s in r.stages:
            print(f"  {marks[s.status]} {s.name:8} {s.summary}")
            for d in s.detail[:8]:
                print(f"             {d}")
    if any(s.status == "failed" for s in r.stages):
        return 1
    return 0


def cmd_report(a) -> int:
    _ent.require("scan")
    if not a.k8s and not a.cicd and not a.deps:
        raise NotEntitled("SOLUTION: pass --k8s, --cicd and/or --deps PATH.\n    problem:  nothing to report on.")
    md, findings = report.build(a.k8s, a.cicd, with_paths=_ent.allows("chokepoints"),
                                on_docs=lambda docs: _ent.check_limit("max_resources", len(docs)),
                                deps_paths=a.deps)
    if a.out:
        Path(a.out).write_text(md)
        print(f"wrote {a.out}")
    else:
        print(md)
    locked = load_lock(a.lock)
    if any(f.rule_id in locked for f in findings):
        print("REGRESSION: a locked rule came back.", file=sys.stderr)
        return 3
    return 2 if a.fail_on and at_or_above(findings, a.fail_on) else 0


def cmd_coverage(a) -> int:
    if a.cicd:
        rows = cicd.coverage()
        if a.json:
            print(json.dumps(rows, indent=2))
            return 0
        covered = sum(1 for r in rows if r["rules"])
        print(f"OWASP Top 10 CI/CD Security Risks: {covered}/{len(rows)} risks covered by pipeline rules\n")
        for r in rows:
            print(f"{'OK ' if r['rules'] else '-- '}{r['risk']} {r['title']}\n     rules: {', '.join(r['rules']) or 'none'}"
                  + (f"\n     gap: {r['gap']}" if r["gap"] else ""))
        return 0
    rows = coverage_report()
    if a.json:
        print(json.dumps(rows, indent=2))
        return 0
    covered = sum(1 for r in rows if r["rules"])
    print(f"OWASP Kubernetes Top 10 (2022): {covered}/{len(rows)} risks covered\n")
    for r in rows:
        mark = "OK " if r["rules"] else "-- "
        fix = f"  auto-fix: {', '.join(r['auto_fix'])}" if r["auto_fix"] else ""
        print(f"{mark}{r['risk']} {r['title']}\n     rules: {', '.join(r['rules']) or 'none'}{fix}")
        if r["engine"]:
            print(f"     engine: {r['engine']}")
    return 0


def cmd_intel(a) -> int:
    _ent.require("intel")
    if a.heal and a.paths:
        from .intel.heal import STAGES, heal_plan
        open_ids = [r["id"] for r in intel.analyze(scan(load_docs(a.paths))) if r["status"] == "open"]
        plan = heal_plan(open_ids)
        if a.json:
            print(json.dumps(plan, indent=2))
            return 0
        print(f"Heal plan for {len(open_ids)} open techniques (close first, respond last):\n")
        for i, stage in enumerate(STAGES, 1):
            if plan[stage]:
                print(f"{i}. {stage.upper()}")
                for h in plan[stage]:
                    print(f"   - {h['tool']} [{h['autonomy']}]: {h['how']} ({h['technique']})")
        return 0
    if a.heal:
        from .intel.heal import layers_for
        rows = [{"technique": t.id, "name": t.name, "layers": layers_for(t.id)} for t in intel.TECHNIQUES]
        if a.json:
            print(json.dumps(rows, indent=2))
            return 0
        for r in rows:
            print(f"{r['technique']} {r['name']}")
            for h in r["layers"]:
                print(f"    {h['stage']:8} {h['autonomy']:8} {h['tool']} ({h['layer']}): {h['how']}")
        print(f"\n{sum(1 for r in rows if r['layers'])}/{len(rows)} techniques have heal layers.")
        return 0
    if a.tools:
        cov = intel.tool_coverage()
        if a.json:
            print(json.dumps(cov, indent=2))
            return 0
        print(f"{cov['unique_tools']} tools ({cov['source_entries']} entries) from {SOURCE}")
        for scope, n in sorted(cov["by_scope"].items(), key=lambda x: -x[1]):
            print(f"  {scope:11} {n}")
        print(f"\nTools with a heal plan: {cov['tools_with_heal_plan']}/{cov['unique_tools']}")
        print(f"Kubernetes tools also detected by Securenetes rules today: {len(cov['k8s_tools_fully_mapped'])}")
        packs = ", ".join(f"{p} {n}" for p, n in cov["catalog_packs"].items())
        print(f"Catalog packs (grow without code): {packs}; with heal plan: "
              f"{cov['catalog_tools_with_heal_plan']}/{cov['catalog_tools']}")
        for domain, names in cov["detection_waits_for_collector"].items():
            print(f"  detection waits for the {domain} collector: {len(names)} tools")
        return 0
    if not a.paths and not a.tool:
        raise NotEntitled("SOLUTION: give manifest folders, e.g. `securenetes intel k8s/`, or use --tools.\n"
                          "    problem:  nothing to analyse.")
    docs = load_docs(a.paths) if a.paths else []
    findings = scan(docs)
    if a.tool:
        from .intel.heal import heal_plan, layers_for
        try:
            reps = [intel.tool_report(name, findings) for name in a.tool]
        except KeyError as e:
            raise NotEntitled(f"SOLUTION: run `securenetes intel --tools --json` for known names.\n"
                              f"    problem:  unknown tool {e}.") from None
        open_ids = list(dict.fromkeys(t["id"] for r in reps for t in r["techniques"] if t["status"] != "blocked"))
        plan = heal_plan(open_ids)
        if a.json:
            print(json.dumps(reps[0] if len(reps) == 1 else {"tools": reps, "heal_plan": plan}, indent=2))
            return 0
        if len(reps) > 1:
            print(f"SOLUTION: one heal plan against {len(reps)} tools together "
                  f"({len(open_ids)} techniques not blocked yet), close first, respond last:")
            for i, stage in enumerate(s for s in plan if plan[s]):
                print(f"{i + 1}. {stage.upper()}")
                for h in plan[stage]:
                    print(f"   - {h['tool']} [{h['autonomy']}]: {h['how']} ({h['technique']})")
            print()
        for rep in reps:
            print(f"{rep['tool']} ({rep['tactic']}, scope: {rep['scope']})")
            for t in rep["techniques"]:
                _print_technique(t)
                if len(reps) == 1:
                    for h in layers_for(t["id"]):
                        print(f"    heal {h['stage']:8} {h['autonomy']:8} {h['tool']}: {h['how']}")
        return 0
    rows = intel.analyze(findings)
    g = build_graph(docs)
    labels = {(s, d): lbl for s, d, lbl in g.edges}
    paths = [{"path": p, "hops": intel.explain_path(p, labels)} for p in attack_paths(g)]
    if a.json:
        print(json.dumps({"techniques": rows, "attack_paths": paths}, indent=2))
        return 0
    open_ = [r for r in rows if r["status"] == "open"]
    print(f"{len(open_)} ATT&CK techniques are open in this infra "
          f"({sum(r['status'] == 'closed' for r in rows)} closed, {sum(r['status'] == 'gap' for r in rows)} not checked yet)\n")
    for t in open_:
        _print_technique(t)
    if paths:
        print("Attack paths, hop by hop:")
        for p in paths:
            print("  " + "  ->  ".join(
                [p["path"][0]] + [f"{h['to']} [{'/'.join(h['techniques']) or h['edge']}]" for h in p["hops"]]))
    return 0


def cmd_chokepoints(a) -> int:
    _ent.require("intel")
    docs = load_docs(a.paths)
    res = choke_points(build_graph(docs), scan(docs))
    if not _ent.allows("chokepoints") and res["paths"]:
        print(f"{len(res['actions'])} fix(es) would close all {res['paths']} attack paths.\n")
        plan = cheapest_plan_with("chokepoints")
        print(f"SOLUTION: upgrade to {plan.name} to see exactly which fixes, and apply them with `securenetes fix`.")
        return 0
    if a.json:
        print(json.dumps(res, indent=2))
        return 0
    if not res["paths"]:
        print("No attack paths from the internet: nothing to cut.")
        return 0
    acts = res["actions"]
    print(f"SOLUTION: {len(acts)} fix{'es' if len(acts) != 1 else ''} close all {res['paths']} attack paths:\n")
    for i, f in enumerate(acts, 1):
        tag = "auto-fix" if f["auto_fix"] else "manual"
        print(f"  {i}. {f['rule'] or 'link'} {f['resource']} ({tag}): {f['how']}")
    print("\nChoke points (most paths broken first):")
    for p in res["choke_points"]:
        print(f"  {p['edge'][0]} -[{p['link']}]-> {p['edge'][1]}: breaks {p['breaks_paths']} path(s), cost {p['cost']}")
    return 0


def cmd_knowledge(a) -> int:
    _ent.require("intel")
    kb = Knowledge(a.db)
    try:
        n = kb.build_core()
        if a.scan:
            n += kb.add_findings(scan(load_docs(a.scan)))
        for f in a.imports or []:
            n += kb.import_jsonl(f)
        print(f"knowledge index {a.db}: {n} items written; now holds {kb.stats()}")
    finally:
        kb.close()
    return 0


def cmd_ask(a) -> int:
    _ent.require("intel")
    if not Path(a.db).exists():
        raise NotEntitled("SOLUTION: run `securenetes knowledge build --scan k8s/` first.\n"
                          "    problem:  no knowledge index yet.")
    _ask_quota()
    kb = Knowledge(a.db)
    try:
        ans = kb.answer(" ".join(a.question))
    finally:
        kb.close()
    if a.json:
        print(json.dumps(ans, indent=2))
        return 0
    if not ans["fixes"]:
        print("No match in the index. Try other words (rule id, tool name, attack name).")
        return 0
    print("SOLUTION:")
    for f in ans["fixes"][:6]:
        flags = ("OPEN IN YOUR INFRA, " if f["open_in_your_infra"] else "") + ("auto-fix" if f["auto_fix"] else "manual")
        print(f"  {f['rule']} ({flags}): {f['solution']}")
    if ans["techniques"]:
        print(f"\nattack techniques: {', '.join(ans['techniques'])}")
    if ans["tools"]:
        print(f"tools that do this: {', '.join(ans['tools'][:8])}")
    if ans["findings"]:
        print(f"seen in your infra: {'; '.join(ans['findings'][:5])}")
    print(f"sources: {', '.join(ans['sources'])}")
    return 0


def _ask_quota() -> None:
    """Free plan: a few answers a day (counted on this machine)."""
    cap = int(_ent.limits.get("ask_per_day", 0) or 0)
    if not cap:
        return
    f = DEFAULT_PATH.parent / "ask-count"
    today = time.strftime("%Y-%m-%d")
    day, used = (f.read_text().split() + ["", "0"])[:2] if f.exists() else ("", "0")
    used = int(used) if day == today and used.isdigit() else 0
    if used >= cap:
        raise NotEntitled(f"SOLUTION: upgrade for unlimited answers, or ask again tomorrow.\n"
                          f"    problem:  the {_ent.plan} plan includes {cap} answers a day.")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(f"{today} {used + 1}\n")


def cmd_mirror(a) -> int:
    _ent.require("mirror")
    import os
    docs = load_docs(a.paths)
    safe, where = canary(docs, os.urandom(32))
    out = Path(a.out)
    for p in write_docs(safe, out):
        print(f"wrote {p}")
    (out / "canaries.json").write_text(json.dumps(where, indent=2))
    print(f"\n{len(where)} secret values replaced by canaries (map in {out / 'canaries.json'}).")
    print("Deploy this folder to the twin only. No real secret value is in it.")
    return 0


def cmd_verify(a) -> int:
    _ent.require("mirror")
    import os
    docs = load_docs(a.paths)
    fixed, rep = fix_docs(docs)
    paths = attack_paths(build_graph(docs))
    twin = None
    if a.twin_context:
        try:
            twin = KubectlTwin(a.twin_context)
        except (ValueError, FileNotFoundError) as exc:
            raise NotEntitled(f"SOLUTION: install kubectl and pass the twin cluster's context "
                              f"(engine/tools/mirror-plane.sh start gives one: sn-mirror).\n"
                              f"    problem:  {exc}") from None
        ok, msg = twin.prepare(docs)
        if not ok:
            raise NotEntitled(f"SOLUTION: check that the twin is up (kubectl --context {a.twin_context} get ns).\n"
                              f"    problem:  could not prepare namespaces in the twin: {msg[-300:]}")
    v = verify_heal(docs, fixed, paths[0] if paths else [], os.urandom(32), twin=twin, prober=None,
                    static_ok=not rep.failed)
    if a.json:
        print(json.dumps(v.to_dict(), indent=2))
    else:
        print(f"{'SHIP' if v.ship else 'HOLD'}: proof={v.proof}  T0={v.t0_static}  T1={v.t1_dry_run}  "
              f"exploit_retest={v.exploit_retest}  health={v.health}")
        for n in v.notes:
            print(f"  note: {n}")
    return 0 if v.ship else 1


def _print_technique(t) -> None:
    head = f"[{t['status'].upper():6}] {t['id']} {t['name']} ({t['tactic']})"
    print(head)
    if t["status"] == "open":
        print(f"    HEAL:     auto-fix {', '.join(t['heal_auto'])} (`securenetes fix`)" if t["heal_auto"] else
              "    HEAL:     manual fixes below")
        for m in t["heal_manual"]:
            print(f"              {m['rule']}: {m['solution']}")
        print(f"    attacker: {t['approach']}")
        print(f"    enabled by: " + "; ".join(f"{e['rule']} {e['resource']}" for e in t["enabled_by"][:4])
              + (" ..." if len(t["enabled_by"]) > 4 else ""))
        if t["tools"]:
            print(f"    tools:    {', '.join(t['tools'][:6])}")
        print(f"    detect:   {t['detect']}")
        for h in t.get("heal_layers", []):
            if h["tool"] not in ("Securenetes fix",):
                print(f"    layer:    {h['tool']} [{h['layer']}, {h['mode']}, {h['autonomy']}]: {h['how']}")
    elif t["status"] == "gap":
        print(f"    not checked yet: {t['gap']}")
    print()


def cmd_license(a) -> int:
    if a.action == "activate":
        token = a.token if a.token.startswith("SN1.") else Path(a.token).read_text()
        try:
            print(f"licence saved to {save_token(token)}")
        except LicenseError as exc:
            print(f"SOLUTION: copy the full licence again from your Securenetes account.\n    problem:  {exc}",
                  file=sys.stderr)
            return EXIT_NOT_ENTITLED
        return cmd_license(argparse.Namespace(action="status", license=None))  # read back what was saved
    if a.action == "pull":
        return _pull(a)
    e = load_entitlement(getattr(a, "license", None))
    print(f"plan:     {e.plan}" + (f"   (tenant {e.tenant_name or e.tenant})" if e.paid else ""))
    if e.paid:
        print(f"expires:  {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(e.expires_at))}")
    print(f"features: {', '.join(sorted(e.features))}")
    limits = ", ".join(f"{k}={v or 'unlimited'}" for k, v in sorted(e.limits.items()))
    print(f"limits:   {limits}")
    if e.problem:
        print(f"note:     using Free because {e.problem}")
    return 0


def _pull(a) -> int:
    """Fetch this tenant's current licence from the billing server."""
    server = (a.server or os.environ.get("SECURENETES_BILLING_URL", "")).rstrip("/")
    key = os.environ.get("SECURENETES_API_KEY", "")
    if a.api_key_file:
        key = Path(a.api_key_file).read_text().strip()
    if not server or not key:
        print("SOLUTION: set SECURENETES_BILLING_URL and SECURENETES_API_KEY (or --server / --api-key-file).\n"
              "    problem:  don't know where to fetch the licence from.", file=sys.stderr)
        return EXIT_NOT_ENTITLED
    if not server.startswith("https://") and not server.startswith("http://127.0.0.1"):
        print("SOLUTION: use the https:// billing URL.\n    problem:  refusing to send the API key over plain HTTP.",
              file=sys.stderr)
        return EXIT_NOT_ENTITLED
    req = urllib.request.Request(f"{server}/v1/license", headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            token = json.loads(r.read(65536))["license"]
    except (urllib.error.URLError, KeyError, ValueError) as exc:
        print(f"SOLUTION: check the URL, API key and that your payment went through.\n    problem:  {exc}",
              file=sys.stderr)
        return EXIT_NOT_ENTITLED
    try:
        verify(token)
    except LicenseError as exc:
        print(f"SOLUTION: update Securenetes; the server's signing key is newer than this build.\n"
              f"    problem:  {exc}", file=sys.stderr)
        return EXIT_NOT_ENTITLED
    print(f"licence saved to {save_token(token, a.out)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="securenetes", description="Kubernetes holes, found and closed for good.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--lock", default=LOCK_FILE, help="regression lock file")
    p.add_argument("--license", help="licence token or file (default: $SECURENETES_LICENSE, then ~/.config)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan manifests")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=LEVELS, help="exit 2 if a finding is at or above this level")
    s.add_argument("--cve", action="store_true", help="also scan images for CVEs with Trivy (SN019)")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("intel", help="ATT&CK view: how attackers would use your holes, and the heal")
    s.add_argument("paths", nargs="*")
    s.add_argument("--tool", nargs="+", help="what red-team tools could do here (one or many), e.g. LinPEAS Responder mqtt-pwn")
    s.add_argument("--tools", action="store_true", help="coverage of the red-team tool list")
    s.add_argument("--heal", action="store_true", help="heal map: which open tools prevent / detect / respond")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_intel)

    s = sub.add_parser("chokepoints", help="fewest fixes that cut every attack path (min-cut)")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_chokepoints)

    s = sub.add_parser("knowledge", help="build the knowledge index")
    s.add_argument("action", choices=["build"])
    s.add_argument("--db", default=DEFAULT_DB)
    s.add_argument("--scan", nargs="+", help="also index findings from these manifests")
    s.add_argument("--import", dest="imports", nargs="+", help="JSONL of extra tool repos to index")
    s.set_defaults(func=cmd_knowledge)

    s = sub.add_parser("ask", help="ask the knowledge index; answer leads with fixes")
    s.add_argument("question", nargs="+")
    s.add_argument("--db", default=DEFAULT_DB)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_ask)

    s = sub.add_parser("mirror", help="write a canaried copy of the manifests for the twin")
    s.add_argument("paths", nargs="+")
    s.add_argument("-o", "--out", default="securenetes-mirror")
    s.set_defaults(func=cmd_mirror)

    s = sub.add_parser("verify", help="dual-gate check of the auto-fix before it ships")
    s.add_argument("paths", nargs="+")
    s.add_argument("--twin-context", help="kube context of the TWIN cluster (never production)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("cicd", help="scan CI/CD pipelines (GitHub Actions, GitLab CI)")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=LEVELS)
    s.add_argument("--fix", action="store_true", help="write patched pipelines (permissions, injection)")
    s.add_argument("-o", "--out", default="securenetes-fixed-ci")
    s.add_argument("--in-place", action="store_true", help="rewrite the original pipeline files")
    s.set_defaults(func=cmd_cicd)

    s = sub.add_parser("deps", help="vulnerable dependencies in npm / composer / pip lockfiles (OSV)")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=LEVELS)
    s.add_argument("--fix", action="store_true", help="bump pinned requirements.txt lines to the fixed version")
    s.add_argument("--offline", action="store_true", help="list packages only; no advisory lookup")
    s.set_defaults(func=cmd_deps)

    s = sub.add_parser("on", help="switch Securenetes on: analyze, pick packs, scan, heal, test in the mirror, lock")
    s.add_argument("paths", nargs="+")
    s.add_argument("--out", default="securenetes-healed", help="where the healed copy goes")
    s.add_argument("--twin-context", help="mirror kube context (default: sn-mirror when present)")
    s.add_argument("--docker", help="docker command for the Docker mirror, e.g. 'sudo docker'")
    s.add_argument("--online", action="store_true", help="check dependency advisories on OSV")
    s.add_argument("--lock", help="lock file (default: <out>/.securenetes-lock.json)")
    s.add_argument("--apply", action="store_true", help="heal the real files, only after the mirror passed")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_on)

    s = sub.add_parser("prove", help="attack, heal and re-attack real duplicates of the company in Docker")
    s.add_argument("paths", nargs="+")
    s.add_argument("--docker", help="docker command, e.g. 'sudo docker' (default: $SN_DOCKER or docker)")
    s.add_argument("--no-waf", action="store_true", help="skip the web attack / WAF scenario")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_prove)

    s = sub.add_parser("respond", help="fight back live: runtime defences, quarantine and respawn")
    s.add_argument("paths", nargs="+")
    s.add_argument("--compromised", nargs="+", default=[], help="workloads to quarantine, e.g. Deployment/shop/web")
    s.add_argument("--twin-context", help="mirror kube context; defences are validated there first")
    s.add_argument("--out", default="securenetes-respond")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_respond)

    s = sub.add_parser("auto", help="detect the infra type and switch on every pack that fits")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--online", action="store_true", help="also check dependency advisories on OSV")
    s.set_defaults(func=cmd_auto)

    s = sub.add_parser("report", help="Markdown report for a pull request (solution first)")
    s.add_argument("--k8s", nargs="+", help="Kubernetes manifest folders")
    s.add_argument("--cicd", nargs="+", help="repo root or pipeline files")
    s.add_argument("--deps", nargs="+", help="folders with package-lock.json / composer.lock / requirements*.txt")
    s.add_argument("-o", "--out", help="write Markdown here instead of stdout")
    s.add_argument("--fail-on", choices=LEVELS)
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("coverage", help="OWASP Kubernetes Top 10 coverage of the rules")
    s.add_argument("--json", action="store_true")
    s.add_argument("--cicd", action="store_true", help="OWASP Top 10 CI/CD Security Risks instead")
    s.set_defaults(func=cmd_coverage)

    s = sub.add_parser("fix", help="write patched manifests and a regression test")
    s.add_argument("paths", nargs="+")
    s.add_argument("-o", "--out", default="securenetes-fixed")
    s.add_argument("--in-place", action="store_true", help="rewrite the original files (for a fix pull request)")
    s.set_defaults(func=cmd_fix)

    s = sub.add_parser("switch", help="compare two versions of the infra")
    s.add_argument("old")
    s.add_argument("new")
    s.add_argument("--fail-on", choices=LEVELS)
    s.set_defaults(func=cmd_switch)

    s = sub.add_parser("lock", help="lock rules a fix removed completely")
    s.add_argument("before")
    s.add_argument("after")
    s.set_defaults(func=cmd_lock)

    s = sub.add_parser("viz", help="HTML attack graph")
    s.add_argument("paths", nargs="+")
    s.add_argument("-o", "--out", default="securenetes-report.html")
    s.set_defaults(func=cmd_viz)

    s = sub.add_parser("gate", help="run the admission webhook")
    s.add_argument("--port", type=int, default=8443)
    s.add_argument("--cert")
    s.add_argument("--key")
    s.add_argument("--block-level", choices=LEVELS, default="high")
    s.set_defaults(func=cmd_gate)

    s = sub.add_parser("license", help="show, activate or fetch the licence")
    lsub = s.add_subparsers(dest="action", required=True)
    lsub.add_parser("status")
    x = lsub.add_parser("activate")
    x.add_argument("token", help="licence token, or a file holding it")
    x = lsub.add_parser("pull")
    x.add_argument("--server", help="billing server URL (or $SECURENETES_BILLING_URL)")
    x.add_argument("--api-key-file", help="file with the tenant API key (or $SECURENETES_API_KEY)")
    x.add_argument("--out", help=f"where to save it (default {DEFAULT_PATH})")
    s.set_defaults(func=cmd_license)

    a = p.parse_args(argv)
    global _ent
    _ent = load_entitlement(a.license)
    try:
        return a.func(a)
    except NotEntitled as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_NOT_ENTITLED


if __name__ == "__main__":
    sys.exit(main())
