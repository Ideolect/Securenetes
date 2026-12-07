"""`securenetes on`: the core loop in one command.

Switch the plugin on and it:
  1 ANALYZE  works out what kind of infrastructure this is (detect.py)
  2 SELECT   switches on the packs that fit (and shows packs that wait for a collector)
  3 SCAN     finds the holes with every selected pack
  4 HEAL     writes tested fixes to a copy (never the originals yet)
  5 MIRROR   tests attack and heal on a duplicate: the real Kubernetes API server twin and Docker duplicates
  6 LOCK     locks every rule the heal closed, so the hole can never come back
  7 APPLY    only with --apply and only when the mirror passed: the same heal goes to the real files

Plan limits decide how far it goes (Free: analyze, select, scan, and a preview of the heal).
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import cicd, deps, detect
from .fixer import fix_docs, write_docs, write_in_place
from .loader import load_docs
from .rules import scan
from .switch import load_lock, lockable, save_lock


@dataclass
class Stage:
    name: str
    status: str          # done | skipped | failed | locked (needs a higher plan)
    summary: str
    detail: list[str] = field(default_factory=list)


@dataclass
class Run:
    profile: str = ""
    packs: dict = field(default_factory=dict)
    stages: list[Stage] = field(default_factory=list)
    mirror_passed: bool | None = None     # None = no mirror ran
    applied: bool = False

    def add(self, *a, **kw) -> Stage:
        s = Stage(*a, **kw)
        self.stages.append(s)
        return s

    def to_dict(self) -> dict:
        return {"profile": self.profile, "packs": self.packs, "mirror_passed": self.mirror_passed,
                "applied": self.applied,
                "stages": [{"name": s.name, "status": s.status, "summary": s.summary, "detail": s.detail}
                           for s in self.stages]}


def _twin_context(wanted: str | None) -> str | None:
    """The mirror's kube context: the one asked for, else `sn-mirror` if this machine has it."""
    if wanted:
        return wanted
    if not shutil.which("kubectl"):
        return None
    out = subprocess.run(["kubectl", "config", "get-contexts", "-o", "name"], capture_output=True, text=True,
                         timeout=20, check=False)
    return "sn-mirror" if "sn-mirror" in out.stdout.split() else None


def run(paths: list[str], ent, out: Path, twin_context: str | None = None, docker: str | None = None,
        apply: bool = False, online: bool = False, lock_path: str | None = None) -> Run:
    r = Run()
    allowed = {f: ent.allows(f) for f in ("fix", "lock", "mirror")}

    # 1 ANALYZE + 2 SELECT
    prof = detect.detect(paths)
    r.profile = prof.size
    for pack, evidence in prof.packs.items():
        r.packs[pack] = {"status": "on" if pack in detect.SCANNABLE else "collector needed",
                         "evidence": evidence[:3]}
        if pack in detect.COLLECTOR:
            r.packs[pack]["collector"] = detect.COLLECTOR[pack]
    if not prof.packs:
        r.add("analyze", "failed", "nothing Securenetes can read here (Kubernetes YAML, pipelines, lockfiles, "
                                   "Terraform, AD exports)")
        return r
    r.add("analyze", "done", f"infra profile {prof.size}: " + ", ".join(sorted(prof.packs)))
    on = [p for p, v in r.packs.items() if v["status"] == "on"]
    r.add("select", "done", "packs on: " + (", ".join(on) or "none") +
          ("; waiting for a collector: " + ", ".join(p for p in r.packs if p not in on) if len(on) < len(r.packs) else ""))

    # 3 SCAN
    docs = load_docs(paths) if "kubernetes" in prof.packs else []
    k8s_before = scan(docs) if docs else []
    pipes = cicd.load_pipelines(paths) if "cicd" in prof.packs else []
    ci_before = cicd.scan_pipelines(pipes) if pipes else []
    lookup = None if online else (lambda pkgs: {})
    dep_before, dep_pkgs, dep_hits = deps.scan_dependencies(paths, lookup=lookup) if "deps" in prof.packs \
        else ([], [], {})
    r.add("scan", "done", f"{len(k8s_before)} Kubernetes, {len(ci_before)} CI/CD, {len(dep_before)} dependency holes"
          + ("" if online or "deps" not in prof.packs else " (advisories not checked: add --online)"))

    # 4 HEAL (to a copy)
    fixable = sum(f.fixable for f in k8s_before)
    if not allowed["fix"]:
        r.add("heal", "locked", f"{fixable} Kubernetes holes can be healed automatically: Startup plan and up")
        return r
    out.mkdir(parents=True, exist_ok=True)
    fixed_docs, rep = fix_docs(docs) if docs else ([], None)
    if docs:
        write_docs(fixed_docs, out / "kubernetes")
    ci_fixed, ci_closed, _ = cicd.fix_pipelines(pipes) if pipes else ([], [], [])
    for p in ci_fixed:
        dest = out / "cicd" / Path(p["path"]).name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(cicd.dump_pipeline(p))
    k8s_after = scan(fixed_docs) if docs else []
    r.add("heal", "done", f"healed {len(rep.fixed) if rep else 0} Kubernetes and {len(ci_closed)} CI/CD holes in "
          f"{out}; {len(rep.manual) if rep else 0} need a person", [f"{f.rule_id} {f.resource}" for f in
                                                                        (rep.manual if rep else [])][:10])

    # 4b DEFEND: runtime defences that fight the attack while the fix is reviewed
    runtime = []
    if docs:
        import yaml
        from .respond import plan as respond_plan
        runtime = respond_plan(docs)["objects"]
        by_mode: dict[str, list] = {}
        for o in runtime:
            by_mode.setdefault(o["metadata"]["annotations"]["securenetes.io/autonomy"], []).append(o)
        (out / "runtime").mkdir(parents=True, exist_ok=True)
        for mode, objs in by_mode.items():
            (out / "runtime" / f"{mode}.yaml").write_text(yaml.safe_dump_all(objs, sort_keys=False))
        r.add("defend", "done", f"{len(runtime)} runtime defences in {out / 'runtime'} (auto.yaml only blocks or "
              "watches; audit/approval need review)",
              [f"{mode}: {len(objs)}" for mode, objs in sorted(by_mode.items())])

    # 5 MIRROR
    if not allowed["mirror"]:
        r.add("mirror", "locked", "testing the heal on a duplicate (API-server twin + Docker attack/heal): "
                                  "Business plan and up")
    else:
        results, detail = [], []
        ctx = _twin_context(twin_context)
        if docs and ctx:
            from .mirror import KubectlTwin
            twin = KubectlTwin(ctx)
            ok, msg = twin.prepare(docs)
            ok = ok and twin.dry_run(fixed_docs)[0] if ok else False
            manual_only = False
            if not ok:   # refusals caused only by holes a person must fix are not a failed heal
                _, msg = twin.dry_run(fixed_docs)
                bad = [ln for ln in msg.splitlines() if "Error" in ln or "would violate" in ln]
                manual_only = bool(bad) and all("hostPath" in ln for ln in bad)
            results.append(ok or manual_only)
            detail.append(f"API-server twin ({ctx}): " + ("healed manifests accepted" if ok else
                          "healed manifests accepted; still refused for a hole a person must fix (hostPath)"
                          if manual_only else "REFUSED: " + msg[-300:]))
            if runtime:
                crds = Path(__file__).resolve().parents[1] / "tools" / "crds"
                if crds.is_dir():
                    twin.install_crds(crds)
                rok, rmsg = twin.dry_run(runtime)
                results.append(rok)
                detail.append(f"API-server twin: {len(runtime)} runtime defences " +
                              ("accepted by the real schemas" if rok else "REFUSED: " + rmsg[-300:]))
        if docs:
            try:
                from .dockermirror import DockerMirror, prove
                m = DockerMirror(docker)
                if m.available():
                    with m as dm:
                        proofs = prove(docs, dm)
                    results.append(all(p.proven for p in proofs))
                    detail += [f"{'PROVEN' if p.proven else 'HOLD'} {p.target} {p.hole}: attack {p.attack_before}"
                               f" -> {p.attack_after}, health {p.health_after}" for p in proofs]
                else:
                    detail.append("Docker mirror: docker daemon not reachable")
            except FileNotFoundError:
                detail.append("Docker mirror: docker not installed")
        if not results:
            r.add("mirror", "skipped", "no mirror on this machine: run engine/tools/mirror-plane.sh start and/or "
                                       "install Docker, then run again", detail)
        else:
            r.mirror_passed = all(results)
            r.add("mirror", "done" if r.mirror_passed else "failed",
                  "heal proven on the duplicate" if r.mirror_passed else "the duplicate refused part of the heal",
                  detail)

    # 6 LOCK
    if not allowed["lock"]:
        r.add("lock", "locked", "locking closed holes so they never come back: Startup plan and up")
    else:
        closed = lockable(k8s_before + ci_before, k8s_after + cicd.scan_pipelines(ci_fixed))
        lp = lock_path or str(out / ".securenetes-lock.json")
        save_lock(closed | load_lock(lp), lp)
        r.add("lock", "done", f"locked {len(closed)} rules in {lp}: a new change that brings one back fails",
              sorted(closed))

    # 7 APPLY
    if not apply:
        r.add("apply", "skipped", f"review {out}, then run again with --apply to heal the real files")
    elif r.mirror_passed is not True:
        r.add("apply", "failed", "not applied: the heal must pass the mirror first (start the mirror and run again)")
    else:
        changed = {f.source for f in rep.fixed} if rep else set()
        written = write_in_place([d for d in fixed_docs if d.get("_source") in changed]) if docs else []
        for p in ci_fixed:
            if p["path"] in {f.source for f in ci_closed}:
                Path(p["path"]).write_text(cicd.dump_pipeline(p))
                written.append(Path(p["path"]))
        r.applied = True
        r.add("apply", "done", f"healed {len(written)} real files (proven in the mirror first)",
              [str(p) for p in written])
    return r
