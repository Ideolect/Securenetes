"""CI/CD rule pack: pipeline holes, mapped to the OWASP Top 10 CI/CD Security Risks.

Same engine idea as the Kubernetes rules: deterministic checks, solution
first, auto-fix where it is safe, re-scan to verify. Reads GitHub Actions
workflows (.github/workflows/*.yml) and GitLab CI (.gitlab-ci.yml).

  securenetes cicd .                 findings for the repo's pipelines
  securenetes cicd . --fix -o out/   patched workflows (permissions, injection)
"""
from __future__ import annotations

import copy
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import yaml

from .rules import SEVERITY_ORDER, Finding

OWASP_CICD = {
    "CICD-SEC-1": "Insufficient Flow Control Mechanisms",
    "CICD-SEC-2": "Inadequate Identity and Access Management",
    "CICD-SEC-3": "Dependency Chain Abuse",
    "CICD-SEC-4": "Poisoned Pipeline Execution (PPE)",
    "CICD-SEC-5": "Insufficient PBAC (Pipeline-Based Access Controls)",
    "CICD-SEC-6": "Insufficient Credential Hygiene",
    "CICD-SEC-7": "Insecure System Configuration",
    "CICD-SEC-8": "Ungoverned Usage of 3rd Party Services",
    "CICD-SEC-9": "Improper Artifact Integrity Validation",
    "CICD-SEC-10": "Insufficient Logging and Visibility",
}


# ---------- loading ----------

def _load(text: str):
    doc = yaml.safe_load(text)
    if isinstance(doc, dict) and True in doc:   # YAML 1.1 reads the key `on:` as True
        doc = {("on" if k is True else k): v for k, v in doc.items()}
    return doc


def load_pipelines(paths) -> list[dict]:
    """Return [{'kind': 'github'|'gitlab', 'path': str, 'doc': dict}] for every pipeline file found."""
    files: list[tuple[str, Path]] = []
    for p in map(Path, paths):
        if p.is_file():
            kind = "gitlab" if p.name.endswith(".gitlab-ci.yml") or p.name == ".gitlab-ci.yml" else "github"
            files.append((kind, p))
            continue
        if not p.is_dir():
            continue
        for wf in sorted(p.rglob("*")):
            if wf.suffix in (".yml", ".yaml") and wf.parent.name == "workflows" and wf.parent.parent.name == ".github":
                files.append(("github", wf))
            elif wf.name == ".gitlab-ci.yml":
                files.append(("gitlab", wf))
    out = []
    for kind, f in files:
        try:
            doc = _load(f.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            print(f"securenetes: skipped {f}: not valid YAML ({exc.__class__.__name__})", file=sys.stderr)
            continue
        if isinstance(doc, dict):
            out.append({"kind": kind, "path": str(f), "doc": doc})
    return out


# ---------- helpers ----------

def _triggers(doc: dict) -> set[str]:
    on = doc.get("on")
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(map(str, on))
    if isinstance(on, dict):
        return set(map(str, on))
    return set()


def _jobs(doc: dict) -> dict:
    jobs = doc.get("jobs")
    return jobs if isinstance(jobs, dict) else {}


def _steps(job: dict) -> list[dict]:
    return [s for s in job.get("steps") or [] if isinstance(s, dict)]


def _gitlab_jobs(doc: dict) -> dict:
    reserved = {"stages", "variables", "include", "default", "workflow", "image", "services", "cache",
                "before_script", "after_script"}
    return {k: v for k, v in doc.items() if isinstance(v, dict) and k not in reserved and not str(k).startswith(".")}


def _scripts(job: dict) -> list[str]:
    out = []
    for k in ("before_script", "script", "after_script"):
        v = job.get(k)
        out.extend(v if isinstance(v, list) else [v] if v else [])
    return [str(x) for x in out]


UNTRUSTED = re.compile(
    r"\$\{\{\s*(github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|"
    r"review\.body|review_comment\.body|pages\.[^}]*page_name|commits[^}]*message|head_commit\.message|"
    r"head_commit\.author\.(email|name)|pull_request\.head\.ref|pull_request\.head\.label|"
    r"workflow_run\.head_branch)|github\.head_ref)\s*\}\}")
PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/")
SHA = re.compile(r"@[0-9a-f]{40}$")
CRED_NAME = re.compile(r"(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)", re.I)
LONG_LIVED_CLOUD = re.compile(r"secrets\.(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|"
                              r"AZURE_CREDENTIALS|AZURE_CLIENT_SECRET)\b")
PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b")
DEPLOY = re.compile(r"\b(kubectl\s+(apply|set|rollout)|helm\s+(upgrade|install)|terraform\s+apply|"
                    r"aws\s+ecs\s+update-service|gcloud\s+run\s+deploy)\b")
IMAGE_PUSH = re.compile(r"\bdocker\s+push\b|docker/build-push-action|\bpush:\s*true\b")
SIGNING = re.compile(r"\bcosign\b|attest-build-provenance|slsa-github-generator|\bnotation\s+sign\b")


def _text(obj) -> str:
    return yaml.safe_dump(obj, sort_keys=False) if not isinstance(obj, str) else obj


# ---------- rules ----------

def ci001_ppe(p):
    doc = p["doc"]
    if p["kind"] != "github" or not _triggers(doc) & {"pull_request_target", "workflow_run"}:
        return []
    hits = []
    for name, job in _jobs(doc).items():
        for s in _steps(job):
            if str(s.get("uses", "")).startswith("actions/checkout") and PR_HEAD.search(_text(s.get("with") or {})):
                hits.append(f"job '{name}' checks out untrusted PR code in a privileged pull_request_target/"
                            "workflow_run context (token and secrets exposed to the PR author)")
    return hits


def ci002_injection(p):
    if p["kind"] != "github":
        return []
    hits = []
    for name, job in _jobs(p["doc"]).items():
        for i, s in enumerate(_steps(job)):
            for m in UNTRUSTED.finditer(str(s.get("run", ""))):
                hits.append(f"job '{name}' step {i + 1} puts attacker-controlled {m.group(1)} straight into a shell")
            script = str((s.get("with") or {}).get("script", ""))
            for m in UNTRUSTED.finditer(script):
                hits.append(f"job '{name}' step {i + 1} puts attacker-controlled {m.group(1)} into github-script code")
    return hits


def ci003_permissions(p):
    if p["kind"] != "github":
        return []
    doc = p["doc"]
    top = doc.get("permissions")
    if top == "write-all":
        return ["workflow grants permissions: write-all to GITHUB_TOKEN"]
    hits = [f"job '{n}' grants permissions: write-all" for n, j in _jobs(doc).items() if j.get("permissions") == "write-all"]
    if top is None:
        missing = [n for n, j in _jobs(doc).items() if "permissions" not in j]
        if missing:
            hits.append(f"no permissions block for job(s) {', '.join(missing)}: GITHUB_TOKEN gets the repo default, "
                        "often read/write")
    return hits


def ci004_unpinned(p):
    if p["kind"] != "github":
        return []
    hits = []
    for name, job in _jobs(p["doc"]).items():
        refs = [job.get("uses")] + [s.get("uses") for s in _steps(job)]
        for u in filter(None, map(lambda x: str(x) if x else None, refs)):
            if u.startswith(("./", "docker://")):
                continue
            owner = u.split("/", 1)[0]
            if not SHA.search(u):
                trust = "GitHub-owned" if owner in ("actions", "github") else "third-party"
                hits.append(f"job '{name}' uses {trust} action {u} by a movable tag, not a commit SHA")
    return hits


def ci005_self_hosted(p):
    if p["kind"] != "github" or not _triggers(p["doc"]) & {"pull_request", "pull_request_target"}:
        return []
    hits = []
    for name, job in _jobs(p["doc"]).items():
        runs_on = job.get("runs-on")
        labels = runs_on if isinstance(runs_on, list) else [runs_on]
        if "self-hosted" in map(str, labels):
            hits.append(f"job '{name}' runs pull-request code on a self-hosted runner (persistent machine, "
                        "internal network)")
    return hits


def ci006_long_lived_cloud(p):
    found = sorted(set(m.group(1) for m in LONG_LIVED_CLOUD.finditer(_text(p["doc"]))))
    return [f"pipeline uses long-lived cloud keys ({', '.join(found)}) instead of short-lived OIDC federation"] if found else []


def ci007_plain_creds(p):
    hits = []

    def scan_env(env, where):
        for k, v in (env or {}).items() if isinstance(env, dict) else []:
            sv = str(v) if v is not None else ""
            if CRED_NAME.search(str(k)) and sv and "${{" not in sv and not sv.startswith("$"):
                hits.append(f"{where} sets {k} to a literal value in the pipeline file")

    doc = p["doc"]
    if p["kind"] == "github":
        scan_env(doc.get("env"), "workflow env")
        for n, j in _jobs(doc).items():
            scan_env(j.get("env"), f"job '{n}' env")
            for s in _steps(j):
                scan_env(s.get("env"), f"job '{n}' step env")
    else:
        scan_env(doc.get("variables"), "global variables")
        for n, j in _gitlab_jobs(doc).items():
            scan_env(j.get("variables"), f"job '{n}' variables")
    return hits


def ci008_unprotected_deploy(p):
    hits = []
    if p["kind"] == "github":
        for n, j in _jobs(p["doc"]).items():
            body = " ".join(str(s.get("run", "")) for s in _steps(j))
            if DEPLOY.search(body) and not j.get("environment"):
                hits.append(f"job '{n}' deploys without an `environment:` (no required reviewers or branch rules)")
    else:
        for n, j in _gitlab_jobs(p["doc"]).items():
            if DEPLOY.search(" ".join(_scripts(j))) and not j.get("environment"):
                hits.append(f"job '{n}' deploys without an `environment:` (no protected environment or approval)")
    return hits


def ci009_pipe_to_shell(p):
    if p["kind"] == "github":
        bodies = [(n, str(s.get("run", ""))) for n, j in _jobs(p["doc"]).items() for s in _steps(j)]
    else:
        bodies = [(n, " ".join(_scripts(j))) for n, j in _gitlab_jobs(p["doc"]).items()]
    return [f"job '{n}' pipes a downloaded script straight into a shell" for n, b in bodies if PIPE_TO_SHELL.search(b)]


def ci010_unsigned_artifacts(p):
    text = _text(p["doc"])
    if IMAGE_PUSH.search(text) and not SIGNING.search(text):
        return ["pipeline publishes images without signing or provenance (cosign / build attestation)"]
    return []


@dataclass
class CIRule:
    id: str
    title: str
    severity: str
    risks: tuple[str, ...]
    check: Callable[[dict], list[str]]
    solution: str
    fix: Callable[[dict], None] | None = None


# ---------- fixes (only the safe ones) ----------

def _fix_permissions(p):
    doc = p["doc"]
    if doc.get("permissions") in (None, "write-all"):
        doc["permissions"] = {"contents": "read"}
    for j in _jobs(doc).values():
        if j.get("permissions") == "write-all":
            j["permissions"] = {"contents": "read"}


def _fix_injection(p):
    """Move each ${{ untrusted }} out of the script into an env var: the shell then sees data, not code."""
    for job in _jobs(p["doc"]).values():
        for s in _steps(job):
            run = s.get("run")
            if not isinstance(run, str):
                continue
            env = s.setdefault("env", {}) or {}
            s["env"] = env

            def repl(m):
                var = "SN_" + re.sub(r"[^A-Za-z0-9]+", "_", m.group(1)).upper().strip("_")
                env[var] = m.group(0)
                return f'"${{{var}}}"'

            s["run"] = UNTRUSTED.sub(repl, run)


CI_RULES: list[CIRule] = [
    CIRule("CI001", "Poisoned pipeline execution (pull_request_target)", "critical", ("CICD-SEC-4",), ci001_ppe,
           "Never check out PR code in pull_request_target/workflow_run; run untrusted code in a plain "
           "pull_request workflow with no secrets, and pass results through artifacts."),
    CIRule("CI002", "Script injection from event data", "high", ("CICD-SEC-4",), ci002_injection,
           "Pass event fields through env: and quote them in the script (auto-fix).", _fix_injection),
    CIRule("CI003", "Over-privileged GITHUB_TOKEN", "medium", ("CICD-SEC-5", "CICD-SEC-2"), ci003_permissions,
           "Add a top-level `permissions: contents: read` and grant extra scopes per job only where needed "
           "(auto-fix).", _fix_permissions),
    CIRule("CI004", "Action not pinned to a commit SHA", "medium", ("CICD-SEC-8", "CICD-SEC-3"), ci004_unpinned,
           "Pin every action to its full 40-character commit SHA (keep the version as a comment) and let "
           "Dependabot bump it."),
    CIRule("CI005", "Self-hosted runner on pull requests", "high", ("CICD-SEC-7",), ci005_self_hosted,
           "Run PR jobs on GitHub-hosted or ephemeral runners; keep self-hosted runners for trusted branches."),
    CIRule("CI006", "Long-lived cloud keys in CI", "high", ("CICD-SEC-6", "CICD-SEC-2"), ci006_long_lived_cloud,
           "Switch to OIDC federation (aws-actions/configure-aws-credentials with role-to-assume, GCP Workload "
           "Identity Federation, Azure federated credentials) and delete the static keys."),
    CIRule("CI007", "Credential written in the pipeline file", "critical", ("CICD-SEC-6",), ci007_plain_creds,
           "Rotate the value now, then read it from the CI secret store (`${{ secrets.X }}` / masked "
           "protected variables)."),
    CIRule("CI008", "Deploy without approval gate", "medium", ("CICD-SEC-1",), ci008_unprotected_deploy,
           "Put deploy jobs behind a protected `environment:` with required reviewers and branch rules."),
    CIRule("CI009", "Downloaded script piped to shell", "medium", ("CICD-SEC-3",), ci009_pipe_to_shell,
           "Download to a file, verify its checksum or signature, then run it; or use a pinned package."),
    CIRule("CI010", "Unsigned published artifacts", "medium", ("CICD-SEC-9",), ci010_unsigned_artifacts,
           "Sign images with cosign (keyless) and publish build provenance (actions/attest-build-provenance); "
           "verify signatures at admission (SN036)."),
]
CI_RULES_BY_ID = {r.id: r for r in CI_RULES}

# CICD-SEC-10 (logging and visibility) lives in the SCM/CI platform settings, not in pipeline files:
# the GitHub/GitLab app adapter will check audit-log streaming there.
CICD_GAPS = {"CICD-SEC-10": "audit log streaming is a platform setting; checked by the GitHub/GitLab app adapter"}


def scan_pipelines(pipelines: list[dict]) -> list[Finding]:
    out = []
    for p in pipelines:
        for r in CI_RULES:
            for detail in r.check(p):
                out.append(Finding(r.id, r.title, r.severity, f"{p['kind']}:{p['path']}", detail,
                                   r.fix is not None, r.solution, p["path"]))
    out.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.resource))
    return out


def fix_pipelines(pipelines: list[dict]) -> tuple[list[dict], list[Finding], list[Finding]]:
    """Apply safe fixes on a copy and re-scan. Returns (fixed pipelines, fixed findings, still-open findings)."""
    before = scan_pipelines(pipelines)
    fixed = copy.deepcopy(pipelines)
    for p in fixed:
        for r in CI_RULES:
            if r.fix and r.check(p):
                r.fix(p)
    after = scan_pipelines(fixed)
    still = {(f.rule_id, f.resource, f.detail) for f in after}
    closed = [f for f in before if f.fixable and (f.rule_id, f.resource, f.detail) not in still]
    return fixed, closed, after


def dump_pipeline(p: dict) -> str:
    doc = dict(p["doc"])
    if "on" in doc:   # keep `on:` first and readable
        doc = {"name": doc.get("name"), "on": doc["on"], **{k: v for k, v in doc.items() if k not in ("name", "on")}}
        if doc["name"] is None:
            doc.pop("name")
    return yaml.safe_dump(doc, sort_keys=False, width=120)


def coverage() -> list[dict]:
    rows = []
    for k, title in OWASP_CICD.items():
        rules = [r.id for r in CI_RULES if k in r.risks]
        rows.append({"risk": k, "title": title, "rules": rules, "gap": CICD_GAPS.get(k, "")})
    return rows
