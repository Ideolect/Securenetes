"""Deterministic security rules. Each rule = check + (optional) fix.

A rule never guesses: same input, same findings. Fixes mutate the doc in
place and must make the rule stop firing (checked by the regression test).
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, asdict
from typing import Callable

from .loader import containers, namespace, pod_spec, ref

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "ALL", "NET_RAW", "DAC_READ_SEARCH"}
SECRET_NAME = re.compile(r"(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)", re.I)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    resource: str
    detail: str
    fixable: bool
    solution: str = ""
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    check: Callable[[dict, list[dict]], list[str]]  # returns details, one per hit
    fix: Callable[[dict], None] | None = None
    solution: str = ""
    scope: str = "object"   # "cluster" = needs other objects to judge (the gate only warns on these)


# ---------- helpers ----------

def _sc(c: dict) -> dict:
    return c.get("securityContext") or {}


def _ensure_sc(c: dict) -> dict:
    c.setdefault("securityContext", {})
    if c["securityContext"] is None:
        c["securityContext"] = {}
    return c["securityContext"]


def _per_container(pred: Callable[[dict], bool], msg: str):
    def check(doc: dict, _all: list[dict]) -> list[str]:
        spec = pod_spec(doc)
        if spec is None:
            return []
        return [msg.format(name=c.get("name", "?")) for c in containers(spec) if pred(c)]
    return check


def _fix_containers(mut: Callable[[dict], None]):
    def fix(doc: dict) -> None:
        spec = pod_spec(doc)
        if spec is None:
            return
        for c in containers(spec):
            mut(c)
    return fix


def _image_tag(image: str) -> str | None:
    if "@sha256:" in image:
        return "digest"
    last = image.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else None


# ---------- workload checks ----------

def _no_root_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    pod_level = (spec.get("securityContext") or {}).get("runAsNonRoot") is True
    hits = []
    for c in containers(spec):
        sc = _sc(c)
        ok = sc.get("runAsNonRoot") is True or (pod_level and sc.get("runAsNonRoot") is not False)
        if not ok or sc.get("runAsUser") == 0:
            hits.append(f"container '{c.get('name', '?')}' may run as root")
    return hits


def _fix_no_root(c):
    sc = _ensure_sc(c)
    sc["runAsNonRoot"] = True
    if sc.get("runAsUser") == 0:
        sc["runAsUser"] = 10001


def _hostpath_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    return [f"volume '{v.get('name')}' mounts host path {v['hostPath'].get('path')}"
            for v in spec.get("volumes") or [] if v.get("hostPath")]


def _host_ns_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    return [f"{k}: true shares the node's namespace" for k in ("hostNetwork", "hostPID", "hostIPC") if spec.get(k)]


def _fix_host_ns(doc):
    spec = pod_spec(doc)
    if spec is None:
        return
    for k in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(k):
            spec[k] = False


def _latest_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    hits = []
    for c in containers(spec):
        tag = _image_tag(c.get("image", ""))
        if tag in (None, "latest"):
            hits.append(f"container '{c.get('name', '?')}' image '{c.get('image')}' is not pinned")
    return hits


def _fix_limits(c):
    res = c.setdefault("resources", {}) or {}
    c["resources"] = res
    lim = res.setdefault("limits", {}) or {}
    res["limits"] = lim
    lim.setdefault("cpu", "500m")
    lim.setdefault("memory", "512Mi")


def _caps_added(c) -> set[str]:
    return {x.upper() for x in ((_sc(c).get("capabilities") or {}).get("add") or [])}


def _fix_caps(c):
    sc = _ensure_sc(c)
    caps = sc.setdefault("capabilities", {}) or {}
    sc["capabilities"] = caps
    keep = [x for x in caps.get("add") or [] if x.upper() not in DANGEROUS_CAPS]
    if keep:
        caps["add"] = keep
    else:
        caps.pop("add", None)
    caps["drop"] = ["ALL"]


def _plain_secret_env(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    hits = []
    for c in containers(spec):
        for e in c.get("env") or []:
            if "value" in e and e.get("value") and SECRET_NAME.search(e.get("name", "")):
                hits.append(f"container '{c.get('name', '?')}' env '{e['name']}' holds a literal secret")
    return hits


def _automount_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    return [] if spec.get("automountServiceAccountToken") is False else ["service account token is auto-mounted"]


def _fix_automount(doc):
    spec = pod_spec(doc)
    if spec is not None:
        spec["automountServiceAccountToken"] = False


# ---------- RBAC / network checks ----------

def _wildcard_role(doc, _all):
    if doc.get("kind") not in {"Role", "ClusterRole"}:
        return []
    hits = []
    for r in doc.get("rules") or []:
        if "*" in (r.get("verbs") or []) or "*" in (r.get("resources") or []):
            hits.append(f"rule grants wildcard verbs/resources {r.get('verbs')} on {r.get('resources')}")
    return hits


def _cluster_admin_binding(doc, _all):
    if doc.get("kind") not in {"RoleBinding", "ClusterRoleBinding"}:
        return []
    if (doc.get("roleRef") or {}).get("name") == "cluster-admin":
        subs = ", ".join(f"{s.get('kind')}/{s.get('name')}" for s in doc.get("subjects") or [])
        return [f"binds cluster-admin to {subs or 'nobody'}"]
    return []


def _exposed_service(doc, _all):
    if doc.get("kind") != "Service":
        return []
    t = (doc.get("spec") or {}).get("type", "ClusterIP")
    return [f"type {t} exposes the service outside the cluster"] if t in {"LoadBalancer", "NodePort"} else []


def _missing_netpol(doc, all_docs):
    if pod_spec(doc) is None:
        return []
    ns = namespace(doc)
    has = any(d.get("kind") == "NetworkPolicy" and namespace(d) == ns for d in all_docs)
    return [] if has else [f"namespace '{ns}' has no NetworkPolicy; all pod traffic is allowed"]


RULES: list[Rule] = [
    Rule("SN001", "Privileged container", "critical",
         _per_container(lambda c: _sc(c).get("privileged") is True, "container '{name}' is privileged"),
         _fix_containers(lambda c: _ensure_sc(c).__setitem__("privileged", False))),
    Rule("SN002", "Privilege escalation allowed", "medium",
         _per_container(lambda c: _sc(c).get("allowPrivilegeEscalation") is not False,
                        "container '{name}' allows privilege escalation"),
         _fix_containers(lambda c: _ensure_sc(c).__setitem__("allowPrivilegeEscalation", False))),
    Rule("SN003", "May run as root", "medium", _no_root_check, _fix_containers(_fix_no_root)),
    Rule("SN004", "hostPath volume", "high", _hostpath_check, None),
    Rule("SN005", "Host namespaces shared", "high", _host_ns_check, _fix_host_ns),
    Rule("SN006", "Unpinned image tag", "low", _latest_check, None),
    Rule("SN007", "No resource limits", "low",
         _per_container(lambda c: not ((c.get("resources") or {}).get("limits") or {}).get("memory")
                        or not ((c.get("resources") or {}).get("limits") or {}).get("cpu"),
                        "container '{name}' has no cpu/memory limits"),
         _fix_containers(_fix_limits)),
    Rule("SN008", "Writable root filesystem", "low",
         _per_container(lambda c: _sc(c).get("readOnlyRootFilesystem") is not True,
                        "container '{name}' root filesystem is writable"),
         _fix_containers(lambda c: _ensure_sc(c).__setitem__("readOnlyRootFilesystem", True))),
    Rule("SN009", "Dangerous capabilities", "high",
         _per_container(lambda c: bool(_caps_added(c) & DANGEROUS_CAPS),
                        "container '{name}' adds dangerous Linux capabilities"),
         _fix_containers(_fix_caps)),
    Rule("SN010", "Secret in plain env", "high", _plain_secret_env, None),
    Rule("SN011", "Token auto-mount", "medium", _automount_check, _fix_automount),
    Rule("SN012", "Wildcard RBAC", "high", _wildcard_role, None),
    Rule("SN013", "cluster-admin binding", "critical", _cluster_admin_binding, None),
    Rule("SN014", "Externally exposed service", "medium", _exposed_service, None),
    Rule("SN015", "No NetworkPolicy", "medium", _missing_netpol, None),
]

SOLUTIONS = {
    "SN001": "Set securityContext.privileged: false (auto-fix).",
    "SN002": "Set securityContext.allowPrivilegeEscalation: false (auto-fix).",
    "SN003": "Set runAsNonRoot: true and a non-zero runAsUser; build the image with a non-root USER (auto-fix).",
    "SN004": "Replace hostPath with a PersistentVolumeClaim, emptyDir or ConfigMap.",
    "SN005": "Set hostNetwork, hostPID and hostIPC to false (auto-fix).",
    "SN006": "Pin the image to a version tag or, better, an @sha256 digest.",
    "SN007": "Add resources.limits for cpu and memory (auto-fix starts at 500m / 512Mi).",
    "SN008": "Set readOnlyRootFilesystem: true; mount an emptyDir where the app writes (auto-fix).",
    "SN009": "Drop ALL capabilities and add back only what the app needs (auto-fix).",
    "SN010": "Move the value into a Secret object and read it with env.valueFrom.secretKeyRef.",
    "SN011": "Set automountServiceAccountToken: false unless the app calls the Kubernetes API (auto-fix).",
    "SN012": "List exact verbs and resources instead of '*'.",
    "SN013": "Bind a narrow Role instead of cluster-admin.",
    "SN014": "Use ClusterIP behind an Ingress with TLS and auth, or set loadBalancerSourceRanges.",
    "SN015": "Add a default-deny NetworkPolicy to the namespace, then allow only needed traffic.",
}
for _r in RULES:
    _r.solution = SOLUTIONS[_r.id]
RULES_BY_ID_BASE = {r.id: r for r in RULES}
RULES_BY_ID_BASE["SN015"].scope = "cluster"

from .rules_k import K_RULES  # noqa: E402  (K01-K10 coverage; imports helpers defined above)

RULES.extend(K_RULES)

from .rules_gap import GAP_RULES  # noqa: E402  (SN035-SN038: gaps found by tool mapping and Goat)

RULES.extend(GAP_RULES)

from .rules_db import DB_RULES  # noqa: E402  (SN039-SN041: databases)

RULES.extend(DB_RULES)

from .rules_psa import PSA_RULES  # noqa: E402  (SN042: found by the real mirror)

RULES.extend(PSA_RULES)

RULES_BY_ID = {r.id: r for r in RULES}  # filled after all rule packs load


def scan(docs: list[dict], rules: list[Rule] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for doc in docs:
        for rule in rules or RULES:
            try:
                details = rule.check(doc, docs)
            except (AttributeError, TypeError, KeyError, ValueError) as exc:
                # One malformed object (templated, hand-broken) must never stop the whole scan.
                print(f"securenetes: {rule.id} skipped {ref(doc)}: malformed ({exc.__class__.__name__})", file=sys.stderr)
                continue
            for detail in details:
                findings.append(Finding(rule.id, rule.title, rule.severity, ref(doc), detail,
                                        rule.fix is not None, rule.solution, doc.get("_source", "")))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.resource))
    return findings


def at_or_above(findings: list[Finding], level: str) -> list[Finding]:
    return [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[level]]
