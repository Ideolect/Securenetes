"""Infra graph + attack paths.

Nodes are resource refs plus three special targets:
  internet      - where an outside attacker starts
  node:escape   - breaking out of a container onto the node
  cluster-admin - full control of the cluster
An attack path is any route from `internet` to a Secret, node:escape or
cluster-admin.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .loader import containers, namespace, pod_labels, pod_spec, ref

INTERNET = "internet"
NODE_ESCAPE = "node:escape"
CLUSTER_ADMIN = "cluster-admin"
SECRETS_ALL = "secrets:all-in-namespace"


@dataclass
class Graph:
    nodes: dict[str, str] = field(default_factory=dict)          # id -> kind
    edges: list[tuple[str, str, str]] = field(default_factory=list)  # (src, dst, label)

    def add_node(self, nid: str, kind: str) -> None:
        self.nodes.setdefault(nid, kind)

    def add_edge(self, src: str, dst: str, label: str) -> None:
        if (src, dst, label) not in self.edges:
            self.edges.append((src, dst, label))

    def out(self, nid: str) -> list[tuple[str, str]]:
        return [(d, lbl) for s, d, lbl in self.edges if s == nid]


def _selector_matches(selector: dict, labels: dict) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _role_powers(role: dict) -> list[str]:
    powers = []
    for r in role.get("rules") or []:
        verbs, res = set(r.get("verbs") or []), set(r.get("resources") or [])
        if ("*" in verbs and "*" in res) or verbs & {"escalate", "bind", "impersonate"}:
            powers.append(CLUSTER_ADMIN)
            continue
        if ("secrets" in res or "*" in res) and verbs & {"get", "list", "watch", "*"}:
            powers.append(SECRETS_ALL)
        if ("pods" in res and verbs & {"create", "*"}) or res & {"pods/exec", "pods/attach", "nodes/proxy"}:
            powers.append(NODE_ESCAPE)   # start a privileged pod / run inside pods / talk to the kubelet
        if "serviceaccounts/token" in res and verbs & {"create", "*"}:
            powers.append(CLUSTER_ADMIN)  # mint a token for any service account, incl. powerful ones
    return list(dict.fromkeys(powers))


ANONYMOUS = {("Group", "system:unauthenticated"), ("User", "system:anonymous")}


def build_graph(docs: list[dict]) -> Graph:
    g = Graph()
    g.add_node(INTERNET, "Internet")
    workloads = [d for d in docs if pod_spec(d) is not None]
    by_ref = {ref(d): d for d in docs}

    for d in docs:
        g.add_node(ref(d), d.get("kind", "?"))

    # Services -> workloads, and exposure from the internet
    ingress_targets = set()
    for d in docs:
        if d.get("kind") == "Ingress":
            for rule in (d.get("spec") or {}).get("rules") or []:
                for p in ((rule.get("http") or {}).get("paths")) or []:
                    svc = (((p.get("backend") or {}).get("service")) or {}).get("name")
                    if svc:
                        ingress_targets.add(f"Service/{namespace(d)}/{svc}")
    for d in docs:
        if d.get("kind") != "Service":
            continue
        sref = ref(d)
        stype = (d.get("spec") or {}).get("type", "ClusterIP")
        if stype in {"LoadBalancer", "NodePort"}:
            g.add_edge(INTERNET, sref, f"{stype}")
        if sref in ingress_targets:
            g.add_edge(INTERNET, sref, "Ingress")
        sel = (d.get("spec") or {}).get("selector") or {}
        for w in workloads:
            if namespace(w) == namespace(d) and _selector_matches(sel, pod_labels(w)):
                g.add_edge(sref, ref(w), "routes to")

    # Workloads -> secrets, service accounts, node
    for w in workloads:
        wref, spec, ns = ref(w), pod_spec(w), namespace(w)
        sa = f"ServiceAccount/{ns}/{spec.get('serviceAccountName') or spec.get('serviceAccount') or 'default'}"
        g.add_node(sa, "ServiceAccount")
        if spec.get("automountServiceAccountToken") is not False:
            g.add_edge(wref, sa, "holds token of")
        secrets = set()
        for v in spec.get("volumes") or []:
            if v.get("secret"):
                secrets.add(v["secret"].get("secretName"))
        for c in containers(spec):
            for e in c.get("env") or []:
                k = ((e.get("valueFrom") or {}).get("secretKeyRef") or {}).get("name")
                if k:
                    secrets.add(k)
            for ef in c.get("envFrom") or []:
                k = (ef.get("secretRef") or {}).get("name")
                if k:
                    secrets.add(k)
        for s in filter(None, secrets):
            sid = f"Secret/{ns}/{s}"
            g.add_node(sid, "Secret")
            g.add_edge(wref, sid, "reads")
        escape = (any(((c.get("securityContext") or {}).get("privileged")) for c in containers(spec))
                  or any(v.get("hostPath") for v in spec.get("volumes") or [])
                  or spec.get("hostPID"))
        if escape:
            g.add_node(NODE_ESCAPE, "Target")
            g.add_edge(wref, NODE_ESCAPE, "can escape to")

    # Databases: the data behind them is a target, and pods that can connect to them are a path to it.
    from .rules_db import db_engine, guarded
    for w in workloads:
        if not db_engine(w):
            continue
        wref, ns = ref(w), namespace(w)
        data = f"Data/{ns}/{(w.get('metadata') or {}).get('name', '?')}"
        g.add_node(data, "Data")
        g.add_edge(wref, data, "stores")
        if not guarded(w, docs):
            for other in workloads:
                if other is not w and namespace(other) == ns and not db_engine(other):
                    g.add_edge(ref(other), wref, "can connect to")

    # Bindings: ServiceAccount -> powers
    for d in docs:
        if d.get("kind") not in {"RoleBinding", "ClusterRoleBinding"}:
            continue
        rr = d.get("roleRef") or {}
        if rr.get("name") == "cluster-admin":
            powers = [CLUSTER_ADMIN]
        else:
            rkind = rr.get("kind", "Role")
            rns = "_cluster" if rkind == "ClusterRole" else namespace(d)
            role = by_ref.get(f"{rkind}/{rns}/{rr.get('name')}")
            powers = _role_powers(role) if role else []
        for s in d.get("subjects") or []:
            if (s.get("kind"), s.get("name")) in ANONYMOUS and not rr.get("name", "").startswith("system:"):
                sa = INTERNET  # no login needed: straight from the internet
            elif s.get("kind") == "ServiceAccount":
                sa = f"ServiceAccount/{s.get('namespace', namespace(d))}/{s.get('name')}"
                g.add_node(sa, "ServiceAccount")
            else:
                continue
            for p in powers:
                target = p if p in (CLUSTER_ADMIN, NODE_ESCAPE) else f"{SECRETS_ALL}/{s.get('namespace', namespace(d))}"
                g.add_node(target, "Target")
                g.add_edge(sa, target, "is granted")
    return g


def is_target(nid: str, kind: str) -> bool:
    return kind in {"Secret", "Target", "Data"}


def attack_paths(g: Graph, max_paths: int = 50) -> list[list[str]]:
    """Every shortest-ish path from the internet to a sensitive target."""
    paths: list[list[str]] = []
    queue = deque([[INTERNET]])
    while queue and len(paths) < max_paths:
        path = queue.popleft()
        for nxt, _ in g.out(path[-1]):
            if nxt in path:
                continue
            new = path + [nxt]
            if is_target(nxt, g.nodes.get(nxt, "")):
                paths.append(new)
            else:
                queue.append(new)
    return paths
