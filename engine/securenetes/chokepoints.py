"""Choke points: the fewest, cheapest fixes that cut EVERY attack path at once.

The attack graph runs from `internet` to sensitive targets (Secrets, node
escape, cluster-admin). We join every target to one sink and compute a
minimum s-t cut with max-flow (Edmonds-Karp). Each edge's capacity is how
costly it is to remove for the business:

  1   auto-fix exists and rarely breaks apps (token automount, privileged, host namespaces)
  2   small manual change (narrow a role, drop hostPath, remove anonymous binding)
  4   real app work (move a secret, stop exposing a service)
  50  needed for the app to work (Service -> its pods); cut only if nothing else can

The cut is the cheapest set of edges whose removal leaves no path. Every cut
edge comes with the rules that created it, so "fix these N" is concrete.
Same input, same answer: ties are broken by sorted node order.
"""
from __future__ import annotations

from collections import defaultdict, deque

from .graph import INTERNET, Graph, attack_paths, is_target
from .rules import RULES_BY_ID, Finding

SINK = "__sink__"
INF = 10**9

# edge label -> (cost, rules that create this edge, what the fix is)
EDGE_FIX = {
    "LoadBalancer": (4, ("SN014",), "stop exposing it directly: ClusterIP behind an authenticated Ingress"),
    "NodePort": (4, ("SN014",), "stop exposing it directly: ClusterIP behind an authenticated Ingress"),
    "Ingress": (4, (), "put authentication / WAF in front of this Ingress route"),
    "routes to": (50, (), "split the workload so the exposed part has no access onward"),
    "holds token of": (1, ("SN011",), "automountServiceAccountToken: false"),
    "reads": (4, ("SN010",), "stop mounting this Secret in an internet-reachable pod; move the work behind it"),
    "can escape to": (1, ("SN001", "SN004", "SN005", "SN009"), "remove privileged / hostPath / host namespaces"),
    "is granted": (2, ("SN012", "SN013", "SN020", "SN021"), "narrow the role or delete the binding"),
    "can connect to": (2, ("SN041",), "add a NetworkPolicy so only the app that needs the database can reach it"),
    "stores": (50, ("SN040",), "the database holds the data: require a password and close the paths into it"),
}


def _capacity(label: str, src: str) -> int:
    cost = EDGE_FIX.get(label, (4, (), ""))[0]
    if src == INTERNET and label == "is granted":
        return 1  # anonymous binding: deleting it is almost always safe
    return cost


def _build(g: Graph):
    cap: dict[tuple[str, str], int] = defaultdict(int)
    adj: dict[str, set[str]] = defaultdict(set)
    labels: dict[tuple[str, str], str] = {}
    for s, d, lbl in g.edges:
        if is_target(s, g.nodes.get(s, "")):
            continue  # paths end at a target
        cap[(s, d)] += _capacity(lbl, s)
        labels.setdefault((s, d), lbl)
        adj[s].add(d)
        adj[d].add(s)  # residual direction
    for n, kind in g.nodes.items():
        if is_target(n, kind):
            cap[(n, SINK)] = INF
            adj[n].add(SINK)
            adj[SINK].add(n)
    return cap, adj, labels


def min_cut(g: Graph) -> tuple[int, list[tuple[str, str]], dict]:
    cap, adj, labels = _build(g)
    flow: dict[tuple[str, str], int] = defaultdict(int)

    def residual(u, v):
        # flow is skew-symmetric (flow[v,u] == -flow[u,v]), so this also covers back-edges.
        return cap.get((u, v), 0) - flow[(u, v)]

    total = 0
    while True:
        parent = {INTERNET: None}
        q = deque([INTERNET])
        while q and SINK not in parent:
            u = q.popleft()
            for v in sorted(adj[u]):
                if v not in parent and residual(u, v) > 0:
                    parent[v] = u
                    q.append(v)
        if SINK not in parent:
            break
        path, v = [], SINK
        while parent[v] is not None:
            path.append((parent[v], v))
            v = parent[v]
        push = min(residual(u, v) for u, v in path)
        for u, v in path:
            flow[(u, v)] += push
            flow[(v, u)] -= push  # residual back-edge
        total += push
    # Nodes still reachable from the internet in the residual graph form the source side.
    seen, q = {INTERNET}, deque([INTERNET])
    while q:
        u = q.popleft()
        for v in adj[u]:
            if v not in seen and residual(u, v) > 0:
                seen.add(v)
                q.append(v)
    cut = sorted((u, v) for (u, v), c in cap.items() if c and v != SINK and u in seen and v not in seen)
    return total, cut, labels


def choke_points(g: Graph, findings: list[Finding], max_paths: int = 500) -> dict:
    paths = attack_paths(g, max_paths=max_paths)
    cost, cut, labels = min_cut(g)
    by_resource: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_resource[f.resource].append(f)
    points = []
    for u, v in cut:
        lbl = labels[(u, v)]
        _, rules, how = EDGE_FIX.get(lbl, (4, (), "remove this link"))
        if u == INTERNET and lbl == "is granted":
            rules, how = ("SN021",), "delete the binding to anonymous users"
        # The finding lives on the workload/binding that created the edge.
        fixes = sorted({(f.rule_id, f.resource) for res in (u, v) for f in by_resource.get(res, [])
                        if f.rule_id in rules})
        if lbl == "is granted" and not fixes:
            fixes = sorted({(f.rule_id, f.resource) for f in findings if f.rule_id in rules
                            and f.resource.split("/")[0] in ("RoleBinding", "ClusterRoleBinding", "Role", "ClusterRole")})
        breaks = sum(1 for p in paths if any(p[i] == u and p[i + 1] == v for i in range(len(p) - 1)))
        points.append({
            "edge": [u, v], "link": lbl, "breaks_paths": breaks, "cost": _capacity(lbl, u), "how": how,
            "fixes": [{"rule": r, "resource": res, "auto_fix": RULES_BY_ID[r].fix is not None} for r, res in fixes],
        })
    points.sort(key=lambda p: (-p["breaks_paths"], p["cost"], p["edge"]))
    # One fix can close several choke points (e.g. one binding grants two powers): list each once.
    actions, seen = [], set()
    for p in points:
        for f in p["fixes"] or [{"rule": "", "resource": p["edge"][0], "auto_fix": False}]:
            key = (f["rule"], f["resource"])
            if key not in seen:
                seen.add(key)
                actions.append({**f, "how": p["how"]})
    return {"paths": len(paths), "choke_points": points, "actions": actions, "total_cost": cost if cut else 0}


def remaining_paths_after(g: Graph, cut_edges: list[list[str]]) -> list[list[str]]:
    """Attack paths left once the given edges are removed (used to prove the cut works)."""
    drop = {tuple(e) for e in cut_edges}
    h = Graph(nodes=dict(g.nodes), edges=[e for e in g.edges if (e[0], e[1]) not in drop])
    return attack_paths(h, max_paths=10_000)
