"""SN042: found by the mirror. A real API server with Pod Security "restricted" refused workloads that
keep the default Linux capabilities, which our earlier rules did not flag.

SN042  container keeps default Linux capabilities (capabilities.drop does not include ALL)
"""
from __future__ import annotations

from .loader import containers, pod_spec
from .rules import Rule


def _not_dropped(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    out = []
    for c in containers(spec):
        drop = {str(x).upper() for x in ((c.get("securityContext") or {}).get("capabilities") or {}).get("drop") or []}
        if "ALL" not in drop:
            out.append(f"container '{c.get('name')}' keeps the default Linux capabilities")
    return out


def _drop_all(doc):
    for c in containers(pod_spec(doc) or {}):
        sc = c.setdefault("securityContext", {})
        caps = sc.setdefault("capabilities", {})
        caps["drop"] = ["ALL"]


PSA_RULES: list[Rule] = [
    Rule("SN042", "Linux capabilities not dropped", "medium", _not_dropped, _drop_all,
         "Add securityContext.capabilities.drop: [\"ALL\"] and add back only a capability the app proves it needs "
         "(usually NET_BIND_SERVICE)."),
]
