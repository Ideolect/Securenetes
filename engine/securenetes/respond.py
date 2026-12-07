"""Fight back live: turn open attack techniques into runtime defences that run in the cluster.

While the fix PR waits for review, these stop the attack from working:

  KubeArmor (LSM)   block container escape tools, raw sockets, package installs; audit shells and token reads
  Tetragon (eBPF)   kill a process the moment it calls setns / init_module (escape and rootkit primitives)
  NetworkPolicy     quarantine a compromised workload (deny all in and out); limit egress against C2/exfil
  WAF (CRS)         OWASP Core Rule Set in front of internet-facing services (SQLi, XSS, RCE, path traversal)
  Respawn           restart a compromised workload from its clean image (approval)

Every object carries the technique it answers and its autonomy:
  auto     only blocks or watches; safe to apply at once
  audit    applied in audit/observe mode first; promote to block after a clean week
  approval can break traffic or restarts things; a person approves
Objects are validated on the mirror's real API server (with the real CRDs) before anyone applies them.
"""
from __future__ import annotations

import re

from .intel import engine as intel
from .loader import namespace, pod_labels, pod_spec, ref
from .rules import scan

LABEL = "securenetes.io"
DNS_EGRESS = {"to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
              "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}
WAF_IMAGE = "owasp/modsecurity-crs:4-nginx-alpine-202411071011"   # OWASP CRS on nginx (Apache-2.0), pinned; port 8080


def _name(*parts: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", "-".join(parts).lower()).strip("-")
    return s[:63].rstrip("-")


def _meta(name: str, ns: str | None, technique: str, autonomy: str, why: str) -> dict:
    m = {"name": name, "labels": {f"{LABEL}/managed": "true", f"{LABEL}/technique": technique.replace(".", "-")},
         "annotations": {f"{LABEL}/autonomy": autonomy, f"{LABEL}/why": why}}
    if ns:
        m["namespace"] = ns
    return m


def _armor(doc: dict, technique: str, autonomy: str, why: str, spec: dict) -> dict:
    ns, labels = namespace(doc), pod_labels(doc)
    body = {"selector": {"matchLabels": labels}, **spec}
    return {"apiVersion": "security.kubearmor.com/v1", "kind": "KubeArmorPolicy",
            "metadata": _meta(_name("sn", technique, doc["metadata"]["name"]), ns, technique, autonomy, why),
            "spec": body}


def _escape_block(doc: dict) -> list[dict]:
    tools = ["/usr/bin/nsenter", "/usr/sbin/chroot", "/usr/bin/unshare", "/bin/mount", "/usr/bin/mount",
             "/sbin/insmod", "/sbin/modprobe", "/usr/sbin/insmod", "/usr/sbin/modprobe"]
    armor = _armor(doc, "T1611", "auto", "container escape: block escape tools and kernel/host paths", {
        "process": {"matchPaths": [{"path": p} for p in tools]},
        "file": {"matchDirectories": [{"dir": "/proc/sys/", "recursive": True, "readOnly": True},
                                      {"dir": "/sys/", "recursive": True, "readOnly": True}]},
        "action": "Block"})
    tetragon = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
                "metadata": _meta(_name("sn", "t1611-kill", doc["metadata"]["name"]), namespace(doc), "T1611", "auto",
                                  "kill any process in this workload that joins another namespace or loads a module"),
                "spec": {"podSelector": {"matchLabels": pod_labels(doc)},
                         "kprobes": [{"call": "sys_setns", "syscall": True, "args": [{"index": 0, "type": "int"}],
                                      "selectors": [{"matchActions": [{"action": "Sigkill"}]}]},
                                     {"call": "sys_init_module", "syscall": True,
                                      "selectors": [{"matchActions": [{"action": "Sigkill"}]}]}]}}
    return [armor, tetragon]


def _exec_guard(doc: dict) -> list[dict]:
    block = _armor(doc, "T1609", "auto", "no package installs or netcat inside a running container", {
        "process": {"matchPaths": [{"path": p} for p in (
            "/usr/bin/apt", "/usr/bin/apt-get", "/sbin/apk", "/usr/bin/yum", "/usr/bin/dnf",
            "/usr/bin/nc", "/bin/nc", "/usr/bin/ncat")]},
        "action": "Block"})
    block["metadata"]["name"] = _name("sn", "t1609-block", doc["metadata"]["name"])
    shells = _armor(doc, "T1059", "audit", "record every interactive shell; promote to Block after a clean week", {
        "process": {"matchPaths": [{"path": p} for p in ("/bin/sh", "/bin/bash", "/bin/ash", "/bin/dash")]},
        "action": "Audit"})
    shells["metadata"]["name"] = _name("sn", "t1059-audit", doc["metadata"]["name"])
    return [block, shells]


def _token_watch(doc: dict) -> list[dict]:
    return [_armor(doc, "T1552.007", "audit", "who reads the service-account token", {
        "file": {"matchDirectories": [{"dir": "/var/run/secrets/kubernetes.io/serviceaccount/", "recursive": True}]},
        "action": "Audit"})]


def _raw_socket(doc: dict) -> list[dict]:
    return [_armor(doc, "T1040", "auto", "no raw sockets: stops sniffing and ARP/DNS spoofing", {
        "network": {"matchProtocols": [{"protocol": "raw"}]}, "action": "Block"})]


def _egress_limit(doc: dict) -> list[dict]:
    ns = namespace(doc)
    return [{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
             "metadata": _meta(_name("sn", "egress", doc["metadata"]["name"]), ns, "T1071", "approval",
                               "egress only to DNS and its own namespace: cuts C2 and exfiltration"),
             "spec": {"podSelector": {"matchLabels": pod_labels(doc)}, "policyTypes": ["Egress"],
                      "egress": [DNS_EGRESS, {"to": [{"podSelector": {}}]}]}}]


def _waf(service: dict) -> list[dict]:
    ns, name = namespace(service), service["metadata"]["name"]
    port = (service.get("spec", {}).get("ports") or [{"port": 80}])[0].get("port", 80)
    labels = {f"{LABEL}/waf": name}
    sc = {"allowPrivilegeEscalation": False, "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]},
          "seccompProfile": {"type": "RuntimeDefault"}}
    deploy = {"apiVersion": "apps/v1", "kind": "Deployment",
              "metadata": _meta(_name("sn-waf", name), ns, "T1190", "approval",
                                "OWASP CRS in front of an internet-facing service; switch DNS/LB to it to go live"),
              "spec": {"replicas": 2, "selector": {"matchLabels": labels},
                       "template": {"metadata": {"labels": labels},
                                    "spec": {"automountServiceAccountToken": False,
                                             "securityContext": {"runAsNonRoot": True, "runAsUser": 101,
                                                                 "seccompProfile": {"type": "RuntimeDefault"}},
                                             "containers": [{
                                                 "name": "waf", "image": WAF_IMAGE,
                                                 "ports": [{"containerPort": 8080}],
                                                 "env": [{"name": "BACKEND", "value": f"http://{name}.{ns}.svc:{port}"},
                                                         {"name": "BLOCKING_PARANOIA", "value": "1"},
                                                         {"name": "MODSEC_RULE_ENGINE", "value": "On"}],
                                                 "securityContext": sc,
                                                 "resources": {"requests": {"cpu": "100m", "memory": "128Mi"},
                                                               "limits": {"cpu": "1", "memory": "512Mi"}}}]}}}}
    svc = {"apiVersion": "v1", "kind": "Service",
           "metadata": _meta(_name("sn-waf", name), ns, "T1190", "approval", "WAF entry point"),
           "spec": {"selector": labels, "ports": [{"port": port, "targetPort": 8080}]}}
    return [deploy, svc]


def quarantine(doc: dict) -> dict:
    """Cut a compromised workload off the network (blocks only: safe to apply automatically)."""
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": _meta(_name("sn-quarantine", doc["metadata"]["name"]), namespace(doc), "respond", "auto",
                              "quarantine: no traffic in or out; evidence stays in place"),
            "spec": {"podSelector": {"matchLabels": pod_labels(doc)}, "policyTypes": ["Ingress", "Egress"]}}


def respawn_plan(doc: dict) -> dict:
    """Restart from the clean image after evidence capture (approval)."""
    kind, ns, name = doc["kind"].lower(), namespace(doc), doc["metadata"]["name"]
    return {"technique": "respond", "autonomy": "approval", "workload": ref(doc),
            "steps": [f"velociraptor: collect Linux.Triage from {ns}/{name} pods (evidence first)",
                      f"kubectl -n {ns} rollout restart {kind}/{name}",
                      f"kubectl -n {ns} rollout status {kind}/{name} --timeout=180s",
                      f"remove NetworkPolicy sn-quarantine-{name} after the new pods pass health checks"]}


# technique -> generator for one workload
WORKLOAD_DEFENCES = {
    "T1611": _escape_block, "T1609": _exec_guard, "T1552.007": _token_watch,
    "T1040": _raw_socket, "T1071": _egress_limit, "T1048": _egress_limit,
}


def plan(docs: list[dict], compromised: list[str] | None = None) -> dict:
    """Runtime defences for every open technique on every workload it reaches, plus quarantine/respawn
    for workloads already known to be compromised (refs like Deployment/shop/web)."""
    by_ref = {ref(d): d for d in docs}
    rows = [r for r in intel.analyze(scan(docs)) if r["status"] == "open"]
    objects, seen = [], set()
    for row in rows:
        for hit in row["enabled_by"]:
            doc = by_ref.get(hit["resource"])
            if doc is None:
                continue
            if pod_spec(doc) is not None and pod_labels(doc) and row["id"] in WORKLOAD_DEFENCES:
                gen = WORKLOAD_DEFENCES[row["id"]]
                key = (gen.__name__, ref(doc))
                if key not in seen:
                    seen.add(key)
                    objects += gen(doc)
            if row["id"] == "T1190" and doc.get("kind") == "Service" and \
                    doc.get("spec", {}).get("type") in ("LoadBalancer", "NodePort"):
                key = ("waf", ref(doc))
                if key not in seen:
                    seen.add(key)
                    objects += _waf(doc)
    respond = []
    for r in compromised or []:
        doc = by_ref.get(r)
        if doc is None or pod_spec(doc) is None:
            raise KeyError(r)
        objects.append(quarantine(doc))
        respond.append(respawn_plan(doc))
    return {"objects": objects, "respond": respond,
            "techniques": sorted({o["metadata"]["labels"][f"{LABEL}/technique"] for o in objects})}
