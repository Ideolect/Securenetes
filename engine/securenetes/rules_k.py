"""Rules SN016-SN034: the rest of the OWASP Kubernetes Top 10 (K01-K10).

SN001-SN015 (rules.py) cover workloads, basic RBAC and network. These add
seccomp/hostPort/sysctls (K01), image CVEs (K02), escalation verbs and
anonymous bindings (K03), Pod Security Admission (K04), audit logging (K05),
authentication (K06), NetworkPolicy contents (K07), secrets in git (K08),
control-plane / kubelet / etcd hardening (K09) and outdated versions or
removed APIs (K10). coverage.py maps every rule to its K category.

Control-plane rules read static pod manifests (/etc/kubernetes/manifests),
KubeletConfiguration and audit Policy files when they are in the scanned
folder; the live-cluster collector will feed the same objects later.
"""
from __future__ import annotations

import re
from datetime import date
from pathlib import PurePosixPath

from . import images
from .loader import containers, pod_spec
from .rules import SECRET_NAME, Rule, _ensure_sc, _sc

# ---------- K01: more workload hardening ----------

SAFE_SECCOMP = {"RuntimeDefault", "Localhost"}
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
}


def _seccomp_type(sc: dict) -> str | None:
    return ((sc or {}).get("seccompProfile") or {}).get("type")


def _seccomp_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    pod = _seccomp_type(spec.get("securityContext") or {})
    hits = []
    for c in containers(spec):
        own = _seccomp_type(_sc(c))
        effective = own or pod
        if effective not in SAFE_SECCOMP:
            why = "Unconfined" if effective == "Unconfined" else "no seccomp profile"
            hits.append(f"container '{c.get('name', '?')}' runs with {why} (all syscalls allowed)")
    return hits


def _fix_seccomp(doc):
    spec = pod_spec(doc)
    if spec is None:
        return
    spec.setdefault("securityContext", {})
    if spec["securityContext"] is None:
        spec["securityContext"] = {}
    spec["securityContext"]["seccompProfile"] = {"type": "RuntimeDefault"}
    for c in containers(spec):
        if _seccomp_type(_sc(c)) not in (None, *SAFE_SECCOMP):
            _ensure_sc(c)["seccompProfile"] = {"type": "RuntimeDefault"}


def _host_port_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    return [f"container '{c.get('name', '?')}' binds host port {p['hostPort']}"
            for c in containers(spec) for p in c.get("ports") or [] if p.get("hostPort")]


def _kernel_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    hits = [f"container '{c.get('name', '?')}' uses procMount: Unmasked"
            for c in containers(spec) if _sc(c).get("procMount") == "Unmasked"]
    for s in (spec.get("securityContext") or {}).get("sysctls") or []:
        if s.get("name") not in SAFE_SYSCTLS:
            hits.append(f"unsafe sysctl '{s.get('name')}' changes the node kernel")
    return hits


# ---------- K02: vulnerable images ----------

def _cve_check(doc, _all):
    spec = pod_spec(doc)
    if spec is None or images.SCANNER is None:
        return []
    hits = []
    for c in containers(spec):
        img = c.get("image")
        if not img:
            continue
        bad = [v for v in images.scan_image(img)
               if v.get("type", "vuln") == "vuln" and v.get("severity") in ("CRITICAL", "HIGH")]
        if bad:
            top = bad[0]
            fixed = f", fixed in {top['fixed']}" if top.get("fixed") else ""
            hits.append(f"image '{img}' has {len(bad)} critical/high CVEs "
                        f"(e.g. {top.get('id')} in {top.get('pkg')}{fixed})")
    return hits


# ---------- K03: RBAC escalation ----------

def _rbac_escalation(doc, _all):
    if doc.get("kind") not in {"Role", "ClusterRole"}:
        return []
    hits = []
    for r in doc.get("rules") or []:
        verbs, res = set(r.get("verbs") or []), set(r.get("resources") or [])
        if "*" in verbs or "*" in res:
            continue  # SN012 already reports wildcards
        if verbs & {"escalate", "bind", "impersonate"}:
            hits.append(f"can {'/'.join(sorted(verbs & {'escalate', 'bind', 'impersonate'}))} "
                        f"on {sorted(res)}: grants itself more power")
        if "pods" in res and "create" in verbs:
            hits.append("can create pods: may start a privileged pod and take the node")
        if res & {"pods/exec", "pods/attach"} and verbs & {"create", "get"}:
            hits.append("can exec into pods: runs commands with every pod's identity")
        if "nodes/proxy" in res:
            hits.append("has nodes/proxy: reaches the kubelet API directly")
        if "serviceaccounts/token" in res and "create" in verbs:
            hits.append("can mint service account tokens: becomes any service account")
    return hits


ANON = {("Group", "system:unauthenticated"), ("User", "system:anonymous"), ("Group", "system:authenticated")}


def _anonymous_binding(doc, _all):
    if doc.get("kind") not in {"RoleBinding", "ClusterRoleBinding"}:
        return []
    role = (doc.get("roleRef") or {}).get("name") or ""
    if role.startswith("system:"):
        return []  # Kubernetes' own default bindings
    return [f"grants role '{role}' to {s.get('name')} (anyone who can reach the API)"
            for s in doc.get("subjects") or [] if (s.get("kind"), s.get("name")) in ANON]


# ---------- K04: centralised policy (Pod Security Admission) ----------

PSA = "pod-security.kubernetes.io/"
SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease"}


def _psa_check(doc, _all):
    if doc.get("kind") != "Namespace":
        return []
    meta = doc.get("metadata") or {}
    if meta.get("name") in SYSTEM_NS:
        return []
    level = (meta.get("labels") or {}).get(PSA + "enforce")
    if level in ("baseline", "restricted"):
        return []
    return [f"namespace has Pod Security Admission enforce={level or 'unset'}; any pod spec is accepted"]


def _fix_psa(doc):
    meta = doc.setdefault("metadata", {})
    labels = meta.setdefault("labels", {}) or {}
    meta["labels"] = labels
    labels[PSA + "enforce"] = "baseline"
    labels.setdefault(PSA + "warn", "restricted")
    labels.setdefault(PSA + "audit", "restricted")


# ---------- control-plane helpers ----------

def component_flags(doc: dict, component: str) -> dict | None:
    """Flags of a control-plane container (static pod), e.g. kube-apiserver; None if not that component."""
    spec = pod_spec(doc)
    if spec is None:
        return None
    for c in containers(spec):
        argv = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]
        image = str(c.get("image", ""))
        if not ((argv and PurePosixPath(argv[0]).name == component)
                or re.search(rf"/{re.escape(component)}:", image)):
            continue
        flags = {}
        for a in argv:
            if a.startswith("--"):
                k, eq, v = a[2:].partition("=")
                flags[k] = v if eq else "true"
        return flags
    return None


# ---------- K05: logging ----------

def _audit_flags(doc, _all):
    f = component_flags(doc, "kube-apiserver")
    if f is None:
        return []
    missing = [k for k in ("audit-log-path", "audit-policy-file") if not f.get(k)]
    return [f"kube-apiserver has no --{k}: API actions are not recorded" for k in missing]


def _audit_policy(doc, _all):
    if doc.get("kind") != "Policy" or not str(doc.get("apiVersion", "")).startswith("audit.k8s.io"):
        return []
    rules = doc.get("rules") or []
    if not rules or all((r or {}).get("level", "None") == "None" for r in rules):
        return ["audit policy records nothing (every rule is level None)"]
    return []


# ---------- K06: authentication ----------

def _apiserver_auth(doc, _all):
    f = component_flags(doc, "kube-apiserver")
    if f is None:
        return []
    hits = []
    if f.get("anonymous-auth", "true") != "false":
        hits.append("kube-apiserver allows anonymous requests (--anonymous-auth is not false)")
    for k in ("token-auth-file", "basic-auth-file"):
        if f.get(k):
            hits.append(f"kube-apiserver uses --{k}: static, never-expiring credentials")
    return hits


def _long_lived_creds(doc, _all):
    kind = doc.get("kind")
    if kind == "Secret" and doc.get("type") == "kubernetes.io/service-account-token":
        return ["legacy service account token Secret: a credential that never expires"]
    if kind == "Config":  # kubeconfig
        hits = []
        for u in doc.get("users") or []:
            cred = (u or {}).get("user") or {}
            for k in ("token", "password", "client-key-data"):
                if cred.get(k):
                    hits.append(f"kubeconfig user '{u.get('name')}' embeds a {k} in the file")
        return hits
    return []


# ---------- K07: NetworkPolicy contents ----------

ANY_CIDR = {"0.0.0.0/0", "::/0"}
METADATA_IP = "169.254.169.254/32"


def _peer_is_any(p: dict) -> bool:
    if not p:
        return True
    if p.get("namespaceSelector") == {} and not p.get("podSelector"):
        return True
    return ((p.get("ipBlock") or {}).get("cidr") in ANY_CIDR
            and not (p.get("ipBlock") or {}).get("except"))


def _netpol_open(doc, _all):
    if doc.get("kind") != "NetworkPolicy":
        return []
    spec = doc.get("spec") or {}
    hits = []
    for r in spec.get("ingress") or []:
        peers = (r or {}).get("from")
        if not peers or any(_peer_is_any(p or {}) for p in peers):
            hits.append("ingress rule accepts traffic from any source")
            break
    for r in spec.get("egress") or []:
        for p in (r or {}).get("to") or []:
            block = (p or {}).get("ipBlock") or {}
            if block.get("cidr") in ANY_CIDR and METADATA_IP not in (block.get("except") or []):
                hits.append("egress to 0.0.0.0/0 includes the cloud metadata IP 169.254.169.254")
    return hits


# ---------- K08: secrets ----------

def _secret_in_git(doc, _all):
    if doc.get("kind") != "Secret" or doc.get("type") == "kubernetes.io/service-account-token":
        return []
    keys = sorted(set((doc.get("data") or {})) | set((doc.get("stringData") or {})))
    return [f"Secret with values {keys} is stored in the manifests (base64 is not encryption)"] if keys else []


def _secret_in_configmap(doc, _all):
    if doc.get("kind") != "ConfigMap":
        return []
    return [f"ConfigMap key '{k}' looks like a secret; ConfigMaps are readable by many roles"
            for k, v in (doc.get("data") or {}).items() if v and SECRET_NAME.search(k)]


# ---------- K09: cluster components ----------

def _apiserver_hardening(doc, _all):
    f = component_flags(doc, "kube-apiserver")
    if f is None:
        return []
    hits = []
    if "AlwaysAllow" in f.get("authorization-mode", "AlwaysAllow").split(","):
        hits.append("--authorization-mode allows every request (AlwaysAllow)")
    if f.get("insecure-port", "0") != "0":
        hits.append(f"--insecure-port={f['insecure-port']} serves the API without auth or TLS")
    if f.get("profiling", "true") != "false":
        hits.append("--profiling is on: leaks internals over /debug/pprof")
    if "NodeRestriction" not in f.get("enable-admission-plugins", "").split(","):
        hits.append("NodeRestriction admission plugin is off: a node can edit other nodes")
    if not f.get("encryption-provider-config"):
        hits.append("no --encryption-provider-config: Secrets are stored unencrypted in etcd")
    return hits


def _kubelet_config(doc, _all):
    if doc.get("kind") != "KubeletConfiguration":
        return []
    authn = doc.get("authentication") or {}
    hits = []
    if (authn.get("anonymous") or {}).get("enabled") is True:
        hits.append("kubelet accepts anonymous requests")
    if (authn.get("webhook") or {}).get("enabled") is False:
        hits.append("kubelet does not check tokens with the API server (webhook auth off)")
    if (doc.get("authorization") or {}).get("mode") == "AlwaysAllow":
        hits.append("kubelet authorization mode is AlwaysAllow")
    if doc.get("readOnlyPort"):
        hits.append(f"kubelet read-only port {doc['readOnlyPort']} is open without auth")
    return hits


def _etcd_check(doc, _all):
    f = component_flags(doc, "etcd")
    if f is None:
        return []
    hits = []
    if not f.get("cert-file"):
        hits.append("etcd serves clients without TLS")
    if f.get("client-cert-auth") != "true":
        hits.append("etcd does not require client certificates: anyone reaching it reads every Secret")
    if f.get("peer-client-cert-auth") != "true":
        hits.append("etcd peers are not authenticated")
    return hits


# ---------- K10: outdated components ----------

REMOVED_APIS = {  # apiVersion (+ optional kind) -> Kubernetes version that removed it
    ("extensions/v1beta1", None): "1.22", ("apps/v1beta1", None): "1.16", ("apps/v1beta2", None): "1.16",
    ("networking.k8s.io/v1beta1", None): "1.22", ("rbac.authorization.k8s.io/v1beta1", None): "1.22",
    ("admissionregistration.k8s.io/v1beta1", None): "1.22", ("apiextensions.k8s.io/v1beta1", None): "1.22",
    ("certificates.k8s.io/v1beta1", None): "1.22", ("coordination.k8s.io/v1beta1", None): "1.22",
    ("scheduling.k8s.io/v1beta1", None): "1.22", ("policy/v1beta1", None): "1.25",
    ("batch/v1beta1", None): "1.25", ("autoscaling/v2beta1", None): "1.25",
    ("discovery.k8s.io/v1beta1", None): "1.25", ("events.k8s.io/v1beta1", None): "1.25",
    ("node.k8s.io/v1beta1", None): "1.25", ("autoscaling/v2beta2", None): "1.26",
    ("flowcontrol.apiserver.k8s.io/v1beta1", None): "1.26", ("flowcontrol.apiserver.k8s.io/v1beta2", None): "1.29",
    ("flowcontrol.apiserver.k8s.io/v1beta3", None): "1.32",
    ("storage.k8s.io/v1beta1", "CSIStorageCapacity"): "1.27",
    ("storage.k8s.io/v1beta1", "CSIDriver"): "1.22", ("storage.k8s.io/v1beta1", "CSINode"): "1.22",
    ("storage.k8s.io/v1beta1", "StorageClass"): "1.22", ("storage.k8s.io/v1beta1", "VolumeAttachment"): "1.22",
}

# Upstream end-of-life per minor (kubernetes.io/releases). Older than the table = unsupported.
# Add a line every release (~every 4 months); unknown newer minors count as supported.
EOL = {32: date(2026, 2, 28), 33: date(2026, 6, 28), 34: date(2026, 10, 27),
       35: date(2027, 2, 28), 36: date(2027, 6, 28)}
CONTROL_PLANE = ("kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy")
VERSION_TAG = re.compile(r"/(kube-[a-z-]+):v?1\.(\d+)(?:\.\d+)?")


def _removed_api(doc, _all):
    api, kind = doc.get("apiVersion"), doc.get("kind")
    gone = REMOVED_APIS.get((api, kind)) or REMOVED_APIS.get((api, None))
    return [f"{kind} uses {api}, removed in Kubernetes {gone}: the next upgrade rejects it"] if gone else []


def minor_supported(minor: int, today: date | None = None) -> bool:
    today = today or date.today()
    if minor < min(EOL):
        return False
    return minor not in EOL or EOL[minor] >= today


def _old_version(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    hits = []
    for c in containers(spec):
        m = VERSION_TAG.search(str(c.get("image", "")))
        if m and m[1] in CONTROL_PLANE and not minor_supported(int(m[2])):
            hits.append(f"{m[1]} is Kubernetes 1.{m[2]}, past end of life: no more security fixes")
    return hits


K_RULES: list[Rule] = [
    Rule("SN016", "No seccomp profile", "medium", _seccomp_check, _fix_seccomp,
         "Set securityContext.seccompProfile.type: RuntimeDefault on the pod (auto-fix)."),
    Rule("SN017", "hostPort binding", "medium", _host_port_check, None,
         "Remove hostPort; expose the app through a Service instead."),
    Rule("SN018", "Unsafe kernel settings", "high", _kernel_check, None,
         "Drop procMount: Unmasked and unsafe sysctls; set node-level tuning on the node, not in pods."),
    Rule("SN019", "Image with known CVEs", "high", _cve_check, None,
         "Rebuild on a patched base image or bump the package to the fixed version, then pin the new digest."),
    Rule("SN020", "RBAC escalation verbs", "high", _rbac_escalation, None,
         "Remove escalate/bind/impersonate, pod create/exec, nodes/proxy and token create from roles that don't "
         "strictly need them; give those powers to named humans through a break-glass role."),
    Rule("SN021", "Binding to anonymous/all users", "critical", _anonymous_binding, None,
         "Bind the role to specific users, groups or service accounts, never system:unauthenticated, "
         "system:anonymous or system:authenticated."),
    Rule("SN022", "No Pod Security Admission", "medium", _psa_check, _fix_psa,
         "Label the namespace pod-security.kubernetes.io/enforce=baseline (auto-fix, with warn/audit=restricted); "
         "move to restricted once the warnings are clean."),
    Rule("SN023", "API audit logging off", "high", _audit_flags, None,
         "Start kube-apiserver with --audit-policy-file and --audit-log-path (or a webhook backend) and ship "
         "the log off the node."),
    Rule("SN024", "Audit policy records nothing", "medium", _audit_policy, None,
         "Log at least Metadata for everything and RequestResponse for secrets, RBAC and exec/attach."),
    Rule("SN025", "Weak API authentication", "critical", _apiserver_auth, None,
         "Set --anonymous-auth=false and remove --token-auth-file/--basic-auth-file; use OIDC or client "
         "certificates."),
    Rule("SN026", "Long-lived credentials", "high", _long_lived_creds, None,
         "Delete legacy token Secrets and embedded kubeconfig secrets; use short-lived tokens "
         "(TokenRequest, exec plugins, OIDC)."),
    Rule("SN027", "NetworkPolicy too open", "medium", _netpol_open, None,
         "Name the allowed peers (podSelector/namespaceSelector) and add 169.254.169.254/32 to the except list "
         "of any 0.0.0.0/0 egress."),
    Rule("SN028", "Secret committed to manifests", "high", _secret_in_git, None,
         "Remove it from git, rotate the values, and deliver it with Sealed Secrets, SOPS or External Secrets."),
    Rule("SN029", "Secret in ConfigMap", "high", _secret_in_configmap, None,
         "Move the value into a Secret (or an external secret store) and rotate it."),
    Rule("SN030", "API server misconfigured", "high", _apiserver_hardening, None,
         "Use --authorization-mode=Node,RBAC, --profiling=false, add NodeRestriction to "
         "--enable-admission-plugins, remove --insecure-port, and set --encryption-provider-config."),
    Rule("SN031", "Kubelet misconfigured", "critical", _kubelet_config, None,
         "In KubeletConfiguration set authentication.anonymous.enabled=false, webhook.enabled=true, "
         "authorization.mode=Webhook and readOnlyPort=0."),
    Rule("SN032", "etcd unprotected", "critical", _etcd_check, None,
         "Run etcd with --cert-file/--key-file, --client-cert-auth=true and --peer-client-cert-auth=true; "
         "only the API server should reach it."),
    Rule("SN033", "Removed Kubernetes API", "high", _removed_api, None,
         "Move the manifest to the current apiVersion (kubectl convert or pluto) before upgrading the cluster."),
    Rule("SN034", "Kubernetes past end of life", "high", _old_version, None,
         "Upgrade one minor version at a time to a supported release (the newest three minors)."),
]
