"""Mirror proof: test a heal on a copy before it touches the real company.

Tiers (fastest first; each only runs if the one before passed):
  T0  static re-scan        the rule stops firing                (fixer.py, ms)
  T1  API twin dry-run      `kubectl apply --dry-run=server` on a k3s/vcluster
                            twin: the patch is valid for that cluster (seconds)
  T2  microVM proof         a Prober (Firecracker/kind) replays the attack on
                            the canaried copy, before and after the patch, and
                            runs the app's health probe (tens of seconds)

Dual gate: a heal is shippable only when T1 passes and, if T2 ran,
exploit_retest == BLOCKED and health == PASS. A finding is *proven* only when
the T2 attack read a canary; otherwise it stays *advisory*.

Real secret values never enter the mirror: canary() swaps every one for a
unique, traceable token first.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Protocol

import yaml

from .loader import containers, pod_spec, ref
from .rules import SECRET_NAME

CANARY_PREFIX = "SNCANARY-"


# ---------- canary secrets ----------

def _token(seed: bytes, where: str) -> str:
    return CANARY_PREFIX + hmac.new(seed, where.encode(), hashlib.sha256).hexdigest()[:20]


def canary(docs: list[dict], seed: bytes) -> tuple[list[dict], dict[str, str]]:
    """Copy of docs with every secret value replaced by a canary. Returns (docs, token -> where)."""
    out, where = copy.deepcopy(docs), {}

    def swap(container: dict, key: str, label: str, b64: bool = False):
        tok = _token(seed, label)
        where[tok] = label
        container[key] = base64.b64encode(tok.encode()).decode() if b64 else tok

    for d in out:
        r = ref(d)
        if d.get("kind") == "Secret":
            for k in list(d.get("data") or {}):
                swap(d["data"], k, f"{r}:{k}", b64=True)
            for k in list(d.get("stringData") or {}):
                swap(d["stringData"], k, f"{r}:{k}")
        elif d.get("kind") == "ConfigMap":
            for k in list(d.get("data") or {}):
                if SECRET_NAME.search(k):
                    swap(d["data"], k, f"{r}:{k}")
        elif d.get("kind") == "Config":  # kubeconfig
            for u in d.get("users") or []:
                cred = (u or {}).get("user") or {}
                for k in ("token", "password", "client-key-data"):
                    if cred.get(k):
                        swap(cred, k, f"{r}:{u.get('name')}:{k}")
        spec = pod_spec(d)
        for c in containers(spec) if spec else []:
            for e in c.get("env") or []:
                if e.get("value") and SECRET_NAME.search(e.get("name", "")):
                    swap(e, "value", f"{r}:{c.get('name')}:{e['name']}")
    return out, where


def leaked(evidence: str, canaries: dict[str, str]) -> list[str]:
    """Which secrets an attack actually reached, judged by canaries in its output."""
    return sorted(where for tok, where in canaries.items() if tok in evidence)


# ---------- runners ----------

class Twin(Protocol):
    def dry_run(self, docs: list[dict]) -> tuple[bool, str]: ...


class Prober(Protocol):
    def attack(self, path: list[str], docs: list[dict]) -> str: ...   # returns raw evidence (stdout etc.)
    def health(self, docs: list[dict]) -> bool: ...


class KubectlTwin:
    """T1: server-side dry run against a twin cluster (k3s, vcluster, kind). Never a production context."""

    def __init__(self, context: str, kubectl: str = "kubectl", timeout: int = 60):
        if not context or "prod" in context.lower():
            raise ValueError("give the TWIN's kube context, never production")
        if not shutil.which(kubectl):
            raise FileNotFoundError("kubectl not found on PATH")
        self.context, self.kubectl, self.timeout = context, kubectl, timeout

    def _kubectl(self, args: list[str], body: str) -> subprocess.CompletedProcess:
        return subprocess.run([self.kubectl, "--context", self.context, *args, "-f", "-"],
                              input=body, capture_output=True, text=True, timeout=self.timeout, check=False)

    def prepare(self, docs: list[dict], pod_security: str = "restricted") -> tuple[bool, str]:
        """Create the company's namespaces in the twin (only there), each with a default ServiceAccount and
        Pod Security enforcement, so the twin's API server judges workloads like a hardened cluster."""
        nss = sorted({d.get("metadata", {}).get("namespace") or "default" for d in docs}
                     | {d["metadata"]["name"] for d in docs if d.get("kind") == "Namespace"})
        objs = []
        for ns in nss:
            level = "privileged" if ns == "kube-system" else pod_security   # control-plane pods, as in real clusters
            labels = {f"pod-security.kubernetes.io/{m}": level for m in ("enforce", "warn")}
            objs.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": labels}})
            objs.append({"apiVersion": "v1", "kind": "ServiceAccount",
                         "metadata": {"name": "default", "namespace": ns}})
        out = self._kubectl(["apply"], yaml.safe_dump_all(objs, sort_keys=False))
        return out.returncode == 0, (out.stdout + out.stderr).strip()[-2000:]

    def install_crds(self, folder) -> tuple[bool, str]:
        """Install real CRDs (Tetragon, KubeArmor, ...) into the twin so their policies are schema-checked."""
        from pathlib import Path
        body = "\n---\n".join(p.read_text() for p in sorted(Path(folder).glob("*.yaml")))
        out = self._kubectl(["apply"], body)
        return out.returncode == 0, (out.stdout + out.stderr).strip()[-2000:]

    def dry_run(self, docs: list[dict]) -> tuple[bool, str]:
        docs = [d for d in docs if d.get("kind") != "Namespace"]   # the twin owns namespace settings
        body = yaml.safe_dump_all([{k: v for k, v in d.items() if k != "_source"} for d in docs], sort_keys=False)
        out = self._kubectl(["apply", "--dry-run=server"], body)
        warned = "would violate PodSecurity" in out.stderr   # controllers' pods would be refused later
        return out.returncode == 0 and not warned, (out.stdout + out.stderr).strip()[-2000:]


# ---------- dual gate ----------

@dataclass
class Verdict:
    t0_static: str = "PASS"
    t1_dry_run: str = "SKIPPED"
    exploit_before: str = "SKIPPED"      # OPEN = attack worked on the unpatched mirror
    exploit_retest: str = "SKIPPED"      # BLOCKED = attack failed after the patch
    health: str = "SKIPPED"
    proof: str = "advisory"              # proven only when a canary was stolen before the patch
    leaked: list[str] = field(default_factory=list)
    ship: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def verify_heal(before: list[dict], after: list[dict], path: list[str], seed: bytes,
                twin: Twin | None = None, prober: Prober | None = None, static_ok: bool = True) -> Verdict:
    v = Verdict(t0_static="PASS" if static_ok else "FAIL")
    if not static_ok:
        v.notes.append("rule still fires after the patch")
        return v
    after_c, _ = canary(after, seed)
    if twin is not None:
        ok, msg = twin.dry_run(after_c)
        v.t1_dry_run = "PASS" if ok else "FAIL"
        if not ok:
            v.notes.append(f"twin rejected the patch: {msg[-300:]}")
            return v
    if prober is not None:
        before_c, canaries = canary(before, seed)
        v.leaked = leaked(prober.attack(path, before_c), canaries)
        v.exploit_before = "OPEN" if v.leaked else "NOT-REPRODUCED"
        v.proof = "proven" if v.leaked else "advisory"
        _, canaries_after = canary(after, seed)
        v.exploit_retest = "OPEN" if leaked(prober.attack(path, after_c), canaries_after) else "BLOCKED"
        v.health = "PASS" if prober.health(after_c) else "FAIL"
        v.ship = v.t1_dry_run != "FAIL" and v.exploit_retest == "BLOCKED" and v.health == "PASS"
        if v.health == "FAIL":
            v.notes.append("patch blocks the attack but breaks the app: not shipped")
    else:
        v.ship = v.t1_dry_run in ("PASS", "SKIPPED")
        v.notes.append("no microVM prober: tested statically" + (" and on the API twin" if twin else "")
                       + "; finding stays advisory")
    return v
