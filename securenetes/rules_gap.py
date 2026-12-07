"""Rules SN035-SN038: holes found by mapping red-team tools and Kubernetes Goat.

SN035  subdomain takeover precondition   (subzy, reconftw, dnsrecon; ATT&CK T1584.001)
SN036  no image signature verification   (msfvenom-style implanted images; T1525, T1204.003)
SN037  secret baked into an image layer  (Goat #1, #15; T1552.001) - needs `scan --cve` (Trivy)
SN038  container registry without auth   (Goat #7; T1525, T1133)
"""
from __future__ import annotations

import re

from . import images
from .loader import containers, namespace, pod_spec
from .rules import Rule, _image_tag

# Third-party hosts that are claimable by anyone once the owner deletes the resource.
TAKEOVER_SUFFIXES = (
    ".s3.amazonaws.com", ".s3-website", ".cloudfront.net", ".elasticbeanstalk.com", ".herokuapp.com",
    ".herokudns.com", ".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net", ".blob.core.windows.net",
    ".github.io", ".netlify.app", ".vercel.app", ".pages.dev", ".firebaseapp.com", ".web.app",
    ".storage.googleapis.com", ".myshopify.com", ".zendesk.com", ".fastly.net", ".ghost.io",
)


def _takeover(doc, all_docs):
    kind, spec = doc.get("kind"), doc.get("spec") or {}
    if kind == "Service" and spec.get("type") == "ExternalName":
        host = str(spec.get("externalName", "")).lower().rstrip(".")
        if any(s in host for s in TAKEOVER_SUFFIXES):
            return [f"ExternalName points at third-party host {host}: if that resource is deleted, anyone can claim it"]
        return []
    if kind != "Ingress":
        return []
    ns = namespace(doc)
    services = {(d.get("metadata") or {}).get("name") for d in all_docs
                if d.get("kind") == "Service" and namespace(d) == ns}
    if not services:
        return []  # this scan doesn't include the namespace's Services: can't judge
    hits = []
    for rule in spec.get("rules") or []:
        for p in ((rule.get("http") or {}).get("paths")) or []:
            svc = (((p.get("backend") or {}).get("service")) or {}).get("name")
            if svc and svc not in services:
                hits.append(f"host {rule.get('host', '*')} routes to missing Service '{svc}' (dangling route)")
    return hits


SIGNING_KINDS = {"ClusterImagePolicy", "ImagePolicy"}   # sigstore policy-controller, Ratify, ...


def _has_signing_policy(all_docs) -> bool:
    for d in all_docs:
        if d.get("kind") in SIGNING_KINDS:
            return True
        if d.get("kind") in ("ClusterPolicy", "Policy") and any(
                r.get("verifyImages") for r in (d.get("spec") or {}).get("rules") or []):
            return True  # Kyverno verifyImages
    return False


def _unsigned_images(doc, all_docs):
    spec = pod_spec(doc)
    if spec is None or _has_signing_policy(all_docs):
        return []
    return [f"image '{c.get('image')}' is neither digest-pinned nor signature-verified"
            for c in containers(spec) if _image_tag(str(c.get("image", ""))) != "digest"]


def _secret_in_layer(doc, _all):
    spec = pod_spec(doc)
    if spec is None or images.SCANNER is None:
        return []
    hits = []
    for c in containers(spec):
        found = [v for v in images.scan_image(str(c.get("image", ""))) if v.get("type") == "secret"]
        if found:
            hits.append(f"image '{c.get('image')}' has {len(found)} secret(s) baked into its layers "
                        f"(e.g. {found[0].get('id')} in {found[0].get('pkg')})")
    return hits


REGISTRY_IMAGE = re.compile(r"(^|[/_-])(registry|distribution|zot|harbor-registry)([:@_-]|$)")


def _open_registry(doc, _all):
    spec = pod_spec(doc)
    if spec is None:
        return []
    hits = []
    for c in containers(spec):
        image = str(c.get("image", "")).rsplit("/", 1)[-1]
        ports = {p.get("containerPort") for p in c.get("ports") or []}
        if not (REGISTRY_IMAGE.search(image) or (5000 in ports and "registry" in str(c.get("name", "")))):
            continue
        env = {e.get("name", "") for e in c.get("env") or []}
        if not any(n.startswith("REGISTRY_AUTH") for n in env):
            hits.append(f"container '{c.get('name', '?')}' runs an image registry with no authentication "
                        "(anyone in the cluster can pull or push images)")
    return hits


GAP_RULES: list[Rule] = [
    Rule("SN035", "Subdomain takeover risk", "high", _takeover, None,
         "Delete the DNS record / ExternalName or the dangling Ingress rule before deleting the cloud resource; "
         "keep DNS and workloads in the same change.", scope="cluster"),
    Rule("SN036", "No image signature verification", "medium", _unsigned_images, None,
         "Pin images by @sha256 digest and enforce signatures (cosign + Kyverno verifyImages or sigstore "
         "policy-controller).", scope="cluster"),
    Rule("SN037", "Secret baked into image", "critical", _secret_in_layer, None,
         "Rotate the leaked value now, remove it from the Dockerfile/build context (.dockerignore, build secrets), "
         "rebuild and delete the old image tags."),
    Rule("SN038", "Unauthenticated image registry", "high", _open_registry, None,
         "Enable registry auth (REGISTRY_AUTH htpasswd/token) with TLS, and allow only the CI identity to push."),
]
