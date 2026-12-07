"""Runtime defences checked by a real API server with the real Tetragon and KubeArmor CRDs."""
import os
from pathlib import Path

import pytest

from securenetes import respond
from securenetes.loader import load_docs
from securenetes.mirror import KubectlTwin

CTX = os.environ.get("SN_MIRROR_CONTEXT")
ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not CTX, reason="no mirror API server (set SN_MIRROR_CONTEXT)")


@pytest.fixture(scope="module")
def twin():
    t = KubectlTwin(CTX)
    ok, msg = t.install_crds(ROOT / "tools" / "crds")
    assert ok, msg
    return t


def test_every_generated_defence_passes_the_real_schemas(twin):
    docs = load_docs([ROOT / "examples" / "vulnerable"])
    assert twin.prepare(docs)[0]
    p = respond.plan(docs, compromised=["Deployment/shop/web"])
    ok, msg = twin.dry_run(p["objects"])
    assert ok, msg


def test_the_mirror_really_rejects_a_broken_policy(twin):
    bad = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
           "metadata": {"name": "bad", "namespace": "default"},
           "spec": {"kprobes": [{"call": "sys_setns", "syscall": True,
                                 "selectors": [{"matchActions": [{"action": "Explode"}]}]}]}}
    ok, msg = twin.dry_run([bad])
    assert not ok and "Unsupported value" in msg
