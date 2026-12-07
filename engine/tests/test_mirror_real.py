"""Runs only when a real mirror API server is up (CI job `mirror`, or tools/mirror-plane.sh start)."""
import os
from pathlib import Path

import pytest

from securenetes.fixer import fix_docs
from securenetes.loader import load_docs
from securenetes.mirror import KubectlTwin

CTX = os.environ.get("SN_MIRROR_CONTEXT")
EX = Path(__file__).resolve().parents[1] / "examples"
pytestmark = pytest.mark.skipif(not CTX, reason="no mirror API server (set SN_MIRROR_CONTEXT)")


def twin_for(docs):
    t = KubectlTwin(CTX)
    ok, msg = t.prepare(docs)
    assert ok, msg
    return t


def test_real_api_server_refuses_the_vulnerable_company():
    docs = load_docs([EX / "vulnerable"])
    ok, msg = twin_for(docs).dry_run(docs)
    assert not ok and "privileged" in msg


def test_real_api_server_accepts_the_hardened_company():
    docs = load_docs([EX / "hardened"])
    ok, msg = twin_for(docs).dry_run(docs)
    assert ok, msg


def test_our_fix_passes_the_real_api_server_except_the_manual_hostpath():
    docs = load_docs([EX / "vulnerable"])
    fixed, rep = fix_docs(docs)
    ok, msg = twin_for(docs).dry_run(fixed)
    problems = [l for l in msg.splitlines() if "Error" in l or "would violate" in l]
    assert problems and all("hostPath" in l for l in problems), problems
    assert any(f.rule_id == "SN004" for f in rep.manual)


def test_twin_never_touches_production():
    with pytest.raises(ValueError):
        KubectlTwin("prod-eu-1")
