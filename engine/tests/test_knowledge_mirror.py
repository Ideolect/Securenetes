"""Knowledge index + `ask`, and the mirror dual gate (canaries, twin dry-run, prober)."""
import base64
import json

import pytest

from securenetes.cli import main
from securenetes.fixer import fix_docs
from securenetes.knowledge import Knowledge
from securenetes.loader import load_docs
from securenetes.mirror import CANARY_PREFIX, KubectlTwin, canary, leaked, verify_heal
from securenetes.rules import scan

from test_securenetes import VULN

SEED = b"s" * 32


# ---------- knowledge ----------

@pytest.fixture
def kb(tmp_path):
    k = Knowledge(tmp_path / "kb.db")
    k.build_core()
    k.add_findings(scan(load_docs([VULN])))
    yield k
    k.close()


def test_index_holds_rules_techniques_tools_findings(kb):
    s = kb.stats()
    from securenetes.intel.techniques import TECHNIQUES
    from securenetes.rules import RULES
    assert s["rule"] == len(RULES) and s["technique"] == len(TECHNIQUES) and s["tool"] == 133 and s["finding"] > 0


def test_ask_crypto_miner_leads_with_open_fix(kb):
    ans = kb.answer("crypto miner kaise rokein")
    assert "T1496" in ans["techniques"]
    first = ans["fixes"][0]
    assert first["rule"] == "SN007" and first["open_in_your_infra"] and first["auto_fix"]


def test_ask_by_tool_name(kb):
    ans = kb.answer("LinPEAS")
    assert "LinPEAS" in ans["tools"] and any(f["rule"] == "SN001" for f in ans["fixes"])


def test_ask_is_injection_safe(kb):
    assert kb.answer('") OR 1=1; DROP TABLE item; --')["question"]
    from securenetes.rules import RULES
    assert kb.stats()["rule"] == len(RULES)


def test_import_external_repos(kb, tmp_path):
    f = tmp_path / "repos.jsonl"
    f.write_text(json.dumps({"name": "kube-hunter", "url": "https://example.invalid/kh",
                             "description": "hunts for weaknesses in Kubernetes clusters",
                             "techniques": ["T1613", "T9999"]}) + "\n\n")
    assert kb.import_jsonl(f) == 1
    ans = kb.answer("kube-hunter")
    assert "kube-hunter" in ans["tools"] and any(x["rule"] == "SN011" for x in ans["fixes"])


def test_ask_cli(infra_license, tmp_path, capsys):
    db = str(tmp_path / "k.db")
    assert main(["ask", "anything", "--db", db]) == 4                      # not built yet
    assert main(["knowledge", "build", "--db", db, "--scan", str(VULN)]) == 0
    capsys.readouterr()
    assert main(["ask", "secret", "in", "git", "--db", db]) == 0
    assert capsys.readouterr().out.startswith("SOLUTION:")


# ---------- canaries ----------

def test_canary_removes_every_real_secret():
    docs = load_docs([VULN])
    safe, where = canary(docs, SEED)
    dumped = json.dumps(safe)
    for real in ("hunter2", "sk_test_fake", "abcdef.0123456789abcdef"):
        assert real in json.dumps(docs) and real not in dumped
    assert where and all(t.startswith(CANARY_PREFIX) for t in where)
    sec = next(d for d in safe if d.get("kind") == "Secret" and d.get("stringData"))
    assert sec["stringData"]["password"].startswith(CANARY_PREFIX)


def test_canary_is_deterministic_per_seed_and_traceable():
    docs = load_docs([VULN])
    a, wa = canary(docs, SEED)
    b, wb = canary(docs, SEED)
    assert wa == wb and canary(docs, b"x" * 32)[1] != wa
    tok = next(iter(wa))
    assert leaked(f"attacker printed {tok} here", wa) == [wa[tok]]
    b64 = base64.b64encode(tok.encode()).decode()
    assert leaked(b64, wa) == []   # evidence must be decoded by the prober before judging


# ---------- dual gate ----------

class FakeTwin:
    def __init__(self, ok=True):
        self.ok, self.seen = ok, None

    def dry_run(self, docs):
        self.seen = json.dumps(docs)
        return self.ok, "" if self.ok else "admission webhook denied"


class FakeProber:
    """Attack prints a canary only if the pod is still privileged; health fails if told to."""

    def __init__(self, healthy=True):
        self.healthy = healthy

    def attack(self, path, docs):
        for d in docs:
            if d.get("kind") == "Secret" and d.get("stringData"):
                stolen = d["stringData"]["password"]
        privileged = any(c.get("securityContext", {}).get("privileged") for d in docs if d.get("kind") == "Deployment"
                         for c in d["spec"]["template"]["spec"]["containers"])
        return f"cat /host/secret -> {stolen}" if privileged else "permission denied"

    def health(self, docs):
        return self.healthy


def _before_after():
    docs = load_docs([VULN])
    fixed, rep = fix_docs(docs)
    return docs, fixed, not rep.failed


def test_proven_and_shipped_when_attack_blocked_and_app_healthy():
    before, after, ok = _before_after()
    twin = FakeTwin()
    v = verify_heal(before, after, ["internet"], SEED, twin=twin, prober=FakeProber(), static_ok=ok)
    assert (v.proof, v.exploit_before, v.exploit_retest, v.health, v.ship) == \
        ("proven", "OPEN", "BLOCKED", "PASS", True)
    assert "hunter2" not in twin.seen   # the twin never saw a real secret


def test_not_shipped_when_patch_breaks_the_app():
    before, after, ok = _before_after()
    v = verify_heal(before, after, [], SEED, twin=FakeTwin(), prober=FakeProber(healthy=False), static_ok=ok)
    assert v.exploit_retest == "BLOCKED" and v.health == "FAIL" and not v.ship


def test_not_shipped_when_twin_rejects():
    before, after, ok = _before_after()
    v = verify_heal(before, after, [], SEED, twin=FakeTwin(ok=False), prober=FakeProber(), static_ok=ok)
    assert v.t1_dry_run == "FAIL" and not v.ship and v.exploit_retest == "SKIPPED"


def test_without_prober_it_stays_advisory():
    before, after, ok = _before_after()
    v = verify_heal(before, after, [], SEED, twin=None, prober=None, static_ok=ok)
    assert v.ship and v.proof == "advisory"


def test_twin_refuses_production_context():
    with pytest.raises(ValueError):
        KubectlTwin("eks-prod-mumbai")
