"""Free shows every hole; paid closes them. These tests pin the split."""
import time

import pytest

from securenetes.cli import main
from securenetes.plans import FREE, PLANS, cheapest_plan_with

from test_securenetes import VULN


def test_free_is_impressive_but_cannot_heal():
    assert {"scan", "viz", "json", "intel"} <= set(FREE.features)
    assert not {"fix", "lock", "chokepoints", "gate", "mirror"} & set(FREE.features)
    assert FREE.limits["max_resources"] == 100 and FREE.limits["ask_per_day"] == 3


def test_paid_plans_grow_monotonically():
    s, b, i = (set(PLANS[p].features) for p in ("startup", "business", "infra"))
    assert set(FREE.features) < s < b <= i
    assert cheapest_plan_with("chokepoints").id == "startup"
    assert cheapest_plan_with("mirror").id == "business"


def test_free_chokepoints_shows_count_not_list(capsys):
    assert main(["chokepoints", str(VULN)]) == 0
    out = capsys.readouterr().out
    assert "fix(es) would close all" in out and "SN014" not in out and "upgrade to Startup" in out


def test_paid_chokepoints_shows_list(infra_license, capsys):
    assert main(["chokepoints", str(VULN)]) == 0
    assert "SN014" in capsys.readouterr().out


def test_free_report_teases_choke_points(capsys):
    assert main(["report", "--k8s", str(VULN)]) == 0
    out = capsys.readouterr().out
    assert "would close all of them" in out and "Solution first" not in out


def test_free_ask_quota(tmp_path, capsys):
    db = str(tmp_path / "k.db")
    from securenetes.knowledge import Knowledge
    kb = Knowledge(db)
    kb.build_core()
    kb.close()
    for _ in range(3):
        assert main(["ask", "LinPEAS", "--db", db]) == 0
    assert main(["ask", "LinPEAS", "--db", db]) == 4
    assert "3 answers a day" in capsys.readouterr().err


def test_mirror_needs_business(signer, capsys):
    tok = signer.issue(tenant_id="t", tenant_name="T", plan_id="startup", expires_at=int(time.time()) + 60)
    assert main(["--license", tok, "verify", str(VULN)]) == 4
    assert "upgrade to Business" in capsys.readouterr().err
