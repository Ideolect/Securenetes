import json

import pytest

from securenetes.cli import main
from securenetes.intel import catalog, engine
from securenetes.intel.heal import layers_for
from securenetes.intel.techniques import BY_ID


def test_iot_pack_loaded_and_every_tool_heals():
    assert "iot" in catalog.PACKS and catalog.PACKS["iot"]["attack_tools"] >= 20
    for name, (_, scope, techs, _, _) in catalog.CATALOG_TOOLS.items():
        assert scope == "iot" and techs, name
        assert all(layers_for(t) for t in techs), name
    assert BY_ID["T0855"].domain == "iot"
    cov = engine.tool_coverage()
    assert cov["catalog_tools_with_heal_plan"] == cov["catalog_tools"]


def test_new_pack_grows_without_code(tmp_path):
    (tmp_path / "ot.yaml").write_text("""
pack: test-ot
domain: iot
collector: "OT collector"
techniques:
  - {id: SN-TEST-1, name: "Test technique", tactic: Execution, approach: "x"}
attack_tools:
  newtool: {tactic: Execution, techniques: [SN-TEST-1, T0855]}
heal:
  SN-TEST-1:
    - ["ICS protocol firewall", prevent, audit, "block it"]
    - ["Zeek", detect, auto, "watch it"]
""")
    info = catalog.load_pack(tmp_path / "ot.yaml")
    assert info["attack_tools"] == 1 and "newtool" in engine.tools_for("SN-TEST-1")
    assert engine.tool_report("newtool", [])["scope"] == "iot"


@pytest.mark.parametrize("body, why", [
    ("attack_tools:\n  x: {tactic: E, techniques: [NOPE]}\n", "unknown"),
    ("techniques:\n  - {id: SN-T2, name: n, tactic: t, approach: a}\n", "heal layers"),
    ("heal:\n  T0855:\n    - [NotATool, prevent, auto, x]\n", "fix heal layer"),
    ("heal:\n  T0855:\n    - [Zeek, respond, auto, x]\n", "need approval"),
])
def test_pack_without_heal_is_refused(tmp_path, body, why):
    f = tmp_path / "bad.yaml"
    f.write_text("pack: bad\ndomain: iot\n" + body)
    with pytest.raises(catalog.CatalogError, match=why):
        catalog.load_pack(f)


def test_many_tools_one_heal_plan(infra_license, capsys):
    assert main(["intel", "--tool", "Responder", "mqtt-pwn", "Flipper Zero", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["tools"]) == 3
    tools = {h["tool"] for stage in out["heal_plan"].values() for h in stage}
    assert {"Disable LLMNR/NBT-NS", "MQTT auth + TLS + ACL", "Device control (USBGuard / GPO)"} <= tools
