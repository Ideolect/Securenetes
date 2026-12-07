"""Heal map: every attack technique has at least one prevent and one detect-or-respond layer."""
from securenetes.cli import main
from securenetes.intel import engine
from securenetes.intel.heal import EXTRA_ATTACK_TOOLS, HEAL_TOOLS, TECH_HEAL, layers_for
from securenetes.intel.techniques import BY_ID, TECHNIQUES
from securenetes.loader import load_docs
from securenetes.rules import scan

from test_securenetes import VULN

MODES, AUTONOMY = {"prevent", "detect", "respond"}, {"auto", "audit", "approval"}


def test_every_technique_has_heal_layers():
    assert set(TECH_HEAL) == {t.id for t in TECHNIQUES}
    for tid, layers in TECH_HEAL.items():
        assert layers, tid
        assert any(mode == "prevent" for _, mode, _, _ in layers), tid
        for tool, mode, autonomy, how in layers:
            assert tool in HEAL_TOOLS and mode in MODES and autonomy in AUTONOMY and how, (tid, tool)


def test_destructive_responses_always_need_approval():
    for tid, layers in TECH_HEAL.items():
        for tool, mode, autonomy, how in layers:
            if tool in ("Velociraptor", "Pod respawn") or (tool == "Tetragon" and "kill" in how):
                assert autonomy == "approval", (tid, tool)


def test_extra_attack_tools_map_to_real_techniques():
    for name, (scope, techs) in EXTRA_ATTACK_TOOLS.items():
        assert scope in ("k8s", "exploit-dev") and all(t in BY_ID for t in techs), name


def test_analyze_carries_heal_layers_and_new_tools():
    rows = {r["id"]: r for r in engine.analyze(scan(load_docs([VULN])))}
    assert "sqlmap" in rows["T1190"]["tools"] and "Copacetic" in {h["tool"] for h in rows["T1190"]["heal_layers"]}
    assert {h["tool"] for h in rows["T1611"]["heal_layers"]} >= {"KubeArmor", "Tetragon", "Pod respawn"}


def test_tool_report_for_extra_tool():
    rep = engine.tool_report("ghidra", [])
    assert rep["scope"] == "exploit-dev" and {t["id"] for t in rep["techniques"]} == {"T1190", "T1068"}


def test_cli_heal_map(capsys):
    assert main(["intel", "--heal"]) == 0
    out = capsys.readouterr().out
    assert f"{len(TECHNIQUES)}/{len(TECHNIQUES)} techniques have heal layers" in out and "Tetragon" in out
    assert layers_for("T1071")[0]["tool"] == "NetworkPolicy"
