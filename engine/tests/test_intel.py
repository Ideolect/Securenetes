"""Intel layer: ATT&CK techniques, red-team tool map, and heal suggestions."""
import json

from securenetes.cli import main
from securenetes.graph import attack_paths, build_graph
from securenetes.intel import engine
from securenetes.intel.techniques import BY_ID, TECHNIQUES
from securenetes.intel.tools import SOURCE_ENTRIES, TOOLS
from securenetes.loader import load_docs
from securenetes.rules import RULES_BY_ID, scan

from test_securenetes import HARD, VULN

SCOPES = {"k8s", "cloud", "windows-ad", "human", "physical"}


def test_tool_list_is_complete_and_valid():
    assert len(TOOLS) == 133 and SOURCE_ENTRIES == 134          # WMIOps is listed twice in the source
    for name, (tactic, scope, techs) in TOOLS.items():
        assert scope in SCOPES, name
        assert all(t in BY_ID for t in techs), name
        if scope == "k8s":
            assert techs, f"{name} is k8s-relevant but maps to no technique"


def test_every_technique_points_at_real_rules():
    for t in TECHNIQUES:
        assert all(r in RULES_BY_ID for r in t.blocked_by), t.id
        assert t.blocked_by or t.gap, f"{t.id} has no rule and no stated gap"


def test_vulnerable_infra_opens_techniques_with_heal():
    rows = {r["id"]: r for r in engine.analyze(scan(load_docs([VULN])))}
    esc = rows["T1611"]
    assert esc["status"] == "open" and "SN001" in esc["heal_auto"] and "LinPEAS" in esc["tools"]
    assert rows["T1071"]["status"] == "open" and "Havoc" in rows["T1071"]["tools"]
    assert rows["T1584.001"]["status"] == "open" and "subzy" in rows["T1584.001"]["tools"]
    pairs = [(e["rule"], e["resource"]) for e in esc["enabled_by"]]
    assert len(pairs) == len(set(pairs))


def test_hardened_infra_closes_what_it_checks():
    rows = engine.analyze(scan(load_docs([HARD])))
    assert not [r for r in rows if r["status"] == "open"]
    assert {r["status"] for r in rows} <= {"closed", "gap"}


def test_fixing_closes_escape_to_host_auto_rules():
    from securenetes.fixer import fix_docs
    fixed, _ = fix_docs(load_docs([VULN]))
    esc = next(r for r in engine.analyze(scan(fixed)) if r["id"] == "T1611")
    assert not esc["heal_auto"]          # only manual items (hostPath, sysctls) remain


def test_attack_path_hops_are_named():
    g = build_graph(load_docs([VULN]))
    labels = {(s, d): lbl for s, d, lbl in g.edges}
    hops = [h for p in attack_paths(g) for h in engine.explain_path(p, labels)]
    assert any("T1611" in h["techniques"] for h in hops)
    assert any(h["from"] == "internet" and h["techniques"] == ["T1133", "T1078"] for h in hops)


def test_tool_report_for_windows_tool_maps_to_ad_techniques():
    rep = engine.tool_report("mimikatz", [])
    ids = {t["id"] for t in rep["techniques"]}
    assert rep["scope"] == "windows-ad" and {"T1003.001", "T1003.006"} <= ids


def test_every_tool_and_technique_has_a_heal_plan():
    from securenetes.intel.heal import layers_for
    from securenetes.intel.techniques import TECHNIQUES
    from securenetes.intel.tools import TOOLS
    assert all(techs for _, _, techs in TOOLS.values())
    assert all(layers_for(t.id) for t in TECHNIQUES)
    cov = engine.tool_coverage()
    assert cov["tools_with_heal_plan"] == cov["unique_tools"]
    assert {"windows-ad", "email-people", "physical"} <= set(cov["detection_waits_for_collector"])


def test_intel_cli(infra_license, capsys):
    assert main(["intel", "--tools", "--json"]) == 0
    cov = json.loads(capsys.readouterr().out)
    assert sum(cov["by_scope"].values()) == 133
    assert main(["intel", str(VULN), "--tool", "LinPEAS"]) == 0
    out = capsys.readouterr().out
    assert "T1611" in out and "HEAL" in out
    assert main(["intel", str(VULN)]) == 0
    assert "Attack paths, hop by hop" in capsys.readouterr().out


def test_intel_is_part_of_free(capsys):
    assert main(["intel", "--tools"]) == 0
    assert "133 tools" in capsys.readouterr().out
