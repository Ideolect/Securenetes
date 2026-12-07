"""Choke points: the min cut must close every attack path, cheaply and deterministically."""
import json

from securenetes.chokepoints import choke_points, min_cut, remaining_paths_after
from securenetes.cli import main
from securenetes.graph import INTERNET, NODE_ESCAPE, Graph, attack_paths, build_graph
from securenetes.loader import load_docs
from securenetes.rules import scan

from test_securenetes import HARD, VULN


def _solve(path):
    docs = load_docs([path])
    g = build_graph(docs)
    return g, choke_points(g, scan(docs))


def test_cut_closes_every_path_on_vulnerable_infra():
    g, res = _solve(VULN)
    assert res["paths"] > 0 and res["choke_points"]
    assert remaining_paths_after(g, [p["edge"] for p in res["choke_points"]]) == []


def test_every_choke_point_has_a_concrete_fix():
    _, res = _solve(VULN)
    for p in res["choke_points"]:
        assert p["fixes"], p
    # The anonymous binding grants two powers but is ONE action.
    sn021 = [a for a in res["actions"] if a["rule"] == "SN021"]
    assert len(sn021) == 1


def test_prefers_cheap_fixes_over_breaking_the_app():
    # internet -> svc -> pod -> node; the pod also escapes. Cutting "routes to" (50) must lose to
    # the cheaper links.
    g = Graph()
    for n, k in [(INTERNET, "Internet"), ("Service/a/s", "Service"), ("Deployment/a/d", "Deployment"),
                 (NODE_ESCAPE, "Target")]:
        g.add_node(n, k)
    g.add_edge(INTERNET, "Service/a/s", "LoadBalancer")
    g.add_edge("Service/a/s", "Deployment/a/d", "routes to")
    g.add_edge("Deployment/a/d", NODE_ESCAPE, "can escape to")
    cost, cut, _ = min_cut(g)
    assert cut == [("Deployment/a/d", NODE_ESCAPE)] and cost == 1


def test_shared_link_beats_many_small_ones():
    # Two secrets behind one exposed service: one cut at the entrance (4) beats two "reads" (4+4).
    g = Graph()
    g.add_node(INTERNET, "Internet")
    g.add_edge(INTERNET, "Service/a/s", "LoadBalancer")
    g.add_edge("Service/a/s", "Deployment/a/d", "routes to")
    for s in ("Secret/a/x", "Secret/a/y"):
        g.add_node(s, "Secret")
        g.add_edge("Deployment/a/d", s, "reads")
    cost, cut, _ = min_cut(g)
    assert cut == [(INTERNET, "Service/a/s")] and cost == 4
    assert remaining_paths_after(g, [list(e) for e in cut]) == []


def test_hardened_has_nothing_to_cut():
    _, res = _solve(HARD)
    assert res == {"paths": 0, "choke_points": [], "actions": [], "total_cost": 0}


def test_deterministic():
    assert json.dumps(_solve(VULN)[1]) == json.dumps(_solve(VULN)[1])


def test_cli(infra_license, capsys):
    assert main(["chokepoints", str(VULN)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("SOLUTION:") and "close all" in out
    assert main(["chokepoints", str(VULN), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["choke_points"]
    assert attack_paths(build_graph(load_docs([HARD]))) == []
