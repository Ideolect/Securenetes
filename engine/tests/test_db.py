"""Database rules SN039-SN041 and data targets in the attack graph."""
import copy

from securenetes.chokepoints import choke_points, remaining_paths_after
from securenetes.graph import attack_paths, build_graph
from securenetes.intel import engine
from securenetes.loader import load_docs
from securenetes.rules import scan
from securenetes.rules_db import db_engine

from test_securenetes import VULN


def hits(rid, docs=None):
    return [f for f in scan(docs if docs is not None else load_docs([VULN])) if f.rule_id == rid]


def pod(image, env=None, args=None, labels=None, ns="x", name="db"):
    c = {"name": "c", "image": image}
    if env:
        c["env"] = [{"name": k, "value": v} for k, v in env.items()]
    if args:
        c["args"] = args
    return {"kind": "Deployment", "metadata": {"name": name, "namespace": ns},
            "spec": {"selector": {"matchLabels": labels or {"app": name}},
                     "template": {"metadata": {"labels": labels or {"app": name}}, "spec": {"containers": [c]}}}}


def test_detects_db_engines_from_images():
    assert db_engine(pod("redis:7")) == "Redis"
    assert db_engine(pod("docker.io/library/postgres:16")) == "PostgreSQL"
    assert db_engine(pod("bitnami/mongodb:7.0")) == "MongoDB"
    assert db_engine(pod("ghcr.io/acme/api:1.0")) is None
    assert db_engine(pod("oliver006/redis_exporter:1")) is None


def test_sn039_exposed_database():
    d = hits("SN039")
    assert len(d) == 1 and "Redis" in d[0].detail and d[0].resource == "Service/shop/cache-public"


def test_sn040_no_auth_and_secure_configs_pass():
    details = " ".join(f.detail for f in hits("SN040"))
    assert "Redis has no requirepass" in details and "POSTGRES_HOST_AUTH_METHOD=trust" in details
    ok = [pod("redis:7", args=["--requirepass", "$(REDIS_PASSWORD)"]),
          pod("postgres:16", env={"POSTGRES_PASSWORD_FILE": "/run/pw"}, name="pg"),
          pod("mongo:7", env={"MONGO_INITDB_ROOT_PASSWORD": "x"}, name="mg"),
          pod("mysql:8", env={"MYSQL_ROOT_PASSWORD": "x"}, name="my")]
    assert hits("SN040", ok) == []
    assert hits("SN040", [pod("mysql:8", env={"MYSQL_ALLOW_EMPTY_PASSWORD": "yes"})])


def test_sn041_netpol_clears_it():
    db = pod("redis:7", args=["--requirepass", "p"], labels={"app": "cache"})
    assert hits("SN041", [db])
    np = {"kind": "NetworkPolicy", "metadata": {"name": "n", "namespace": "x"},
          "spec": {"podSelector": {"matchLabels": {"app": "cache"}}, "policyTypes": ["Ingress"],
                   "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "api"}}}]}]}}
    assert hits("SN041", [db, np]) == []


def test_attack_paths_now_reach_company_data():
    ends = {p[-1] for p in attack_paths(build_graph(load_docs([VULN])), max_paths=500)}
    assert "Data/shop/cache" in ends   # internet -> LoadBalancer -> Redis, and internet -> web -> Redis


def test_allow_everything_policy_is_not_protection():
    assert any("orders-db" in f.resource for f in hits("SN041"))   # ops has an allow-everything policy


def test_choke_points_cut_paths_to_data():
    docs = load_docs([VULN])
    g = build_graph(docs)
    res = choke_points(g, scan(docs))
    assert remaining_paths_after(g, [p["edge"] for p in res["choke_points"]]) == []
    assert any(a["rule"] == "SN039" or "cache" in a["resource"] for a in res["actions"])


def test_intel_knows_database_dumping():
    row = next(r for r in engine.analyze(scan(load_docs([VULN]))) if r["id"] == "T1213")
    assert row["status"] == "open" and {"SN039", "SN040"} <= {e["rule"] for e in row["enabled_by"]}
