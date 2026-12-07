"""Rules SN039-SN041: databases (Postgres, MySQL/MariaDB, MongoDB, Redis, Elasticsearch, ...).

SN039  database reachable from outside the cluster      (Service LoadBalancer/NodePort on a DB)
SN040  database that accepts connections without a password
SN041  database with no NetworkPolicy limiting who can connect

The graph also gets a `Data/<ns>/<workload>` target behind every database
workload, so attack paths and choke points now end at the company's data.
"""
from __future__ import annotations

import re

from .loader import containers, namespace, pod_labels, pod_spec, ref
from .rules import Rule

# image name -> engine; ports that identify a DB service
DB_IMAGES = {
    "postgres": "PostgreSQL", "postgis": "PostgreSQL", "bitnami/postgresql": "PostgreSQL",
    "mysql": "MySQL", "mariadb": "MariaDB", "bitnami/mysql": "MySQL", "percona": "MySQL",
    "mongo": "MongoDB", "bitnami/mongodb": "MongoDB",
    "redis": "Redis", "bitnami/redis": "Redis", "valkey": "Redis", "keydb": "Redis",
    "elasticsearch": "Elasticsearch", "opensearch": "OpenSearch", "couchdb": "CouchDB",
    "cassandra": "Cassandra", "mcr.microsoft.com/mssql": "SQL Server", "memcached": "Memcached",
    "neo4j": "Neo4j", "clickhouse": "ClickHouse", "influxdb": "InfluxDB", "rabbitmq": "RabbitMQ",
}
DB_PORTS = {5432: "PostgreSQL", 3306: "MySQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
            5984: "CouchDB", 9042: "Cassandra", 1433: "SQL Server", 11211: "Memcached", 7687: "Neo4j",
            8123: "ClickHouse", 8086: "InfluxDB", 5672: "RabbitMQ"}


def db_engine(doc: dict) -> str | None:
    spec = pod_spec(doc)
    if spec is None:
        return None
    for c in containers(spec):
        image = str(c.get("image", "")).split("@")[0].rsplit(":", 1)[0].lower()
        for key, engine in DB_IMAGES.items():
            if image == key or image.endswith("/" + key) or image.startswith(key + "/") or image == f"library/{key}" \
                    or ("/" in key and image.endswith(key)):
                return engine
    for c in containers(spec):   # custom image: recognise the database by the port it listens on
        for p in c.get("ports") or []:
            if p.get("containerPort") in DB_PORTS:
                return DB_PORTS[p["containerPort"]]
    return None


def _env(c: dict) -> dict[str, str]:
    return {str(e.get("name")): ("<from secret>" if e.get("valueFrom") else str(e.get("value", "")))
            for e in c.get("env") or []}


def _argv(c: dict) -> str:
    return " ".join(str(x) for x in (c.get("command") or []) + (c.get("args") or []))


def _no_auth(engine: str, c: dict) -> str | None:
    env, argv = _env(c), _argv(c)
    if engine == "PostgreSQL":
        if env.get("POSTGRES_HOST_AUTH_METHOD", "").lower() == "trust":
            return "POSTGRES_HOST_AUTH_METHOD=trust lets anyone log in without a password"
        if not ({"POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE", "POSTGRESQL_PASSWORD"} & env.keys()):
            return "no POSTGRES_PASSWORD: the server will not start safely or allows trust auth"
    if engine in ("MySQL", "MariaDB"):
        for k in ("MYSQL_ALLOW_EMPTY_PASSWORD", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "ALLOW_EMPTY_PASSWORD"):
            if env.get(k, "").lower() in ("yes", "true", "1"):
                return f"{k}=yes: root has an empty password"
    if engine == "MongoDB":
        if not ({"MONGO_INITDB_ROOT_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD_FILE", "MONGODB_ROOT_PASSWORD"} & env.keys()) \
                and "--auth" not in argv:
            return "MongoDB runs without --auth or a root password: open to every client"
    if engine == "Redis":
        if env.get("ALLOW_EMPTY_PASSWORD", "").lower() == "yes":
            return "ALLOW_EMPTY_PASSWORD=yes: Redis accepts any client"
        if not ({"REDIS_PASSWORD", "REDIS_PASSWORD_FILE"} & env.keys()) and "requirepass" not in argv \
                and "--aclfile" not in argv and not any("redis.conf" in str(m.get("mountPath", ""))
                                                        for m in c.get("volumeMounts") or []):
            return "Redis has no requirepass/ACL: any pod (or anyone if exposed) can read and write all keys"
    if engine in ("Elasticsearch", "OpenSearch"):
        if env.get("xpack.security.enabled", "").lower() == "false" or \
                env.get("DISABLE_SECURITY_PLUGIN", "").lower() == "true" or \
                env.get("plugins.security.disabled", "").lower() == "true":
            return f"{engine} security is disabled: every index is readable and writable"
    if engine == "Memcached":
        return "Memcached has no authentication by design: never expose it beyond its own app"
    return None


def _no_auth_check(doc, _all):
    engine = db_engine(doc)
    if not engine:
        return []
    return [f"{engine} container '{c.get('name', '?')}': {why}" for c in containers(pod_spec(doc))
            if (why := _no_auth(engine, c))]


def _selects(svc: dict, workload: dict) -> bool:
    sel = (svc.get("spec") or {}).get("selector") or {}
    labels = pod_labels(workload)
    return bool(sel) and namespace(svc) == namespace(workload) and all(labels.get(k) == v for k, v in sel.items())


def _exposed(doc, all_docs):
    if doc.get("kind") != "Service":
        return []
    spec = doc.get("spec") or {}
    stype = spec.get("type", "ClusterIP")
    if stype not in ("LoadBalancer", "NodePort"):
        return []
    dbs = [w for w in all_docs if db_engine(w) and _selects(doc, w)]
    ports = [p.get("port") for p in spec.get("ports") or []]
    by_port = [DB_PORTS[p] for p in ports if p in DB_PORTS]
    if dbs:
        return [f"{stype} exposes {db_engine(w)} ({ref(w)}) outside the cluster" for w in dbs]
    if by_port:
        return [f"{stype} exposes the {by_port[0]} port {ports[0]} outside the cluster"]
    return []


def _netpol_selects(np: dict, workload: dict) -> bool:
    sel = ((np.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}
    labels = pod_labels(workload)
    return namespace(np) == namespace(workload) and all(labels.get(k) == v for k, v in sel.items())


def restricts_ingress(np: dict) -> bool:
    """True when the policy really limits who connects (an allow-everything policy protects nothing)."""
    from .rules_k import _peer_is_any
    spec = np.get("spec") or {}
    types = spec.get("policyTypes") or (["Ingress"] if "ingress" in spec or not spec.get("egress") else [])
    if "Ingress" not in types:
        return False
    for r in spec.get("ingress") or []:
        peers = (r or {}).get("from")
        if not peers or any(_peer_is_any(p or {}) for p in peers):
            return False
    return True


def guarded(workload: dict, all_docs: list[dict]) -> bool:
    return any(d.get("kind") == "NetworkPolicy" and _netpol_selects(d, workload) and restricts_ingress(d)
               for d in all_docs)


def _no_netpol(doc, all_docs):
    engine = db_engine(doc)
    if not engine:
        return []
    if guarded(doc, all_docs):
        return []
    return [f"{engine} accepts connections from every pod in the cluster (no NetworkPolicy restricts it)"]


DB_RULES: list[Rule] = [
    Rule("SN039", "Database exposed outside the cluster", "critical", _exposed, None,
         "Make the database Service ClusterIP; reach it from outside only through a bastion, VPN or the app's API.",
         scope="cluster"),
    Rule("SN040", "Database without authentication", "critical", _no_auth_check, None,
         "Set a strong password from a Secret (POSTGRES_PASSWORD, MYSQL_ROOT_PASSWORD, MONGO_INITDB_ROOT_PASSWORD, "
         "REDIS_PASSWORD / requirepass, xpack security on) and rotate any client that used no password."),
    Rule("SN041", "Database open to every pod", "high", _no_netpol, None,
         "Add a NetworkPolicy that allows the database port only from the app pods that need it.",
         scope="cluster"),
]
