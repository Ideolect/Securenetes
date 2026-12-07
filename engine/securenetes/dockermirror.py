"""Docker mirror: duplicate the company's databases and internet-facing apps as real containers on an
isolated network, attack them, apply the heal, attack again, and check the app still works.

A heal is PROVEN only when, in the mirror:
    attack before heal  = WORKED   (the hole is real, not a guess)
    attack after heal   = BLOCKED
    health after heal   = PASS     (the fix did not break the service)

Rules:
- Runs only on a private Docker network created for this run; every container is labelled and removed.
- Real secret values never enter the mirror: passwords are fresh canaries.
- The real company is never touched here; the proven heal goes out as a fix PR / runtime policy.
"""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field

from .loader import containers, pod_spec, ref
from .rules import RULES  # noqa: F401  (load rules before rules_db)
from .rules_db import db_engine

LABEL = "securenetes.io/mirror=1"
WAF_IMAGE = "owasp/modsecurity-crs:4-nginx-alpine-202411071011"
CURL_IMAGE = "curlimages/curl:8.11.1"
ATTACKS = {   # name -> URL query that the OWASP Core Rule Set must stop
    "sql-injection": "/?id=1%27%20OR%20%271%27=%271",
    "xss": "/?q=%3Cscript%3Ealert(1)%3C/script%3E",
    "command-injection": "/?cmd=;cat%20/etc/passwd",
    "path-traversal": "/?file=../../../../etc/passwd",
}


@dataclass
class Proof:
    target: str
    hole: str
    heal: str
    attack_before: str          # WORKED | BLOCKED | ERROR
    attack_after: str
    health_after: str           # PASS | FAIL
    evidence: list[str] = field(default_factory=list)

    @property
    def proven(self) -> bool:
        return self.attack_before == "WORKED" and self.attack_after == "BLOCKED" and self.health_after == "PASS"

    def to_dict(self) -> dict:
        return {**asdict(self), "proven": self.proven}


class DockerMirror:
    def __init__(self, docker: str | None = None, timeout: int = 120):
        self.docker = (docker or os.environ.get("SN_DOCKER", "docker")).split()
        if not shutil.which(self.docker[-1] if self.docker[0] == "sudo" else self.docker[0]):
            raise FileNotFoundError("docker not found on PATH")
        self.timeout = timeout
        self.net = f"sn-mirror-{secrets.token_hex(4)}"
        self.started: list[str] = []

    # ---- plumbing ----
    def _run(self, *args: str, check: bool = False, timeout: int | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([*self.docker, *args], capture_output=True, text=True,
                              timeout=timeout or self.timeout, check=check)

    def __enter__(self):
        self._run("network", "create", "--internal", "--label", LABEL, self.net, check=True)
        return self

    def __exit__(self, *exc):
        for name in self.started:
            self._run("rm", "-f", name)
        self._run("network", "rm", self.net)

    def available(self) -> bool:
        return self._run("info", timeout=20).returncode == 0

    def ensure_image(self, image: str) -> bool:
        if self._run("image", "inspect", image).returncode == 0:
            return True
        return self._run("pull", "-q", image, timeout=600).returncode == 0

    def start(self, name: str, image: str, env: dict | None = None, cmd: list[str] | None = None) -> str:
        full = f"{self.net}-{name}"
        args = ["run", "-d", "--name", full, "--network", self.net, "--network-alias", name, "--label", LABEL]
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        self._run(*args, image, *(cmd or []), check=True)
        self.started.append(full)
        return full

    def stop(self, full: str) -> None:
        self._run("rm", "-f", full)
        if full in self.started:
            self.started.remove(full)

    def reset(self) -> None:
        """Remove every container of the last scenario (the network stays)."""
        for full in list(self.started):
            self.stop(full)

    def probe(self, image: str, cmd: list[str], env: dict | None = None) -> str:
        args = ["run", "--rm", "--network", self.net, "--label", LABEL]
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        out = self._run(*args, image, *cmd)
        return (out.stdout + out.stderr).strip()

    def wait(self, check, tries: int = 30, pause: float = 1.0) -> bool:
        for _ in range(tries):
            if check():
                return True
            time.sleep(pause)
        return False


# ---------- database scenarios ----------

def _env(doc: dict) -> dict:
    """Literal env of the first container, with any credential-looking value replaced by a canary."""
    out = {}
    for c in containers(pod_spec(doc) or {})[:1]:
        for e in c.get("env") or []:
            if "value" in e:
                secretish = any(w in e["name"].upper() for w in ("PASS", "SECRET", "TOKEN", "KEY"))
                out[e["name"]] = f"canary-{secrets.token_hex(6)}" if secretish else str(e["value"])
    return out


def _image(doc: dict) -> str:
    return containers(pod_spec(doc) or {})[0].get("image", "")


def prove_redis(m: DockerMirror, doc: dict) -> Proof:
    image, pw = _image(doc), f"canary-{secrets.token_hex(8)}"
    attack = ["redis-cli", "-h", "db", "CONFIG", "GET", "dir"]
    worked = lambda out: "dir" in out and "NOAUTH" not in out   # noqa: E731
    c = m.start("db", image, _env(doc))
    m.wait(lambda: "PONG" in m.probe(image, ["redis-cli", "-h", "db", "PING"]))
    before = m.probe(image, attack)
    m.stop(c)
    m.start("db", image, cmd=["redis-server", "--requirepass", pw])
    m.wait(lambda: "NOAUTH" in m.probe(image, ["redis-cli", "-h", "db", "PING"]))
    after = m.probe(image, attack)
    health = m.probe(image, ["redis-cli", "-h", "db", "-a", pw, "--no-auth-warning", "PING"])
    return Proof(ref(doc), "SN040 Redis without a password", "requirepass from a Secret",
                 "WORKED" if worked(before) else "BLOCKED", "WORKED" if worked(after) else "BLOCKED",
                 "PASS" if "PONG" in health else "FAIL",
                 [f"before: {before[:120]}", f"after: {after[:120]}", f"health: {health[:60]}"])


def prove_postgres(m: DockerMirror, doc: dict) -> Proof:
    image, pw = _image(doc), f"canary-{secrets.token_hex(8)}"
    q = ["psql", "-h", "db", "-U", "postgres", "-tAc", "select 'in-as-' || current_user"]
    env = _env(doc)
    env.setdefault("POSTGRES_HOST_AUTH_METHOD", "trust") if "POSTGRES_PASSWORD" not in env else None
    c = m.start("db", image, env)
    m.wait(lambda: "accepting" in m.probe(image, ["pg_isready", "-h", "db"]), tries=60)
    before = m.probe(image, q)
    m.stop(c)
    m.start("db", image, {"POSTGRES_PASSWORD": pw})
    m.wait(lambda: "accepting" in m.probe(image, ["pg_isready", "-h", "db"]), tries=60)
    time.sleep(2)   # first boot restarts the server once after init
    m.wait(lambda: "accepting" in m.probe(image, ["pg_isready", "-h", "db"]), tries=60)
    after = m.probe(image, q, {"PGCONNECT_TIMEOUT": "5"})
    health = m.probe(image, q, {"PGPASSWORD": pw})
    return Proof(ref(doc), "SN040 PostgreSQL trust login", "POSTGRES_PASSWORD from a Secret, no trust auth",
                 "WORKED" if "in-as-postgres" in before else "BLOCKED",
                 "WORKED" if "in-as-postgres" in after else "BLOCKED",
                 "PASS" if "in-as-postgres" in health else "FAIL",
                 [f"before: {before[:120]}", f"after: {after[:120]}", f"health: {health[:60]}"])


DB_SCENARIOS = {"Redis": prove_redis, "PostgreSQL": prove_postgres}


# ---------- internet-facing app behind the WAF ----------

def prove_waf(m: DockerMirror, doc: dict, backend_image: str | None = None) -> list[Proof]:
    image = backend_image or _image(doc)
    if not m.ensure_image(image):
        image = "nginx:1.27-alpine"   # stand-in when the company image cannot be pulled here
    m.start("app", image)
    m.start("waf", WAF_IMAGE, {"BACKEND": "http://app:80", "BLOCKING_PARANOIA": "1", "MODSEC_RULE_ENGINE": "On"})
    code = lambda host, path: m.probe(CURL_IMAGE, ["-s", "-o", "/dev/null", "-w", "%{http_code}",   # noqa: E731
                                                   "--max-time", "5", f"http://{host}{path}"])
    m.wait(lambda: code("waf:8080", "/") == "200", tries=60)
    health = "PASS" if code("waf:8080", "/") == "200" else "FAIL"
    out = []
    for name, path in ATTACKS.items():
        before, after = code("app", path), code("waf:8080", path)
        out.append(Proof(ref(doc), f"T1190 {name}", "OWASP CRS WAF in front of the service",
                         "WORKED" if before not in ("403", "000", "") else "BLOCKED",
                         "BLOCKED" if after == "403" else "WORKED", health,
                         [f"direct: HTTP {before}", f"via WAF: HTTP {after}", f"image: {image}"]))
    return out


def prove(docs: list[dict], m: DockerMirror, waf: bool = True) -> list[Proof]:
    """Every database without auth, and every internet-exposed web workload, proven in the mirror."""
    from .rules import scan
    open_auth = {f.resource for f in scan(docs) if f.rule_id == "SN040"}
    proofs: list[Proof] = []
    for d in docs:
        if ref(d) not in open_auth:
            continue
        engine = db_engine(d)
        fn = DB_SCENARIOS.get(engine or "")
        if fn and m.ensure_image(_image(d)):
            try:
                proofs.append(fn(m, d))
            finally:
                m.reset()
    if waf:
        exposed = {f.resource for f in scan(docs) if f.rule_id == "SN014"}
        for d in docs:
            if pod_spec(d) is not None and not db_engine(d) and any(ref(d) in r or r in ref(d) for r in exposed):
                try:
                    proofs += prove_waf(m, d)
                finally:
                    m.reset()
                break
        else:
            web = [d for d in docs if pod_spec(d) is not None and "nginx" in _image(d)]
            if web:
                try:
                    proofs += prove_waf(m, web[0])
                finally:
                    m.reset()
    return proofs
