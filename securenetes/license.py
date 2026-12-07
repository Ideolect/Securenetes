"""Signed licences: how a paid tenant unlocks Securenetes.

After the billing server sees a verified payment it signs a licence with its
Ed25519 private key. The CLI and the admission gate only hold the public key
(keys.py), so they verify licences offline: no call home, works in
air-gapped clusters, and nobody can forge or upgrade a licence by editing it.

Token:  SN1.<base64url(payload JSON)>.<base64url(signature)>
The signature covers the bytes "SN1.<payload part>".

Where the CLI looks for a licence, first match wins:
  --license TOKEN_OR_FILE,  $SECURENETES_LICENSE (token),
  $SECURENETES_LICENSE_FILE,  ~/.config/securenetes/license
No valid licence = the Free plan, never a crash.
"""
from __future__ import annotations

import base64
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import keys
from .plans import FREE, cheapest_plan_with, get_plan

PREFIX = "SN1"
CLOCK_SKEW = 300  # seconds of clock drift tolerated on iat/nbf
DEFAULT_PATH = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "securenetes" / "license"
MAX_TOKEN = 8192


class LicenseError(ValueError):
    """The licence is malformed, forged, or not valid right now."""


class NotEntitled(Exception):
    """The current plan does not include a feature or is over a limit. Message leads with the fix."""


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------- issuing (billing server only: needs the private key) ----------

def generate_keypair() -> tuple[str, str]:
    """Return (private_key_b64, public_key_b64), raw 32-byte Ed25519 keys."""
    from cryptography.hazmat.primitives import serialization as s
    priv = Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
    raw_pub = priv.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    return base64.b64encode(raw_priv).decode(), base64.b64encode(raw_pub).decode()


class Signer:
    def __init__(self, private_key_b64: str, kid: str):
        self._key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
        self.kid = kid

    def issue(self, *, tenant_id: str, tenant_name: str, plan_id: str, expires_at: int,
              features: list[str] | None = None, limits: dict | None = None, now: int | None = None) -> str:
        plan = get_plan(plan_id)
        now = int(now if now is not None else time.time())
        payload = {
            "v": 1, "kid": self.kid, "lid": uuid.uuid4().hex,
            "tenant": tenant_id, "tenant_name": tenant_name, "plan": plan.id,
            "features": sorted(features if features is not None else plan.features),
            "limits": limits if limits is not None else dict(plan.limits),
            "iat": now, "nbf": now, "exp": int(expires_at),
        }
        body = f"{PREFIX}.{_b64e(json.dumps(payload, separators=(',', ':'), sort_keys=True).encode())}"
        return f"{body}.{_b64e(self._key.sign(body.encode()))}"


# ---------- verifying (everywhere) ----------

def verify(token: str, now: float | None = None, public_keys: dict[str, str] | None = None) -> dict:
    """Return the licence payload, or raise LicenseError."""
    token = (token or "").strip()
    if not token or len(token) > MAX_TOKEN:
        raise LicenseError("empty or oversized licence")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise LicenseError("not a Securenetes licence")
    try:
        payload = json.loads(_b64d(parts[1]))
        sig = _b64d(parts[2])
    except (ValueError, json.JSONDecodeError):
        raise LicenseError("licence is corrupted") from None
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise LicenseError("unsupported licence version")
    pubs = keys.PUBLIC_KEYS if public_keys is None else public_keys
    pub_b64 = pubs.get(str(payload.get("kid")))
    if not pub_b64:
        raise LicenseError("licence signed by an unknown key")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(sig, f"{parts[0]}.{parts[1]}".encode())
    except (InvalidSignature, ValueError):
        raise LicenseError("licence signature is invalid (edited or forged)") from None
    now = time.time() if now is None else now
    for k in ("iat", "nbf", "exp"):
        if not isinstance(payload.get(k), int):
            raise LicenseError(f"licence is missing {k}")
    if payload["nbf"] > now + CLOCK_SKEW:
        raise LicenseError("licence is not valid yet (check the machine clock)")
    if payload["exp"] <= now:
        raise LicenseError(f"licence expired on {time.strftime('%Y-%m-%d', time.gmtime(payload['exp']))}")
    if not isinstance(payload.get("features"), list) or not isinstance(payload.get("limits"), dict):
        raise LicenseError("licence has no features")
    return payload


@dataclass
class Entitlement:
    plan: str
    features: frozenset[str]
    limits: dict = field(default_factory=dict)
    tenant: str = ""
    tenant_name: str = ""
    expires_at: int = 0
    problem: str = ""        # why we fell back to Free, if we did

    @property
    def paid(self) -> bool:
        return self.plan != FREE.id

    def allows(self, feature: str) -> bool:
        return feature in self.features

    def require(self, feature: str) -> None:
        if self.allows(feature):
            return
        plan = cheapest_plan_with(feature)
        upgrade = f"upgrade to {plan.name} or higher" if plan else "contact Securenetes for this feature"
        why = f" ({self.problem})" if self.problem else ""
        raise NotEntitled(
            f"SOLUTION: {upgrade}, then run `securenetes license pull` or `securenetes license activate TOKEN`.\n"
            f"    problem:  '{feature}' is not in your {self.plan} plan{why}.")

    def check_limit(self, name: str, used: int) -> None:
        cap = int(self.limits.get(name, 0) or 0)
        if cap and used > cap:
            raise NotEntitled(
                f"SOLUTION: split the scan into smaller folders or upgrade your plan.\n"
                f"    problem:  {used} {name.removeprefix('max_')} is over the {self.plan} limit of {cap}.")

    def still_valid(self, now: float | None = None) -> bool:
        return not self.paid or (time.time() if now is None else now) < self.expires_at


def free(problem: str = "") -> Entitlement:
    return Entitlement(plan=FREE.id, features=frozenset(FREE.features), limits=dict(FREE.limits), problem=problem)


def from_payload(p: dict) -> Entitlement:
    return Entitlement(plan=str(p["plan"]), features=frozenset(map(str, p["features"])),
                       limits=dict(p["limits"]), tenant=str(p.get("tenant", "")),
                       tenant_name=str(p.get("tenant_name", "")), expires_at=p["exp"])


def find_token(explicit: str | None = None) -> str | None:
    if explicit:
        p = Path(explicit)
        return p.read_text() if not explicit.startswith(PREFIX + ".") and p.is_file() else explicit
    if os.environ.get("SECURENETES_LICENSE"):
        return os.environ["SECURENETES_LICENSE"]
    for path in (os.environ.get("SECURENETES_LICENSE_FILE"), DEFAULT_PATH):
        if path and Path(path).is_file():
            return Path(path).read_text()
    return None


def load_entitlement(explicit: str | None = None, now: float | None = None) -> Entitlement:
    token = find_token(explicit)
    if not token:
        return free()
    try:
        return from_payload(verify(token, now))
    except LicenseError as exc:
        return free(str(exc))


def save_token(token: str, path: Path | None = None) -> Path:
    verify(token)  # refuse to store junk
    path = Path(path) if path else DEFAULT_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token.strip() + "\n")
    path.chmod(0o600)
    return path
