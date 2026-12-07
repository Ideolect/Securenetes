import pytest

from securenetes import keys
from securenetes.license import Signer, generate_keypair

KID = "test-kid"


@pytest.fixture(scope="session")
def keypair():
    return generate_keypair()


@pytest.fixture(autouse=True)
def trust_test_key(monkeypatch, keypair, tmp_path):
    """Trust only the test key, and isolate every test from a real licence on this machine."""
    monkeypatch.setattr(keys, "PUBLIC_KEYS", {KID: keypair[1]})
    for var in ("SECURENETES_LICENSE", "SECURENETES_LICENSE_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("securenetes.license.DEFAULT_PATH", tmp_path / "no-licence")
    monkeypatch.setattr("securenetes.cli.DEFAULT_PATH", tmp_path / "no-licence")


@pytest.fixture
def signer(keypair):
    return Signer(keypair[0], KID)


@pytest.fixture
def infra_license(signer, monkeypatch):
    import time
    token = signer.issue(tenant_id="tn_test", tenant_name="Test Co", plan_id="infra",
                         expires_at=int(time.time()) + 3600)
    monkeypatch.setenv("SECURENETES_LICENSE", token)
    return token
