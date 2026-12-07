from securenetes.dockermirror import Proof, _env


def test_proof_needs_all_three_gates():
    ok = Proof("Deployment/a/b", "hole", "heal", "WORKED", "BLOCKED", "PASS")
    assert ok.proven and ok.to_dict()["proven"]
    assert not Proof("x", "h", "f", "BLOCKED", "BLOCKED", "PASS").proven   # hole was never real
    assert not Proof("x", "h", "f", "WORKED", "WORKED", "PASS").proven     # heal did not stop it
    assert not Proof("x", "h", "f", "WORKED", "BLOCKED", "FAIL").proven    # heal broke the service


def test_canaries_replace_passwords():
    doc = {"kind": "Deployment", "metadata": {"name": "d", "namespace": "n"},
           "spec": {"template": {"spec": {"containers": [{"name": "c", "image": "postgres:16", "env": [
               {"name": "POSTGRES_PASSWORD", "value": "real-one"}, {"name": "TZ", "value": "UTC"}]}]}}}}
    env = _env(doc)
    assert env["TZ"] == "UTC" and env["POSTGRES_PASSWORD"].startswith("canary-") and "real-one" not in env.values()
