"""Real-world manifests that used to crash or hide from the Python engine (found by Go parity on Argo CD)."""
from pathlib import Path

from securenetes.loader import load_docs
from securenetes.rules import scan

TD = Path(__file__).resolve().parents[2] / "go" / "testdata"


def test_utf16_manifest_is_scanned_not_skipped():
    hits = {(f.rule_id, f.resource) for f in scan(load_docs([TD / "utf16.yaml"]))}
    assert ("SN001", "Pod/shop/wide") in hits


def test_templated_container_entry_does_not_stop_the_scan():
    found = scan(load_docs([TD / "broken_bits.yaml"]))
    assert ("SN001", "Pod/shop/weird") in {(f.rule_id, f.resource) for f in found}
    anon = [f for f in found if f.rule_id == "SN021"]
    assert anon and "grants role ''" in anon[0].detail
