"""Parity gate: the Go engine must give exactly the same findings as the Python engine for every rule it has
ported. Run from the repo root:  python3 tools/parity.py /path/to/securenetes-binary  [folders...]
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from securenetes.loader import load_docs  # noqa: E402
from securenetes.rules import RULES, scan  # noqa: E402

DEFAULT = ["examples/vulnerable", "examples/hardened", "examples/v2", "examples/deps", "examples/cicd"]


def go_findings(binary: str, path: str) -> tuple[list[dict], set[str]]:
    out = subprocess.run([binary, "scan", "--json", "--fail-on", "critical", path],
                         capture_output=True, text=True, cwd=ROOT / "engine", check=False)
    data = json.loads(out.stdout)
    return data["findings"], {f["rule_id"] for f in data["findings"]}


def main() -> int:
    binary = sys.argv[1]
    folders = sys.argv[2:] or DEFAULT
    ported = set(json.loads(subprocess.run([binary, "rules", "--json"], capture_output=True, text=True,
                                           check=True).stdout))
    rules = [r for r in RULES if r.id in ported]
    bad = 0
    for folder in folders:
        import os
        os.chdir(ROOT / "engine")
        py = [f.to_dict() for f in scan(load_docs([folder]), rules)]
        go, _ = go_findings(binary, folder)
        if py == go:
            print(f"PARITY  {folder:24} {len(go):4} findings identical ({len(ported)} rules)")
            continue
        bad += 1
        print(f"DIFF    {folder}: python {len(py)} vs go {len(go)}")
        for a, b in zip(py, go):
            if a != b:
                print("  python:", a)
                print("  go:    ", b)
                break
        only_py = [f for f in py if f not in go][:3]
        only_go = [f for f in go if f not in py][:3]
        for f in only_py:
            print("  only python:", f)
        for f in only_go:
            print("  only go:    ", f)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
