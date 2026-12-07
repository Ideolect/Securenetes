"""Tests for the GitHub Action helpers (run with: pytest action/)."""
import subprocess
from pathlib import Path

import yaml

import comment

HERE = Path(__file__).resolve().parent


def fake_api(existing=None, pages=1):
    calls = []

    def call(method, url, token, body=None):
        calls.append((method, url, body))
        if method == "GET":
            page = int(url.rsplit("page=", 1)[1])
            if page < pages:
                return [{"id": i, "body": "hi"} for i in range(100)]
            return [{"id": 7, "body": f"{comment.MARKER}\nold"}] if existing else []
        return {}
    return call, calls


def env():
    return {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "5"}


def test_creates_then_updates_one_comment(tmp_path):
    f = tmp_path / "r.md"
    f.write_text(f"{comment.MARKER}\nreport")
    call, calls = fake_api(existing=False)
    assert comment.main(str(f), env(), call) == "created" and calls[-1][0] == "POST"
    call, calls = fake_api(existing=True, pages=2)
    assert comment.main(str(f), env(), call) == "updated"
    assert calls[-1][0] == "PATCH" and calls[-1][1].endswith("/issues/comments/7")


def test_skips_outside_pull_requests(tmp_path):
    f = tmp_path / "r.md"
    f.write_text("x")
    assert comment.main(str(f), {"GITHUB_TOKEN": "t"}, lambda *a, **k: None) == "skipped"


def test_long_reports_are_clipped():
    assert len(comment.clip("x" * 100_000)) <= comment.MAX_BODY


def test_action_yaml_is_valid_and_pins_actions_by_sha():
    act = yaml.safe_load((HERE / "action.yml").read_text())
    assert act["runs"]["using"] == "composite"
    uses = [s["uses"] for s in act["runs"]["steps"] if "uses" in s]
    assert all("@" in u and len(u.split("@")[1]) == 40 for u in uses)
    # inputs reach shell scripts only through env:, never inline (no script injection)
    for s in act["runs"]["steps"]:
        assert "${{ inputs." not in str(s.get("run", ""))


def test_fix_pr_script_parses():
    assert subprocess.run(["bash", "-n", str(HERE / "fix-pr.sh")]).returncode == 0
