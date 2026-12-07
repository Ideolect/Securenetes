"""Create or update the single Securenetes comment on a pull request (no duplicates on re-runs).

Env: GITHUB_TOKEN, GITHUB_REPOSITORY, PR_NUMBER, GITHUB_API_URL (optional).
Usage: python comment.py securenetes-report.md
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request

MARKER = "<!-- securenetes-report -->"
MAX_BODY = 65000  # GitHub comment limit is 65536 characters


def api(method: str, url: str, token: str, body: dict | None = None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "securenetes-action"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"null")


def find_existing(comments: list[dict]) -> int | None:
    for c in comments:
        if MARKER in (c.get("body") or ""):
            return c["id"]
    return None


def clip(body: str) -> str:
    if len(body) <= MAX_BODY:
        return body
    return body[:MAX_BODY - 200] + "\n\n_Report truncated; the full report is in the job summary._\n"


def main(path: str, env=os.environ, call=api) -> str:
    token, repo, pr = env.get("GITHUB_TOKEN", ""), env.get("GITHUB_REPOSITORY", ""), env.get("PR_NUMBER", "")
    if not (token and repo and pr.isdigit()):
        print("securenetes: not a pull request or no token; skipping the comment")
        return "skipped"
    base = env.get("GITHUB_API_URL", "https://api.github.com")
    body = clip(open(path, encoding="utf-8").read())
    comments, page = [], 1
    while True:  # paginate: long PRs have many comments
        batch = call("GET", f"{base}/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}", token)
        comments.extend(batch or [])
        if not batch or len(batch) < 100:
            break
        page += 1
    existing = find_existing(comments)
    if existing:
        call("PATCH", f"{base}/repos/{repo}/issues/comments/{existing}", token, {"body": body})
        return "updated"
    call("POST", f"{base}/repos/{repo}/issues/{pr}/comments", token, {"body": body})
    return "created"


if __name__ == "__main__":
    print(f"securenetes: comment {main(sys.argv[1])}")
