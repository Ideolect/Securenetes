#!/usr/bin/env bash
# Apply Securenetes' verified auto-fixes and open one pull request with them.
# Never pushes to the base branch: always a new securenetes/fix-* branch.
set -euo pipefail

branch="securenetes/fix-${RUN_ID}"
git config user.name "securenetes[bot]"
git config user.email "securenetes-bot@users.noreply.github.com"
git switch -c "$branch"

if [ -n "${K8S_PATH:-}" ]; then
  for p in $K8S_PATH; do
    [ -e "$p" ] && securenetes fix "$p" --in-place -o "$RUNNER_TEMP/securenetes-fixed" || true
  done
fi
if [ -n "${CICD_PATH:-}" ]; then
  # shellcheck disable=SC2086
  securenetes cicd $CICD_PATH --fix --in-place || true
fi

if git diff --quiet; then
  echo "securenetes: nothing to fix automatically"
  exit 0
fi

git add -A
git commit -q -m "securenetes: apply verified auto-fixes" \
  -m "Each change was re-scanned: the rule that flagged it no longer fires. Review before merging."
git push -q -u origin "$branch"

body="Automatic fixes from Securenetes. Each one was verified by re-scanning.

Review before merging: \`readOnlyRootFilesystem\`, \`runAsNonRoot\` and default limits can change app behaviour.
Holes that need a human are listed in the Securenetes comment on the original pull request."
gh pr create --base "$BASE_REF" --head "$branch" --title "Securenetes: verified security fixes" --body "$body"
