# Contributing to Securenetes

Securenetes is a private, proprietary project. Only invited people can see
this repository and send changes.

## Before your first pull request

1. Read [LICENSE](LICENSE) and [CLA.md](CLA.md).
2. Put the CLA line in your pull request description. PRs without it are not merged.

## What a good contribution looks like

- **Solution first.** Every new rule needs a `solution` that tells the user exactly what to change.
- **Proof in tests.** A new rule needs one example that fires and one that passes. Add them under `tests/` or `examples/`.
- **Fixes are verified.** If a rule has an auto-fix, `fix_docs` must show it as fixed (re-scan finds nothing).
- **Deterministic.** Same input, same findings. No network calls inside rules.
- **Run before you push:**

  ```bash
  pip install -e .[test]
  python -m pytest -q
  ```

## Reporting a security issue in Securenetes itself

Do not open a public issue. Email the owner privately with steps to reproduce.
