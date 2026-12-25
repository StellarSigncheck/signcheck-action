# Contributing to StellarSigncheck Action

## Verification Before Opening a PR

1. Run `bash -n scripts/run_signcheck.sh` and `shellcheck scripts/run_signcheck.sh`.
2. Run `python3 tests/test_action_script.py`.
3. Verify zero em dashes appear in `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/`, `action.yml`, `scripts/`, `assets/`, or `.github/`.

## Branching, Commits & Hygiene

- Never commit directly to `main`; open pull requests from feature branches.
- Stage explicit file paths (`git add <files>`); never use `git add .` or `git add -A`.
- Use Conventional Commits without AI co-author trailers or attribution footers.
- Do not add automated dependency-update bots (Dependabot, Renovate).
- Solo maintainer (`lockoabosede8-byte`) reviews PRs sequentially after CI (`lint-and-unit`, `ubuntu-latest` + `macos-15` E2E) and Security checks pass.
