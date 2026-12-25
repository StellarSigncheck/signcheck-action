# Security Policy

## Reporting a Vulnerability

Do **not** open public issues for shell-injection bugs, checksum-verification bypasses, or SARIF-upload permission issues.

Report vulnerabilities privately via GitHub Security Advisories on `StellarSigncheck/signcheck-action`:
https://github.com/StellarSigncheck/signcheck-action/security/advisories/new

## Action Security Invariants

- Never interpolate `${{ inputs.* }}` directly inside `run:` shell commands; always pass via `env:`.
- Every downloaded binary tarball and policy pack MUST be verified against a hardcoded SHA-256 checksum before extraction or execution.
- All third-party GitHub Actions MUST be pinned to full 40-character commit SHAs.
