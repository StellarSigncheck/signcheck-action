<p align="center">
  <img src="assets/logo.svg" alt="StellarSigncheck Action logo" width="96" height="96" />
</p>

<h1 align="center">StellarSigncheck GitHub Action</h1>

<p align="center">
  SHA-256-verified composite GitHub Action for gating unsigned Stellar XDR governance and treasury payloads with <code>stellar-signcheck</code>.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://github.com/StellarSigncheck/signcheck-action/actions/workflows/ci.yml"><img src="https://github.com/StellarSigncheck/signcheck-action/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
</p>

---

## Usage Examples

For high-security pipelines, pin this action to a full 40-character commit SHA (or use `@v0.1.0` once the `v0.1.0` tag is published).

### 1. Using a SHA-256-Verified Policy Pack + SARIF Upload

```yaml
permissions:
  contents: read
  security-events: write # required only when upload-sarif is "true"

jobs:
  gate-xdr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: StellarSigncheck/signcheck-action@v0.1.0
        with:
          xdr-path: path/to/unsigned_tx.xdr.b64
          policy-pack: treasury-strict-testnet
          network: testnet
          upload-sarif: "true"
```

### 2. Using a Custom Repository `policy.toml`

```yaml
permissions:
  contents: read

jobs:
  gate-xdr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: StellarSigncheck/signcheck-action@v0.1.0
        with:
          xdr-path: path/to/unsigned_tx.xdr.b64
          policy: policy.toml
          network: mainnet
```

## Inputs

| Input | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `xdr-path` | Yes | - | Path to unsigned or partially signed XDR file (base64 or binary). |
| `policy` | No | `""` | Path to a local TOML v1 `policy.toml` (mutually exclusive with `policy-pack`). |
| `policy-pack` | No | `""` | Curated pack ID from `StellarSigncheck/signcheck-packs` `v0.1.0` (`treasury-strict`, `treasury-strict-mainnet`, `treasury-strict-testnet`, `soroban-defi-standard`, `ci-release-gate`). |
| `input-format` | No | `"auto"` | `auto`, `base64`, or `binary`. |
| `payload-type` | No | `"auto"` | `auto`, `envelope`, or `auth-entry`. |
| `network` | No | `""` | Operator-declared network alias (`mainnet`, `testnet`, `futurenet`). |
| `network-passphrase` | No | `""` | Operator-declared custom network passphrase. |
| `reference-ledger` | No | `""` | Operator-supplied ledger for relative Soroban auth expiration checks. |
| `fail-on-warn` | No | `"false"` | Promote `warn` findings to `BLOCK` (`exit 2`). |
| `fail-on-block` | No | `"true"` | Fail step on `BLOCK` (`exit 2`); exit `1`/`3` always fails. |
| `json-out` | No | `"signcheck-report.json"` | Output path for canonical JSON v1 report. |
| `sarif-out` | No | `"signcheck-report.sarif"` | Output path for SARIF 2.1.0 report (empty string skips SARIF). |
| `upload-sarif` | No | `"false"` | Upload SARIF 2.1.0 via SHA-pinned `github/codeql-action/upload-sarif`. |
| `signcheck-version` | No | `"v0.1.0"` | Pinned `stellar-signcheck` release version (`v0.1.0` only). |

## Outputs

| Output | Description |
| :--- | :--- |
| `verdict` | `PASS`, `BLOCK`, or `ERROR` |
| `exit-code` | `0`, `1`, `2`, or `3` |
| `json-report` | Path to generated JSON v1 report |
| `sarif-report` | Path to generated SARIF 2.1.0 report (or empty) |
| `findings-count` | Integer count of findings |

## Exit-Code Contract

- `0`: Clean `PASS` (or `BLOCK` when `fail-on-block: "false"`).
- `1`: Runtime, platform, or I/O error.
- `2`: Policy `BLOCK` (when `fail-on-block: "true"`).
- `3`: Invalid input or action configuration (mutually exclusive `policy` / `policy-pack`, unknown pack/version, malformed XDR, invalid TOML, missing required network context).

## Security & Supply-Chain Guarantees

- Zero `${{ inputs.* }}` interpolation inside `run:` shell scripts; all inputs are passed via `env:` to prevent command injection.
- Hardcoded SHA-256 verification before extraction for all 4 `stellar-signcheck v0.1.0` platform tarballs (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`) and all 5 `signcheck-packs v0.1.0` packs.
- Requires only `contents: read` by default (`security-events: write` only when `upload-sarif: "true"`).

## Documentation

- [Public Claims Matrix](docs/CLAIMS_MATRIX.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
