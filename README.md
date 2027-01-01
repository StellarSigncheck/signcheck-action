<p align="center">
  <img src="assets/logo.svg" alt="StellarSigncheck Action logo" width="96" height="96" />
</p>

<h1 align="center">StellarSigncheck GitHub Action</h1>

<p align="center">
  SHA-256-verified composite GitHub Action for gating unsigned Stellar XDR governance and treasury payloads, running offline structural diffs, and optional read-only CAP-85 RPC enrichment with <code>stellar-signcheck</code>.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://github.com/StellarSigncheck/signcheck-action/actions/workflows/ci.yml"><img src="https://github.com/StellarSigncheck/signcheck-action/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
</p>

---

## Usage Examples

For high-security pipelines, pin this action to a full 40-character commit SHA (or use `@v0.3.0` once the `v0.3.0` tag is published).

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
      - uses: StellarSigncheck/signcheck-action@v0.3.0
        with:
          xdr-path: path/to/unsigned_tx.xdr.b64
          policy-pack: treasury-strict-testnet
          network: testnet
          upload-sarif: "true"
```

### 2. Offline Structural Diff (`mode: diff` + SARIF 2.1.0)

```yaml
jobs:
  diff-xdr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: StellarSigncheck/signcheck-action@v0.3.0
        with:
          mode: diff
          left-xdr: baseline_tx.xdr.b64
          right-xdr: candidate_tx.xdr.b64
          ignore-sequence: "true"
          fail-on-escalation: "true"
          sarif-out: diff-report.sarif
```

### 3. Opt-In Read-Only CAP-85 & Contract-Instance Wasm RPC Enrichment

```yaml
jobs:
  gate-cap85:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: StellarSigncheck/signcheck-action@v0.3.0
        with:
          xdr-path: path/to/deploy_tx.xdr.b64
          policy: policy.toml
          network: testnet
          rpc-url: https://soroban-testnet.stellar.org
          rpc-header: ${{ secrets.STELLAR_RPC_AUTH_HEADER }}
          rpc-timeout-ms: "10000"
```

`rpc-header` is masked with `::add-mask::` and passed exclusively via the `SIGNCHECK_RPC_HEADER` environment variable (never on CLI argv or in reports/step summaries).

## Inputs

| Input | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `mode` | No | `"check"` | Execution mode: `check` or `diff`. |
| `xdr-path` | Check only | `""` | Path to unsigned or partially signed XDR file (base64 or binary). |
| `left-xdr` | Diff only | `""` | Path to baseline XDR file (`mode: diff`). |
| `right-xdr` | Diff only | `""` | Path to candidate XDR file (`mode: diff`). |
| `policy` | No | `""` | Path to a local TOML v1 `policy.toml` (mutually exclusive with `policy-pack`). |
| `policy-pack` | No | `""` | Curated pack ID from `StellarSigncheck/signcheck-packs` `v0.3.0` (`treasury-strict`, `treasury-strict-mainnet`, `treasury-strict-testnet`, `soroban-defi-standard`, `soroban-cap85-governed`, `soroban-upgrade-governed`, `classic-issuer-strict`, `ci-release-gate`). |
| `input-format` | No | `"auto"` | `auto`, `base64`, or `binary`. |
| `payload-type` | No | `"auto"` | `auto`, `envelope`, or `auth-entry`. |
| `network` | No | `""` | Operator-declared network alias (`mainnet`, `testnet`, `futurenet`). |
| `network-passphrase` | No | `""` | Operator-declared custom network passphrase. |
| `reference-ledger` | No | `""` | Operator-supplied ledger for relative Soroban auth expiration checks. |
| `rpc-url` | No | `""` | Optional read-only Soroban RPC endpoint URL (`mode: check` only). |
| `rpc-timeout-ms` | No | `""` | Optional RPC request timeout in milliseconds (used only when `rpc-url` is set). |
| `rpc-header` | No | `""` | Optional HTTP header for authenticated RPC endpoints (masked and passed via `SIGNCHECK_RPC_HEADER` env var). |
| `allow-insecure-http` | No | `"false"` | Allow plain `http://` `rpc-url` endpoints for local/loopback testing only. |
| `ignore-sequence` | No | `"false"` | Ignore sequence number changes in `mode: diff`. |
| `ignore-time-bounds-shift` | No | `"false"` | Ignore `TimeBounds` shifts preserving validity window in `mode: diff`. |
| `fail-on-change` | No | `"false"` | Exit `2` on any structural change in `mode: diff`. |
| `fail-on-escalation` | No | `"true"` | Exit `2` on `ELEVATED` or `CRITICAL` changes in `mode: diff`. |
| `fail-on-warn` | No | `"false"` | Promote `warn` findings to `BLOCK` (`exit 2`) in `mode: check`. |
| `fail-on-block` | No | `"true"` | Fail step on exit code `2`; exit `1`/`3` always fails. |
| `json-out` | No | `"signcheck-report.json"` | Output path for canonical JSON v1 report. |
| `sarif-out` | No | `"signcheck-report.sarif"` | Output path for SARIF 2.1.0 report in `mode: check` or `mode: diff` (empty string skips SARIF). |
| `upload-sarif` | No | `"false"` | Upload SARIF 2.1.0 via SHA-pinned `github/codeql-action/upload-sarif`. |
| `signcheck-version` | No | `"v0.3.0"` | Pinned `stellar-signcheck` release version (`v0.3.0` only). |

## Outputs

| Output | Description |
| :--- | :--- |
| `verdict` | `PASS`, `BLOCK`, or `ERROR` |
| `exit-code` | `0`, `1`, `2`, or `3` |
| `json-report` | Path to generated JSON v1 report |
| `sarif-report` | Path to generated SARIF 2.1.0 report (or empty) |
| `findings-count` | Integer count of findings (or total structural changes in `mode: diff`) |
| `diff-identical` | `"true"` or `"false"` in `mode: diff` (empty in `mode: check`) |
| `diff-highest-risk` | `NONE`, `INFO`, `LOW`, `ELEVATED`, or `CRITICAL` in `mode: diff` |
| `diff-json-path` | Path to generated diff JSON report in `mode: diff` |

## Exit-Code Contract

- `0`: Clean `PASS` (or `BLOCK` when `fail-on-block: "false"`).
- `1`: Runtime, platform, or I/O error.
- `2`: Policy `BLOCK` or diff escalation/change (when `fail-on-block: "true"`).
- `3`: Invalid input or action configuration (unknown `mode`, mutually exclusive `policy` / `policy-pack`, unknown pack/version, malformed XDR, invalid TOML, missing required network context).

## Security & Supply-Chain Guarantees

- Zero `${{ inputs.* }}` interpolation inside `run:` shell scripts; all inputs are passed via `env:` to prevent command injection.
- `rpc-header` is masked via `::add-mask::` and passed strictly via `SIGNCHECK_RPC_HEADER`, never on CLI argv.
- Hardcoded SHA-256 verification before extraction for all 4 `stellar-signcheck v0.3.0` platform tarballs (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`) and all 8 `signcheck-packs v0.3.0` packs.
- Requires only `contents: read` by default (`security-events: write` only when `upload-sarif: "true"`).

## Documentation

- [Changelog](CHANGELOG.md)
- [Public Claims Matrix](docs/CLAIMS_MATRIX.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
