# Changelog

All notable changes to `StellarSigncheck/signcheck-action` are documented in this file.

## [0.2.0] - 2026-12-28

### Added
- Offline structural diff mode (`mode: diff`) with `left-xdr`, `right-xdr`, `ignore-sequence`, `ignore-time-bounds-shift`, `fail-on-change`, and `fail-on-escalation` inputs, plus `diff-identical`, `diff-highest-risk`, and `diff-json-path` outputs and Markdown Step Summary rendering.
- Opt-in read-only RPC enrichment inputs (`rpc-url`, `rpc-timeout-ms`, `rpc-header`, `allow-insecure-http`) for `mode: check`, passing `rpc-header` strictly via `SIGNCHECK_RPC_HEADER` with `::add-mask::` redaction.
- Support for the pinned `soroban-cap85-governed` policy pack from `StellarSigncheck/signcheck-packs v0.2.0`.
- Hermetic loopback mock RPC CAP-85 E2E test and offline `diff` E2E tests across `ubuntu-latest` and `macos-latest`.

### Changed
- Pinned default `stellar-signcheck` release binaries to `v0.2.0` across all 4 supported targets (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`).
- Pinned `signcheck-packs` downloads to immutable `v0.2.0` commit `c0c02ab3acf48f23885c758bbe4ead274058aaad` with verified SHA-256 digests for all 6 packs.

## [0.1.0] - 2026-12-26

### Added
- Initial composite GitHub Action with SHA-256-verified `stellar-signcheck v0.1.0` binaries, 5 pinned `signcheck-packs v0.1.0` packs, SARIF 2.1.0 output/upload, and `ubuntu-latest` / `macos-15` E2E CI coverage.
