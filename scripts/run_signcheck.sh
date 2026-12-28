#!/usr/bin/env bash
set -euo pipefail

write_output() {
  local key="$1"
  local val="$2"
  val="${val//$'\r'/}"
  val="${val//$'\n'/}"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$key" "$val" >> "$GITHUB_OUTPUT"
  fi
}

verify_sha256() {
  local expected="$1"
  local file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$file" | sha256sum -c - >/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$file" | shasum -a 256 -c - >/dev/null
  else
    echo "error: neither sha256sum nor shasum is available" >&2
    return 1
  fi
}

fail_config() {
  local msg="$1"
  echo "error [ERR_ACTION_CONFIG]: ${msg}" >&2
  write_output "verdict" "ERROR"
  write_output "exit-code" "3"
  write_output "json-report" ""
  write_output "sarif-report" ""
  write_output "findings-count" "0"
  exit 3
}

# 1. Strict input validation before any download
SIGNCHECK_VERSION="${INPUT_SIGNCHECK_VERSION:-v0.2.0}"
if [ "$SIGNCHECK_VERSION" != "v0.2.0" ]; then
  fail_config "unsupported signcheck-version '${SIGNCHECK_VERSION}' (only v0.2.0 is pinned)"
fi

XDR_PATH="${INPUT_XDR_PATH:-}"
if [ -z "$XDR_PATH" ]; then
  fail_config "xdr-path is required"
fi

POLICY_FILE="${INPUT_POLICY:-}"
POLICY_PACK="${INPUT_POLICY_PACK:-}"
if [ -n "$POLICY_FILE" ] && [ -n "$POLICY_PACK" ]; then
  fail_config "policy and policy-pack are mutually exclusive"
fi
if [ -z "$POLICY_FILE" ] && [ -z "$POLICY_PACK" ]; then
  fail_config "exactly one of policy or policy-pack must be provided"
fi

FAIL_ON_WARN="${INPUT_FAIL_ON_WARN:-false}"
if [ "$FAIL_ON_WARN" != "true" ] && [ "$FAIL_ON_WARN" != "false" ]; then
  fail_config "fail-on-warn must be 'true' or 'false'"
fi

FAIL_ON_BLOCK="${INPUT_FAIL_ON_BLOCK:-true}"
if [ "$FAIL_ON_BLOCK" != "true" ] && [ "$FAIL_ON_BLOCK" != "false" ]; then
  fail_config "fail-on-block must be 'true' or 'false'"
fi

case "${INPUT_JSON_OUT:-}" in
  *$'\n'*|*$'\r'*)
    fail_config "json-out must not contain newline characters"
    ;;
esac
case "${INPUT_SARIF_OUT:-}" in
  *$'\n'*|*$'\r'*)
    fail_config "sarif-out must not contain newline characters"
    ;;
esac

PACK_SHA256=""
if [ -n "$POLICY_PACK" ]; then
  case "$POLICY_PACK" in
    ci-release-gate)
      PACK_SHA256="617ec7d94a184f27799d6c8f65b07678a7590f026eed0b1b7d0fd5576ff5a329"
      ;;
    soroban-cap85-governed)
      PACK_SHA256="5d8a35fed09c0683fb4ae0690471555263f1337e560a7d885d583e39b73dc3b7"
      ;;
    soroban-defi-standard)
      PACK_SHA256="30a661450add4107c92baada78d12de3462aef7ca59596a66c3daa35b4362b3f"
      ;;
    treasury-strict)
      PACK_SHA256="731b2c7983ad9ae6b50b024b762c5bfa9725e7fc071d7ae416a2bb298115dc07"
      ;;
    treasury-strict-mainnet)
      PACK_SHA256="7f0d352690496e33285da00909a28970e98e4550def3ff625bc800ac0ad24e19"
      ;;
    treasury-strict-testnet)
      PACK_SHA256="484a6e2c6451fb9088c507f6c1fdef71e98ccf9d97ff274b60ebcf058b8d170d"
      ;;
    *)
      fail_config "unknown policy-pack '${POLICY_PACK}'"
      ;;
  esac
fi

# 2. Detect OS/Arch and map to pinned v0.2.0 tarball SHA-256
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
TARGET=""
TARBALL_SHA256=""

case "${OS_NAME}:${ARCH_NAME}" in
  Linux:x86_64)
    TARGET="x86_64-unknown-linux-gnu"
    TARBALL_SHA256="903d9b67fb063e93120994e2ff0ac12ef233f1a63a368eba6854a5a56f748415"
    ;;
  Linux:aarch64|Linux:arm64)
    TARGET="aarch64-unknown-linux-gnu"
    TARBALL_SHA256="c08f9e4bb75b02be73b9701c03209f157c782f945b83495db0e105013aa0cb03"
    ;;
  Darwin:arm64|Darwin:aarch64)
    TARGET="aarch64-apple-darwin"
    TARBALL_SHA256="6361410d3406c35e2d675a0a9f0a1ef8ffa775f56773f8d54b8812b6895effb2"
    ;;
  Darwin:x86_64)
    TARGET="x86_64-apple-darwin"
    TARBALL_SHA256="6a542430d37e27c35159d467f2824a621cc3a7e81455a676e2ec513c474e1067"
    ;;
  *)
    echo "error: unsupported runner platform ${OS_NAME}/${ARCH_NAME}" >&2
    exit 1
    ;;
esac

WORK_DIR="$(mktemp -d "${RUNNER_TEMP:-/tmp}/signcheck-action.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

TARBALL_NAME="stellar-signcheck-${SIGNCHECK_VERSION}-${TARGET}.tar.gz"
TARBALL_URL="https://github.com/StellarSigncheck/signcheck/releases/download/${SIGNCHECK_VERSION}/${TARBALL_NAME}"
TARBALL_PATH="${WORK_DIR}/${TARBALL_NAME}"

curl -fsSL "$TARBALL_URL" -o "$TARBALL_PATH"
verify_sha256 "$TARBALL_SHA256" "$TARBALL_PATH"
tar -xzf "$TARBALL_PATH" -C "$WORK_DIR"

BIN_PATH="${WORK_DIR}/stellar-signcheck-${SIGNCHECK_VERSION}-${TARGET}/stellar-signcheck"
VER_OUT="$("$BIN_PATH" --version)"
if [ "$VER_OUT" != "stellar-signcheck 0.2.0" ]; then
  echo "error: unexpected binary version '${VER_OUT}'" >&2
  exit 1
fi

# 3. Resolve policy path (download + SHA-256 verify if policy-pack)
RESOLVED_POLICY="$POLICY_FILE"
POLICY_LABEL="$POLICY_FILE"
if [ -n "$POLICY_PACK" ]; then
  PACK_URL="https://raw.githubusercontent.com/StellarSigncheck/signcheck-packs/c0c02ab3acf48f23885c758bbe4ead274058aaad/packs/${POLICY_PACK}/policy.toml"
  RESOLVED_POLICY="${WORK_DIR}/policy.toml"
  curl -fsSL "$PACK_URL" -o "$RESOLVED_POLICY"
  verify_sha256 "$PACK_SHA256" "$RESOLVED_POLICY"
  POLICY_LABEL="pack:${POLICY_PACK} (v0.2.0)"
fi

# 4. Build safe argv array (zero eval, zero unquoted expansions)
JSON_OUT="${INPUT_JSON_OUT:-signcheck-report.json}"
SARIF_OUT="${INPUT_SARIF_OUT:-}"

BASE_ARGS=(
  "check"
  "$XDR_PATH"
  "--policy"
  "$RESOLVED_POLICY"
  "--input-format"
  "${INPUT_INPUT_FORMAT:-auto}"
  "--payload-type"
  "${INPUT_PAYLOAD_TYPE:-auto}"
)

if [ -n "${INPUT_NETWORK:-}" ]; then
  BASE_ARGS+=("--network" "$INPUT_NETWORK")
fi
if [ -n "${INPUT_NETWORK_PASSPHRASE:-}" ]; then
  BASE_ARGS+=("--network-passphrase" "$INPUT_NETWORK_PASSPHRASE")
fi
if [ -n "${INPUT_REFERENCE_LEDGER:-}" ]; then
  BASE_ARGS+=("--reference-ledger" "$INPUT_REFERENCE_LEDGER")
fi
if [ "$FAIL_ON_WARN" = "true" ]; then
  BASE_ARGS+=("--fail-on-warn")
fi

# 5. Execute JSON check and capture exact exit code
set +e
"$BIN_PATH" "${BASE_ARGS[@]}" --format json --out "$JSON_OUT"
RC=$?
set -e

SARIF_EMITTED=""
if [ -n "$SARIF_OUT" ] && { [ "$RC" -eq 0 ] || [ "$RC" -eq 2 ]; }; then
  set +e
  "$BIN_PATH" "${BASE_ARGS[@]}" --format sarif --out "$SARIF_OUT"
  SARIF_RC=$?
  set -e
  if [ "$SARIF_RC" -eq 0 ] || [ "$SARIF_RC" -eq 2 ]; then
    SARIF_EMITTED="$SARIF_OUT"
  else
    RC="$SARIF_RC"
    write_output "verdict" "ERROR"
    write_output "exit-code" "$RC"
    write_output "json-report" "$JSON_OUT"
    write_output "sarif-report" ""
    write_output "findings-count" "0"
    exit "$RC"
  fi
fi

# 6. Extract verdict & findings count and render GitHub Step Summary
VERDICT="ERROR"
FINDINGS_COUNT="0"
JSON_EMITTED=""

if [ -f "$JSON_OUT" ] && { [ "$RC" -eq 0 ] || [ "$RC" -eq 2 ]; }; then
  JSON_EMITTED="$JSON_OUT"
  PARSED="$(python3 - "$JSON_OUT" "$RC" "$POLICY_LABEL" "${GITHUB_STEP_SUMMARY:-}" <<'EOF'
import json, sys

json_path, rc, policy_label, summary_path = sys.argv[1:5]
with open(json_path, "r", encoding="utf-8") as f:
    rep = json.load(f)

verdict = rep.get("verdict", "ERROR")
findings = rep.get("findings", [])
net = rep.get("network_context", {})
net_label = net.get("alias") or net.get("network_id") or "none (Level A)"

if summary_path:
    safe_policy = policy_label.replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    lines = [
        "### StellarSigncheck Report",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Verdict | `{verdict}` |",
        f"| Exit Code | `{rc}` |",
        f"| Policy | `{safe_policy}` |",
        f"| Network | `{net_label}` |",
        f"| Findings | `{len(findings)}` |",
        "",
    ]
    if findings:
        lines.extend([
            "| Rule ID | Severity | Status | XDR Path | Message |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for item in findings[:20]:
            msg = str(item.get("message", "")).replace("\r", " ").replace("\n", " ").replace("|", "\\|")
            lines.append(
                f"| `{item.get('rule_id', '')}` | `{item.get('severity', '')}` | `{item.get('status', '')}` | `{item.get('xdr_path', '')}` | {msg} |"
            )
        lines.append("")
    with open(summary_path, "a", encoding="utf-8") as sf:
        sf.write("\n".join(lines) + "\n")

print(f"{verdict}|{len(findings)}")
EOF
)"
  VERDICT="${PARSED%%|*}"
  FINDINGS_COUNT="${PARSED##*|}"
fi

write_output "verdict" "$VERDICT"
write_output "exit-code" "$RC"
write_output "json-report" "$JSON_EMITTED"
write_output "sarif-report" "$SARIF_EMITTED"
write_output "findings-count" "$FINDINGS_COUNT"

if [ "$RC" -eq 0 ]; then
  exit 0
elif [ "$RC" -eq 2 ]; then
  if [ "$FAIL_ON_BLOCK" = "true" ]; then
    exit 2
  fi
  exit 0
else
  exit "$RC"
fi
