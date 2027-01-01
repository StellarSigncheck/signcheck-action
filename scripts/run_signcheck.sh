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
  write_output "diff-identical" ""
  write_output "diff-highest-risk" ""
  write_output "diff-json-path" ""
  exit 3
}

validate_bool() {
  local name="$1"
  local val="$2"
  if [ "$val" != "true" ] && [ "$val" != "false" ]; then
    fail_config "${name} must be 'true' or 'false'"
  fi
}

# Mask rpc-header immediately if supplied (never echo or pass on CLI argv)
RPC_HEADER="${INPUT_RPC_HEADER:-}"
case "$RPC_HEADER" in
  *$'\n'*|*$'\r'*)
    fail_config "rpc-header must not contain CR/LF characters"
    ;;
esac
if [ -n "$RPC_HEADER" ]; then
  printf '::add-mask::%s\n' "$RPC_HEADER"
fi

# 1. Strict input validation before any download
SIGNCHECK_VERSION="${INPUT_SIGNCHECK_VERSION:-v0.3.0}"
if [ "$SIGNCHECK_VERSION" != "v0.3.0" ]; then
  fail_config "unsupported signcheck-version '${SIGNCHECK_VERSION}' (only v0.3.0 is pinned)"
fi

MODE="${INPUT_MODE:-check}"
if [ "$MODE" != "check" ] && [ "$MODE" != "diff" ]; then
  fail_config "unsupported mode '${MODE}' (expected 'check' or 'diff')"
fi

FAIL_ON_WARN="${INPUT_FAIL_ON_WARN:-false}"
validate_bool "fail-on-warn" "$FAIL_ON_WARN"

FAIL_ON_BLOCK="${INPUT_FAIL_ON_BLOCK:-true}"
validate_bool "fail-on-block" "$FAIL_ON_BLOCK"

ALLOW_INSECURE_HTTP="${INPUT_ALLOW_INSECURE_HTTP:-false}"
validate_bool "allow-insecure-http" "$ALLOW_INSECURE_HTTP"

IGNORE_SEQUENCE="${INPUT_IGNORE_SEQUENCE:-false}"
validate_bool "ignore-sequence" "$IGNORE_SEQUENCE"

IGNORE_TIME_BOUNDS_SHIFT="${INPUT_IGNORE_TIME_BOUNDS_SHIFT:-false}"
validate_bool "ignore-time-bounds-shift" "$IGNORE_TIME_BOUNDS_SHIFT"

FAIL_ON_CHANGE="${INPUT_FAIL_ON_CHANGE:-false}"
validate_bool "fail-on-change" "$FAIL_ON_CHANGE"

FAIL_ON_ESCALATION="${INPUT_FAIL_ON_ESCALATION:-true}"
validate_bool "fail-on-escalation" "$FAIL_ON_ESCALATION"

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

XDR_PATH="${INPUT_XDR_PATH:-}"
LEFT_XDR="${INPUT_LEFT_XDR:-}"
RIGHT_XDR="${INPUT_RIGHT_XDR:-}"
POLICY_FILE="${INPUT_POLICY:-}"
POLICY_PACK="${INPUT_POLICY_PACK:-}"
RPC_URL="${INPUT_RPC_URL:-}"
RPC_TIMEOUT_MS="${INPUT_RPC_TIMEOUT_MS:-}"

if [ -n "$POLICY_FILE" ] && [ -n "$POLICY_PACK" ]; then
  fail_config "policy and policy-pack are mutually exclusive"
fi

if [ "$MODE" = "check" ]; then
  if [ -z "$XDR_PATH" ]; then
    fail_config "xdr-path is required when mode is 'check'"
  fi
  if [ -z "$POLICY_FILE" ] && [ -z "$POLICY_PACK" ]; then
    fail_config "exactly one of policy or policy-pack must be provided when mode is 'check'"
  fi
  if [ -n "$RPC_HEADER" ] && [ -z "$RPC_URL" ]; then
    fail_config "rpc-header requires rpc-url"
  fi
else
  if [ -z "$LEFT_XDR" ] || [ -z "$RIGHT_XDR" ]; then
    fail_config "left-xdr and right-xdr are required when mode is 'diff'"
  fi
  if [ -n "$RPC_URL" ] || [ -n "$RPC_HEADER" ] || [ -n "$RPC_TIMEOUT_MS" ] || [ "$ALLOW_INSECURE_HTTP" = "true" ]; then
    fail_config "rpc inputs are not supported when mode is 'diff'"
  fi
fi

PACK_SHA256=""
if [ -n "$POLICY_PACK" ]; then
  case "$POLICY_PACK" in
    ci-release-gate)
      PACK_SHA256="617ec7d94a184f27799d6c8f65b07678a7590f026eed0b1b7d0fd5576ff5a329"
      ;;
    classic-issuer-strict)
      PACK_SHA256="8dc340878930d8ebe707b245cdcfa466c1373cb258ff1649054b0d04b7c9e006"
      ;;
    soroban-cap85-governed)
      PACK_SHA256="5d8a35fed09c0683fb4ae0690471555263f1337e560a7d885d583e39b73dc3b7"
      ;;
    soroban-defi-standard)
      PACK_SHA256="30a661450add4107c92baada78d12de3462aef7ca59596a66c3daa35b4362b3f"
      ;;
    soroban-upgrade-governed)
      PACK_SHA256="ed0b935686cc64e3573f593531f4b6a907d4b327be26e0a854a6bbc502ae9706"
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

# 2. Detect OS/Arch and map to pinned v0.3.0 tarball SHA-256
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
TARGET=""
TARBALL_SHA256=""

case "${OS_NAME}:${ARCH_NAME}" in
  Linux:x86_64)
    TARGET="x86_64-unknown-linux-gnu"
    TARBALL_SHA256="65ce02782e17b902aeda809956621bfba2539a457ead2d9d26d8154804cbcf7a"
    ;;
  Linux:aarch64|Linux:arm64)
    TARGET="aarch64-unknown-linux-gnu"
    TARBALL_SHA256="c6540e361c1ef20d7f9494d4c0f5b46a971afe51aad43b58519e9e2f9a430385"
    ;;
  Darwin:arm64|Darwin:aarch64)
    TARGET="aarch64-apple-darwin"
    TARBALL_SHA256="7f8578423218a0c0ae22d9bbc0e87bc722dd749e60d5fb591c2de9f4af541ac6"
    ;;
  Darwin:x86_64)
    TARGET="x86_64-apple-darwin"
    TARBALL_SHA256="963ea3caa89c4bc7d40493397c9738dab3c3796d8af6e67ce85a045dce54df89"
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
if [ "$VER_OUT" != "stellar-signcheck 0.3.0" ]; then
  echo "error: unexpected binary version '${VER_OUT}'" >&2
  exit 1
fi

# 3. Resolve policy path (download + SHA-256 verify if policy-pack)
RESOLVED_POLICY="$POLICY_FILE"
POLICY_LABEL="$POLICY_FILE"
if [ -n "$POLICY_PACK" ]; then
  PACK_URL="https://raw.githubusercontent.com/StellarSigncheck/signcheck-packs/232dcb68095f45769fe54909080123d8e04698e4/packs/${POLICY_PACK}/policy.toml"
  RESOLVED_POLICY="${WORK_DIR}/policy.toml"
  curl -fsSL "$PACK_URL" -o "$RESOLVED_POLICY"
  verify_sha256 "$PACK_SHA256" "$RESOLVED_POLICY"
  POLICY_LABEL="pack:${POLICY_PACK} (v0.3.0)"
fi

JSON_OUT="${INPUT_JSON_OUT:-signcheck-report.json}"
SARIF_OUT="${INPUT_SARIF_OUT:-}"

# 4. Execute diff mode (offline structural diff)
if [ "$MODE" = "diff" ]; then
  DIFF_ARGS=(
    "diff"
    "$LEFT_XDR"
    "$RIGHT_XDR"
    "--input-format"
    "${INPUT_INPUT_FORMAT:-auto}"
    "--payload-type"
    "${INPUT_PAYLOAD_TYPE:-auto}"
  )
  if [ -n "$RESOLVED_POLICY" ]; then
    DIFF_ARGS+=("--policy" "$RESOLVED_POLICY")
  fi
  if [ -n "${INPUT_NETWORK:-}" ]; then
    DIFF_ARGS+=("--network" "$INPUT_NETWORK")
  fi
  if [ -n "${INPUT_NETWORK_PASSPHRASE:-}" ]; then
    DIFF_ARGS+=("--network-passphrase" "$INPUT_NETWORK_PASSPHRASE")
  fi
  if [ "$IGNORE_SEQUENCE" = "true" ]; then
    DIFF_ARGS+=("--ignore-sequence")
  fi
  if [ "$IGNORE_TIME_BOUNDS_SHIFT" = "true" ]; then
    DIFF_ARGS+=("--ignore-time-bounds-shift")
  fi
  if [ "$FAIL_ON_CHANGE" = "true" ]; then
    DIFF_ARGS+=("--fail-on-change")
  fi
  if [ "$FAIL_ON_ESCALATION" = "true" ]; then
    DIFF_ARGS+=("--fail-on-escalation")
  fi

  set +e
  "$BIN_PATH" "${DIFF_ARGS[@]}" --format json --out "$JSON_OUT"
  RC=$?
  set -e

  SARIF_EMITTED=""
  if [ -n "$SARIF_OUT" ] && { [ "$RC" -eq 0 ] || [ "$RC" -eq 2 ]; }; then
    set +e
    "$BIN_PATH" "${DIFF_ARGS[@]}" --format sarif --out "$SARIF_OUT"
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
      write_output "diff-identical" ""
      write_output "diff-highest-risk" ""
      write_output "diff-json-path" ""
      exit "$RC"
    fi
  fi

  VERDICT="ERROR"
  FINDINGS_COUNT="0"
  DIFF_IDENTICAL=""
  DIFF_HIGHEST_RISK=""
  JSON_EMITTED=""

  if [ -f "$JSON_OUT" ] && { [ "$RC" -eq 0 ] || [ "$RC" -eq 2 ]; }; then
    JSON_EMITTED="$JSON_OUT"
    if [ "$RC" -eq 0 ]; then
      VERDICT="PASS"
    else
      VERDICT="BLOCK"
    fi
    PARSED="$(python3 - "$JSON_OUT" "$RC" "${GITHUB_STEP_SUMMARY:-}" <<'EOF'
import json, sys

json_path, rc, summary_path = sys.argv[1:4]
with open(json_path, "r", encoding="utf-8") as f:
    rep = json.load(f)

summary = rep.get("summary", {})
identical = "true" if summary.get("identical") else "false"
highest_risk = summary.get("highest_risk") or "NONE"
counts = summary.get("counts", {})
c_info = int(counts.get("info", 0))
c_low = int(counts.get("low", 0))
c_elevated = int(counts.get("elevated", 0))
c_critical = int(counts.get("critical", 0))
total_changes = c_info + c_low + c_elevated + c_critical

if summary_path:
    lines = [
        "### StellarSigncheck Diff Report",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Identical | `{identical}` |",
        f"| Highest Risk | `{highest_risk}` |",
        f"| Exit Code | `{rc}` |",
        f"| Critical / Elevated / Low / Info | `{c_critical}` / `{c_elevated}` / `{c_low}` / `{c_info}` |",
        "",
    ]
    with open(summary_path, "a", encoding="utf-8") as sf:
        sf.write("\n".join(lines) + "\n")

print(f"{identical}|{highest_risk}|{total_changes}")
EOF
)"
    IFS='|' read -r DIFF_IDENTICAL DIFF_HIGHEST_RISK FINDINGS_COUNT <<< "$PARSED"
  fi

  write_output "verdict" "$VERDICT"
  write_output "exit-code" "$RC"
  write_output "json-report" "$JSON_EMITTED"
  write_output "sarif-report" "$SARIF_EMITTED"
  write_output "findings-count" "$FINDINGS_COUNT"
  write_output "diff-identical" "$DIFF_IDENTICAL"
  write_output "diff-highest-risk" "$DIFF_HIGHEST_RISK"
  write_output "diff-json-path" "$JSON_EMITTED"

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
fi

# 5. Build safe argv array for check mode (zero eval, zero unquoted expansions)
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
if [ -n "$RPC_URL" ]; then
  BASE_ARGS+=("--rpc-url" "$RPC_URL")
  if [ -n "$RPC_TIMEOUT_MS" ]; then
    BASE_ARGS+=("--rpc-timeout-ms" "$RPC_TIMEOUT_MS")
  fi
  if [ "$ALLOW_INSECURE_HTTP" = "true" ]; then
    BASE_ARGS+=("--allow-insecure-http")
  fi
fi

run_signcheck_cmd() {
  if [ -n "$RPC_HEADER" ]; then
    SIGNCHECK_RPC_HEADER="$RPC_HEADER" "$BIN_PATH" "$@"
  else
    "$BIN_PATH" "$@"
  fi
}

# 6. Execute JSON check and capture exact exit code
set +e
run_signcheck_cmd "${BASE_ARGS[@]}" --format json --out "$JSON_OUT"
RC=$?
set -e

SARIF_EMITTED=""
if [ -n "$SARIF_OUT" ] && { [ "$RC" -eq 0 ] || [ "$RC" -eq 2 ]; }; then
  set +e
  run_signcheck_cmd "${BASE_ARGS[@]}" --format sarif --out "$SARIF_OUT"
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
    write_output "diff-identical" ""
    write_output "diff-highest-risk" ""
    write_output "diff-json-path" ""
    exit "$RC"
  fi
fi

# 7. Extract verdict & findings count and render GitHub Step Summary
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
rpc = rep.get("rpc_enrichment")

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
    ]
    if isinstance(rpc, dict):
        endpoint = str(rpc.get("rpc_url_sanitized", "")).replace("\r", " ").replace("\n", " ").replace("|", "\\|")
        ledger = rpc.get("ledger_sequence")
        resolutions = rpc.get("cap85_resolutions") or []
        resolved = sum(1 for r in resolutions if isinstance(r, dict) and r.get("status") == "RESOLVED")
        wasm_res = rpc.get("contract_wasm_resolutions") or []
        wasm_ok = sum(
            1
            for r in wasm_res
            if isinstance(r, dict) and r.get("status") in ("RESOLVED_WASM", "RESOLVED_STELLAR_ASSET")
        )
        rpc_detail = f"`{endpoint}` (ledger `{ledger}`, CAP-85 resolved `{resolved}/{len(resolutions)}`"
        if wasm_res:
            rpc_detail += f", contract Wasm resolved `{wasm_ok}/{len(wasm_res)}`"
        rpc_detail += ")"
        lines.append(f"| RPC Enrichment | {rpc_detail} |")
    lines.append("")
    if isinstance(rpc, dict) and (rpc.get("contract_wasm_resolutions") or []):
        lines.extend([
            "#### Contract-Instance Wasm Resolutions (TOCTOU boundary at ledger)",
            "",
            "| Contract ID | Status | Wasm Hash | Ledger |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in (rpc.get("contract_wasm_resolutions") or [])[:20]:
            cid = str(item.get("contract_id", "")).replace("|", "\\|")
            st = str(item.get("status", "")).replace("|", "\\|")
            wh = str(item.get("resolved_wasm_hash") or "none").replace("|", "\\|")
            lr = item.get("resolved_at_ledger", "")
            lines.append(f"| `{cid}` | `{st}` | `{wh}` | `{lr}` |")
        lines.append("")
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
write_output "diff-identical" ""
write_output "diff-highest-risk" ""
write_output "diff-json-path" ""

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
