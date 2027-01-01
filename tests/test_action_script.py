#!/usr/bin/env python3
"""End-to-end test suite for scripts/run_signcheck.sh."""

import json
import os
import pathlib
import subprocess
import tempfile


def run_action(repo_root: pathlib.Path, env_overrides: dict, return_stdout: bool = False):
    with tempfile.TemporaryDirectory(prefix="signcheck-action-test-") as td:
        td_path = pathlib.Path(td)
        gh_out = td_path / "gh_output"
        gh_sum = td_path / "gh_summary"
        json_out = td_path / "report.json"
        sarif_out = td_path / "report.sarif"

        env = os.environ.copy()
        # Clear any inherited INPUT_* vars
        for k in list(env.keys()):
            if k.startswith("INPUT_"):
                del env[k]

        env["GITHUB_OUTPUT"] = str(gh_out)
        env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
        env.setdefault("INPUT_JSON_OUT", str(json_out))
        env.setdefault("INPUT_SARIF_OUT", str(sarif_out))
        env.update(env_overrides)

        proc = subprocess.run(
            [str(repo_root / "scripts" / "run_signcheck.sh")],
            env=env,
            capture_output=True,
            text=True,
        )

        outputs = {}
        if gh_out.exists():
            for line in gh_out.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    outputs[k] = v

        sarif_data = json.loads(sarif_out.read_text(encoding="utf-8")) if sarif_out.exists() else None
        json_data = json.loads(json_out.read_text(encoding="utf-8")) if json_out.exists() else None
        summary = gh_sum.read_text(encoding="utf-8") if gh_sum.exists() else ""
        if return_stdout:
            return proc.returncode, outputs, json_data, sarif_data, summary, proc.stdout, proc.stderr
        return proc.returncode, outputs, json_data, sarif_data, summary, proc.stderr


def main():
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    fx = repo_root / "tests" / "fixtures"

    # 1. Clean pass with local policy
    rc, outs, j, s, summary, err = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
        "INPUT_POLICY": str(fx / "policy_strict.toml"),
    })
    assert rc == 0, f"case 1 failed: rc={rc} err={err}"
    assert outs["verdict"] == "PASS" and outs["exit-code"] == "0"
    assert s["version"] == "2.1.0" and len(s["runs"][0]["results"]) == 0
    assert "StellarSigncheck Report" in summary
    print("OK 1: pass with local policy")

    # 2. Clean pass with pinned policy-pack treasury-strict-testnet
    rc, outs, j, s, _, err = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
        "INPUT_POLICY_PACK": "treasury-strict-testnet",
        "INPUT_NETWORK": "testnet",
    })
    assert rc == 0, f"case 2 failed: rc={rc} err={err}"
    assert outs["verdict"] == "PASS" and outs["exit-code"] == "0"
    print("OK 2: pass with pinned policy-pack treasury-strict-testnet")

    # 3. Block on AccountMerge with fail-on-block=true -> exit 2
    rc, outs, j, s, _, err = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "attack_account_merge.xdr.b64"),
        "INPUT_POLICY": str(fx / "policy_strict.toml"),
        "INPUT_FAIL_ON_BLOCK": "true",
    })
    assert rc == 2, f"case 3 failed: rc={rc} err={err}"
    assert outs["verdict"] == "BLOCK" and outs["exit-code"] == "2"
    assert int(outs["findings-count"]) >= 1
    print("OK 3: block AccountMerge with fail-on-block=true (rc=2)")

    # 4. Block with fail-on-block=false -> exit 0 + verdict=BLOCK + valid SARIF 2.1.0
    rc, outs, j, s, _, err = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "attack_account_merge.xdr.b64"),
        "INPUT_POLICY": str(fx / "policy_strict.toml"),
        "INPUT_FAIL_ON_BLOCK": "false",
    })
    assert rc == 0, f"case 4 failed: rc={rc} err={err}"
    assert outs["verdict"] == "BLOCK" and outs["exit-code"] == "2"
    assert s["version"] == "2.1.0"
    assert any(r["ruleId"] == "SC-CLASSIC-001" for r in s["runs"][0]["results"])
    print("OK 4: block AccountMerge with fail-on-block=false (rc=0, verdict=BLOCK, SARIF valid)")

    # 5. --fail-on-warn promotion on soroban-defi-standard + CAP-84
    rc, outs, _, _, _, err = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "attack_cap84_muxed.xdr.b64"),
        "INPUT_POLICY_PACK": "soroban-defi-standard",
        "INPUT_FAIL_ON_WARN": "true",
    })
    assert rc == 2, f"case 5 failed: rc={rc} err={err}"
    assert outs["verdict"] == "BLOCK" and outs["exit-code"] == "2"
    print("OK 5: fail-on-warn promotion on soroban-defi-standard + CAP-84 (rc=2)")

    # 6a. Fail-closed exit 3 when both policy and policy-pack are passed
    rc, outs, _, _, _, _ = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
        "INPUT_POLICY": str(fx / "policy_strict.toml"),
        "INPUT_POLICY_PACK": "treasury-strict",
    })
    assert rc == 3 and outs["verdict"] == "ERROR" and outs["exit-code"] == "3"
    print("OK 6a: mutually exclusive policy + policy-pack -> exit 3")

    # 6b. Fail-closed exit 3 when network is omitted on treasury-strict-testnet (even if fail-on-block=false)
    rc, outs, _, _, _, _ = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
        "INPUT_POLICY_PACK": "treasury-strict-testnet",
        "INPUT_FAIL_ON_BLOCK": "false",
    })
    assert rc == 3 and outs["exit-code"] == "3"
    print("OK 6b: missing required network on pinned pack -> exit 3")

    # 7. Fail-closed exit 1 when INPUT_SARIF_OUT points to a symlink (sentinel untouched)
    if os.name == "posix":
        with tempfile.TemporaryDirectory(prefix="signcheck-symlink-test-") as sd:
            sd_path = pathlib.Path(sd)
            sentinel = sd_path / "sentinel.txt"
            sentinel.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            link = sd_path / "link.sarif"
            os.symlink(sentinel, link)

            rc, outs, _, _, _, _ = run_action(repo_root, {
                "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
                "INPUT_POLICY": str(fx / "policy_strict.toml"),
                "INPUT_SARIF_OUT": str(link),
                "INPUT_FAIL_ON_BLOCK": "false",
            })
            assert rc == 1, f"case 7 expected rc=1, got {rc}"
            assert outs["verdict"] == "ERROR" and outs["exit-code"] == "1"
            assert outs["sarif-report"] == ""
            assert sentinel.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"
            print("OK 7: sarif symlink refusal fails closed (rc=1, verdict=ERROR, sentinel intact)")

    # 8. Reject newline injection in INPUT_JSON_OUT -> exit 3
    rc, outs, _, _, _, _ = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
        "INPUT_POLICY": str(fx / "policy_strict.toml"),
        "INPUT_JSON_OUT": "report.json\nverdict=PASS",
    })
    assert rc == 3 and outs["verdict"] == "ERROR" and outs["exit-code"] == "3"
    print("OK 8: newline in json-out rejected fail-closed (rc=3, verdict=ERROR)")

    # 9. soroban-cap85-governed offline fail-closed (rc=2, SC-CAP85-001)
    rc, outs, j, _, _, err = run_action(repo_root, {
        "INPUT_XDR_PATH": str(fx / "attack_soroban_deploy_cap85.xdr.b64"),
        "INPUT_POLICY_PACK": "soroban-cap85-governed",
    })
    assert rc == 2, f"case 9 failed: rc={rc} err={err}"
    assert outs["verdict"] == "BLOCK" and outs["exit-code"] == "2"
    assert any(f["rule_id"] == "SC-CAP85-001" for f in j["findings"])
    print("OK 9: soroban-cap85-governed offline fail-closed (rc=2)")

    # 10. Diff mode: seq_shift with ignore-sequence + fail-on-change -> exit 0, identical=true
    rc, outs, j, _, summary, err = run_action(repo_root, {
        "INPUT_MODE": "diff",
        "INPUT_LEFT_XDR": str(fx / "seq_shift_left.xdr.b64"),
        "INPUT_RIGHT_XDR": str(fx / "seq_shift_right.xdr.b64"),
        "INPUT_IGNORE_SEQUENCE": "true",
        "INPUT_FAIL_ON_CHANGE": "true",
    })
    assert rc == 0, f"case 10 failed: rc={rc} err={err}"
    assert outs["verdict"] == "PASS" and outs["exit-code"] == "0"
    assert outs["diff-identical"] == "true" and outs["diff-highest-risk"] == "NONE"
    assert int(outs["findings-count"]) == 0
    assert "StellarSigncheck Diff Report" in summary
    print("OK 10: diff mode seq_shift identical (rc=0)")

    # 11. Diff mode: soroban_args with fail-on-escalation -> exit 2, CRITICAL
    rc, outs, j, _, _, err = run_action(repo_root, {
        "INPUT_MODE": "diff",
        "INPUT_LEFT_XDR": str(fx / "soroban_args_left.xdr.b64"),
        "INPUT_RIGHT_XDR": str(fx / "soroban_args_right.xdr.b64"),
        "INPUT_FAIL_ON_ESCALATION": "true",
    })
    assert rc == 2, f"case 11 failed: rc={rc} err={err}"
    assert outs["verdict"] == "BLOCK" and outs["exit-code"] == "2"
    assert outs["diff-identical"] == "false" and outs["diff-highest-risk"] == "CRITICAL"
    assert int(outs["findings-count"]) > 0
    print("OK 11: diff mode soroban_args escalation (rc=2, CRITICAL)")

    # 12. Unknown mode fails closed (rc=3)
    rc, outs, _, _, _, _ = run_action(repo_root, {
        "INPUT_MODE": "bogus",
        "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
        "INPUT_POLICY": str(fx / "policy_strict.toml"),
    })
    assert rc == 3 and outs["verdict"] == "ERROR" and outs["exit-code"] == "3"
    print("OK 12: unknown mode fails closed (rc=3)")

    # 13. Hermetic loopback mock RPC CAP-85 resolution + secret redaction check
    import threading
    from http.server import HTTPServer
    import mock_rpc_server

    secret_val = "MOCK_SECRET_REDACTION_CHECK"
    auth_header = f"Authorization: Bearer {secret_val}"
    srv = HTTPServer(("127.0.0.1", 0), mock_rpc_server.make_handler(f"Bearer {secret_val}"))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with tempfile.TemporaryDirectory(prefix="signcheck-rpc-pol-") as pd:
            pol_path = pathlib.Path(pd) / "cap85_allow.toml"
            pol_path.write_text(
                'schema_version = "1"\n'
                'name = "test-cap85-allow"\n'
                '[rules.cap85_external_executables]\n'
                'enabled = true\n'
                'severity = "block"\n'
                'on_indeterminate = "block"\n'
                'on_resolved = "allow"\n'
                'allowed_owners = ["CBCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEJ5HZ"]\n'
                f'allowed_wasm_hashes = ["{mock_rpc_server.WASM_HASH.hex()}"]\n',
                encoding="utf-8",
            )
            rc, outs, j, _, summary, stdout, err = run_action(repo_root, {
                "INPUT_XDR_PATH": str(fx / "attack_soroban_deploy_cap85.xdr.b64"),
                "INPUT_POLICY": str(pol_path),
                "INPUT_NETWORK": "testnet",
                "INPUT_RPC_URL": f"http://127.0.0.1:{port}",
                "INPUT_ALLOW_INSECURE_HTTP": "true",
                "INPUT_RPC_HEADER": auth_header,
                "INPUT_RPC_TIMEOUT_MS": "5000",
                "INPUT_SARIF_OUT": "",
            }, return_stdout=True)
            assert rc == 0, f"case 13 failed: rc={rc} err={err}"
            assert outs["verdict"] == "PASS" and outs["exit-code"] == "0"
            assert j["rpc_enrichment"] is not None
            assert j["rpc_enrichment"]["rpc_url_sanitized"] == f"http://127.0.0.1:{port}"
            assert j["rpc_enrichment"]["ledger_sequence"] == 123456
            assert "### StellarSigncheck Report" in summary
            assert "| RPC Enrichment |" in summary
            assert f"http://127.0.0.1:{port}" in summary
            assert "ledger `123456`" in summary
            assert "CAP-85 resolved `1/1`" in summary
            assert secret_val not in json.dumps(j)
            assert secret_val not in summary
            assert secret_val not in err
            stdout_non_mask = "\n".join(
                line for line in stdout.splitlines() if not line.startswith("::add-mask::")
            )
            assert secret_val not in stdout_non_mask
            print("OK 13: hermetic loopback RPC CAP-85 resolution + secret redaction (rc=0)")
    finally:
        srv.shutdown()

    # 14. Reject CR/LF in INPUT_RPC_HEADER -> exit 3 without emitting ::add-mask::
    proc_crlf = subprocess.run(
        [str(repo_root / "scripts" / "run_signcheck.sh")],
        env={
            **{k: v for k, v in os.environ.items() if not k.startswith("INPUT_")},
            "INPUT_XDR_PATH": str(fx / "clean_classic_bounded.xdr.b64"),
            "INPUT_POLICY": str(fx / "policy_strict.toml"),
            "INPUT_RPC_URL": "http://127.0.0.1:18088",
            "INPUT_RPC_HEADER": "Authorization: Bearer abc\n::error::injected",
        },
        capture_output=True,
        text=True,
    )
    assert proc_crlf.returncode == 3, f"case 14 expected rc=3, got {proc_crlf.returncode}"
    assert "::add-mask::" not in proc_crlf.stdout
    print("OK 14: CR/LF in rpc-header rejected fail-closed without ::add-mask:: (rc=3)")

    # 15. Contract-instance Wasm RPC resolution Step Summary + secret redaction
    import base64 as b64
    import struct as st
    from http.server import BaseHTTPRequestHandler

    wasm_secret = "secret-test-token-v030"
    wasm_hash = mock_rpc_server.WASM_HASH

    class WasmInstanceHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            if self.headers.get("Authorization") != f"Bearer {wasm_secret}":
                self.send_response(401)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method", "")
            if method == "getNetwork":
                result = {"passphrase": "Test SDF Network ; September 2015", "protocolVersion": 30}
            elif method == "getLatestLedger":
                result = {"id": "00" * 32, "sequence": 234567, "protocolVersion": 30}
            elif method == "getLedgerEntries":
                entries = []
                for k in req.get("params", {}).get("keys", []):
                    raw_k = b64.b64decode(k)
                    # LedgerEntryData::ContractData(6) + ext(0) + key_raw[4:] +
                    # ScVal::ContractInstance(19) + ContractExecutable::Wasm(0) + hash(32B) + storage=None(0)
                    entry_xdr = (
                        st.pack(">II", 6, 0)
                        + raw_k[4:]
                        + st.pack(">II", 19, 0)
                        + wasm_hash
                        + st.pack(">I", 0)
                    )
                    entries.append({
                        "key": k,
                        "xdr": b64.b64encode(entry_xdr).decode("ascii"),
                        "liveUntilLedgerSeq": 999999,
                    })
                result = {"entries": entries, "latestLedger": 234567}
            else:
                result = {}
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    wasm_srv = HTTPServer(("127.0.0.1", 0), WasmInstanceHandler)
    wasm_port = wasm_srv.server_address[1]
    wt = threading.Thread(target=wasm_srv.serve_forever, daemon=True)
    wt.start()
    try:
        with tempfile.TemporaryDirectory(prefix="signcheck-wasm-pol-") as pd:
            pol_path = pathlib.Path(pd) / "wasm_allow.toml"
            pol_path.write_text(
                'schema_version = "1"\n'
                'name = "test-wasm-allow"\n'
                '[rules.soroban_contract_wasm]\n'
                'enabled = true\n'
                'severity = "block"\n'
                'on_indeterminate = "block"\n'
                f'allowed_wasm_hashes = ["{wasm_hash.hex()}"]\n',
                encoding="utf-8",
            )
            rc, outs, j, _, summary, stdout, err = run_action(repo_root, {
                "INPUT_XDR_PATH": str(fx / "soroban_args_left.xdr.b64"),
                "INPUT_POLICY": str(pol_path),
                "INPUT_NETWORK": "testnet",
                "INPUT_RPC_URL": f"http://127.0.0.1:{wasm_port}",
                "INPUT_ALLOW_INSECURE_HTTP": "true",
                "INPUT_RPC_HEADER": f"Authorization: Bearer {wasm_secret}",
                "INPUT_RPC_TIMEOUT_MS": "5000",
                "INPUT_SARIF_OUT": "",
            }, return_stdout=True)
            assert rc == 0, f"case 15 failed: rc={rc} err={err}"
            assert outs["verdict"] == "PASS" and outs["exit-code"] == "0"
            assert "contract Wasm resolved `1/1`" in summary
            assert "#### Contract-Instance Wasm Resolutions (TOCTOU boundary at ledger)" in summary
            assert wasm_hash.hex() in summary
            assert wasm_secret not in json.dumps(j)
            assert wasm_secret not in summary
            assert wasm_secret not in err
            stdout_non_mask = "\n".join(
                line for line in stdout.splitlines() if not line.startswith("::add-mask::")
            )
            assert wasm_secret not in stdout_non_mask
            print("OK 15: contract-instance Wasm RPC resolution Step Summary + secret redaction (rc=0)")
    finally:
        wasm_srv.shutdown()

    # 16. Diff mode SARIF output populated on escalation + fail-closed on SARIF symlink error
    rc, outs, _, s, _, err = run_action(repo_root, {
        "INPUT_MODE": "diff",
        "INPUT_LEFT_XDR": str(fx / "soroban_args_left.xdr.b64"),
        "INPUT_RIGHT_XDR": str(fx / "soroban_args_right.xdr.b64"),
        "INPUT_FAIL_ON_ESCALATION": "true",
    })
    assert rc == 2 and outs["verdict"] == "BLOCK" and outs["sarif-report"] != ""
    assert s["version"] == "2.1.0"
    assert any(r["ruleId"] == "SC-DIFF-001" for r in s["runs"][0]["results"])
    if os.name == "posix":
        with tempfile.TemporaryDirectory(prefix="signcheck-diff-symlink-") as sd:
            sd_path = pathlib.Path(sd)
            sentinel = sd_path / "sentinel.txt"
            sentinel.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            link = sd_path / "diff.sarif"
            os.symlink(sentinel, link)
            rc_s, outs_s, _, _, _, _ = run_action(repo_root, {
                "INPUT_MODE": "diff",
                "INPUT_LEFT_XDR": str(fx / "seq_shift_left.xdr.b64"),
                "INPUT_RIGHT_XDR": str(fx / "seq_shift_right.xdr.b64"),
                "INPUT_IGNORE_SEQUENCE": "true",
                "INPUT_SARIF_OUT": str(link),
            })
            assert rc_s == 1, f"case 16 symlink expected rc=1, got {rc_s}"
            assert outs_s["verdict"] == "ERROR" and outs_s["sarif-report"] == ""
            assert sentinel.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"
    print("OK 16: diff mode SARIF output + symlink fail-closed (rc=1, verdict=ERROR)")

    print("ALL_ACTION_SCRIPT_TESTS_PASSED")


if __name__ == "__main__":
    main()
