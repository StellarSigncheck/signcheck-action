#!/usr/bin/env python3
"""End-to-end test suite for scripts/run_signcheck.sh."""

import json
import os
import pathlib
import subprocess
import tempfile


def run_action(repo_root: pathlib.Path, env_overrides: dict):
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

    print("ALL_ACTION_SCRIPT_TESTS_PASSED")


if __name__ == "__main__":
    main()
