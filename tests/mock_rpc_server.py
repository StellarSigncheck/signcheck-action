#!/usr/bin/env python3
"""Hermetic loopback mock Soroban RPC server for CAP-85 E2E tests."""

import argparse
import base64
import hashlib
import json
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer

WASM_BYTES = b"\x00asm\x01\x00\x00\x00"
WASM_HASH = hashlib.sha256(WASM_BYTES).digest()


def xdr_opaque_var(data: bytes) -> bytes:
    pad = (4 - (len(data) % 4)) % 4
    return struct.pack(">I", len(data)) + data + (b"\x00" * pad)


def build_entry_xdr(key_b64: str) -> str:
    key_raw = base64.b64decode(key_b64)
    (disc,) = struct.unpack(">I", key_raw[:4])
    if disc == 6:
        # LedgerKey::CONTRACT_DATA -> LedgerEntryData::CONTRACT_DATA
        # LedgerKeyContractData = contract(ScAddress) + key(ScVal) + durability(u32)
        # LedgerEntryData::ContractData = ext(u32=0) + contract + key + durability + val(ScVal::SCV_BYTES=13)
        entry = (
            struct.pack(">I", 6)
            + struct.pack(">I", 0)
            + key_raw[4:]
            + struct.pack(">I", 13)
            + xdr_opaque_var(WASM_HASH)
        )
        return base64.b64encode(entry).decode("ascii")
    if disc == 7:
        # LedgerKey::CONTRACT_CODE -> LedgerEntryData::CONTRACT_CODE
        # ContractCodeEntry = ext(u32=0) + hash(32B) + code(opaque<>)
        entry = (
            struct.pack(">I", 7)
            + struct.pack(">I", 0)
            + WASM_HASH
            + xdr_opaque_var(WASM_BYTES)
        )
        return base64.b64encode(entry).decode("ascii")
    raise ValueError(f"unsupported LedgerKey discriminant: {disc}")


def make_handler(expected_auth: str | None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            if expected_auth and self.headers.get("Authorization") != expected_auth:
                self.send_response(401)
                self.end_headers()
                return

            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            req_id = req.get("id", 1)
            method = req.get("method", "")

            if method == "getNetwork":
                result = {
                    "passphrase": "Test SDF Network ; September 2015",
                    "protocolVersion": 30,
                }
            elif method == "getLatestLedger":
                result = {
                    "id": "0000000000000000000000000000000000000000000000000000000000000000",
                    "sequence": 123456,
                    "protocolVersion": 30,
                }
            elif method == "getLedgerEntries":
                keys = req.get("params", {}).get("keys", [])
                entries = [
                    {"key": k, "xdr": build_entry_xdr(k), "lastModifiedLedgerSeq": 123450}
                    for k in keys
                ]
                result = {"entries": entries, "latestLedger": 123456}
            else:
                result = {}

            body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18088)
    parser.add_argument("--require-auth", default="")
    parser.add_argument("--print-wasm-hash", action="store_true")
    args = parser.parse_args()

    if args.print_wasm_hash:
        print(WASM_HASH.hex())
        return

    server = HTTPServer(("127.0.0.1", args.port), make_handler(args.require_auth or None))
    server.serve_forever()


if __name__ == "__main__":
    main()
