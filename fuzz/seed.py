#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Writes the project's test vectors as the first inputs of the fuzz targets.

    python3 fuzz/seed.py
    cargo +nightly fuzz run statement -- -max_total_time=60

A target that starts with valid inputs gets past the first bytes at once.
"""

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent / "docs" / "vectors"


def load(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def seed(target, inputs):
    folder = HERE / "corpus" / target
    folder.mkdir(parents=True, exist_ok=True)
    for data in inputs:
        (folder / hashlib.sha256(data).hexdigest()).write_bytes(data)
    print(f"{target}: {len(inputs)} inputs")


def cases(file, member):
    return [bytes.fromhex(case[member]) for part in ("accept", "reject") for case in file[part]]


def proof(first, second, path):
    """An input of tree_proofs: two sizes, 32 bytes, and hashes."""
    numbers = first.to_bytes(8, "little") + second.to_bytes(8, "little")
    return numbers + bytes(32) + b"".join(bytes.fromhex(hash) for hash in path)


def der(tag, *parts):
    content = b"".join(parts)
    size = len(content)
    if size < 128:
        return bytes([tag, size]) + content
    size = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def pkcs8(key):
    """The private key of a case in keys.json as PKCS #8; None for RSA. It is
    made here, because no private key is kept in the repository in this form."""
    private = bytes.fromhex(key["private"])
    ec = der(0x30, b"\x02\x01\x01", der(4, private))
    seed = der(0x80, private)
    ec_key, ml_dsa = "2a8648ce3d0201", "60864801650304031"
    kinds = {
        "p256": ([ec_key, "2a8648ce3d030107"], ec),
        "p384": ([ec_key, "2b81040022"], ec),
        "ed25519": (["2b6570"], der(4, private)),
        "ml-dsa-65": ([ml_dsa + "2"], seed),
        "ml-dsa-87": ([ml_dsa + "3"], seed),
    }
    if key["kind"] not in kinds:
        return None
    names, content = kinds[key["kind"]]
    algorithm = der(0x30, *(der(6, bytes.fromhex(name)) for name in names))
    return der(0x30, b"\x02\x01\x00", algorithm, der(4, content))


def chains():
    """Inputs of certificate: a certificate or PEM text alone, and paths with
    their trusted certificate last, each after its length. The classical ones are
    small enough for the longest input that is tried."""
    file = load("certificates.json")
    found = {name: bytes.fromhex(text) for name, text in file["certificates"].items()}
    out = [b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"]
    for case in file["cases"]:
        names = [part.split(">")[0] for part in case["statement"].split("<")[1:]]
        path = [found[name] for name in [*names, *case["roots"]]]
        joined = b"".join(len(der).to_bytes(2, "big") + der for der in path)
        out += [joined] if len(joined) <= 8191 else path[:1]
    return [bytes([time]) + data for time in (0, 1) for data in out]


def main():
    refusals = load("refusals.json")
    statements = refusals["statements_accept"] + refusals["statements"]
    seed("statement", [
        *cases(load("statement.json"), "statement"),
        *cases(load("rsa.json"), "statement"),
        *(bytes.fromhex(case["statement"]) for case in statements),
    ])
    seed("certificate", chains())
    seed("receipt", [
        *cases(load("receipt.json"), "receipt"),
        *(bytes.fromhex(case["receipt"]) for case in refusals["receipts"]),
    ])
    file = load("list.json")
    lists = [part["lines"] for name in ("lists", "removed_from_7") for part in file[name]]
    lists = ["".join(f"{line}\n" for line in lines).encode() for lines in lists]
    seed("list", lists + [bytes.fromhex(case["list"]) for case in file["reject_lists"]])
    proofs = [case for name in ("accept", "reject_proofs", "reject_with_statement") for case in file[name]]
    seed("list_proof", [bytes.fromhex(case["proof"]) for case in proofs])
    seed("ccf_receipt", cases(load("ccf.json"), "receipt"))
    keys = load("keys.json")
    seed("signing_key", [made for made in map(pkcs8, keys["keys"]) if made])
    keys = keys["keys"] + keys["rsa_keys"] + keys["reject"]
    seed("public_key", [bytes.fromhex(key["cose_key"]) for key in keys])
    file = load("checkpoint.json")
    texts = [case["note"] for part in ("accept", "reject") for case in file[part]]
    texts += [file["log_vkey"], *file["witness_vkeys"], file["policy_2_of_3"]]
    texts += [file["tlog_proof"]["text"], file["add_checkpoint_request"]["body"], "7\n"]
    texts += [step["request"] for run in load("witness.json")["runs"] for step in run["steps"]]
    seed("checkpoint", [text.encode() for text in texts])
    file = load("tree.json")
    proofs = [proof(case["index"], case["size"], case["path"]) for case in file["inclusion"]]
    proofs += [proof(case["first"], case["second"], case["path"]) for case in file["consistency"]]
    seed("tree_proofs", proofs)
    addresses = ["/", "/entries", "/entries/{id}", "/entries/{id}?alg=N", "/entries/{id}/statement"]
    addresses += ["/.well-known/scitt-keys", "/.well-known/scitt-keys/N", "/tlog/1/checkpoint"]
    addresses += ["/tlog/1/checkpoint/N", "/tlog/1/statements/N", "/tlog/1/tile/0/000.p/N"]
    addresses += ["/tlog/1/tile/N/000", "/tlog/1/tile/entries/000.p/3", "/tlog/1/tile/7/x001/234"]
    addresses += ["/policy", "/keys", "/tlog/N/policy", "/tlog/1/keys"]
    numbers = ["0", "3", "-7", str(2**53), str(2**63 - 1), str(2**63), str(2**64 - 1), str(2**64)]
    targets = {address.replace("N", number) for address in addresses for number in numbers}
    seed("request", [target.encode() for target in sorted(targets)])
    version = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    version["io.modelcontextprotocol/clientCapabilities"] = {}
    old = {"protocolVersion": "2025-11-25", "capabilities": {}}
    call = {"name": "tool", "arguments": {"a": [1, "b"]}}
    calls = [("server/discover", {"_meta": version}), ("tools/list", {"_meta": version})]
    calls += [("tools/call", {"_meta": version, **call}), ("tools/call", call)]
    calls += [("initialize", old), ("ping", {}), ("tools/list", {"cursor": "1"})]
    lines = [{"jsonrpc": "2.0", "id": 1, "method": name, "params": it} for name, it in calls]
    lines += [{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}]
    lines = [json.dumps(line).encode() for line in lines]
    # Files with statements: a time and a statement each, or null for a removed one.
    bundles = [bytes.fromhex(text) for text in ("80", "8182014161", "838201426162821901005801638202f6")]
    seed("mcp", [*lines, b"\n".join(lines), *bundles])


if __name__ == "__main__":
    main()
