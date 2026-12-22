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


def main():
    refusals = load("refusals.json")
    statements = refusals["statements_accept"] + refusals["statements"]
    seed("statement", [
        *cases(load("statement.json"), "statement"),
        *cases(load("rsa.json"), "statement"),
        *(bytes.fromhex(case["statement"]) for case in statements),
    ])
    seed("receipt", [
        *cases(load("receipt.json"), "receipt"),
        *(bytes.fromhex(case["receipt"]) for case in refusals["receipts"]),
    ])
    keys = load("keys.json")
    keys = keys["keys"] + keys["rsa_keys"] + keys["reject"]
    seed("public_key", [bytes.fromhex(key["cose_key"]) for key in keys])
    file = load("checkpoint.json")
    texts = [case["note"] for part in ("accept", "reject") for case in file[part]]
    texts += [file["log_vkey"], *file["witness_vkeys"], file["policy_2_of_3"]]
    texts += [file["tlog_proof"]["text"], "7\n"]
    seed("checkpoint", [text.encode() for text in texts])
    file = load("tree.json")
    proofs = [proof(case["index"], case["size"], case["path"]) for case in file["inclusion"]]
    proofs += [proof(case["first"], case["second"], case["path"]) for case in file["consistency"]]
    seed("tree_proofs", proofs)


if __name__ == "__main__":
    main()
