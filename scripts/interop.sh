#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Fetches the test vectors of other projects, each at a fixed commit with a
# digest, and runs the library against them. It also starts `scitt-client mcp` from
# the official MCP library for Rust.
#
#   scripts/interop.sh           the library on AWS-LC
#   scripts/interop.sh openssl   the library on OpenSSL 3.5 or later
set -euo pipefail
cd "$(dirname "$0")/.."

features=(--no-default-features --features "${1:-aws-lc}")
# The program that tests/mcp.rs starts.
cargo build -p scitt-client --no-default-features --features "${1:-aws-lc} mcp" --locked
target="$(cargo metadata --format-version 1 --no-deps --locked |
  python3 -Ic 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
export SCITT_CLIENT="$target/debug/scitt-client"
python3 -I interop/fetch.py
cargo fmt --manifest-path interop/Cargo.toml --check
cargo clippy --manifest-path interop/Cargo.toml --all-targets "${features[@]}" --locked -- -D warnings
cargo test --manifest-path interop/Cargo.toml "${features[@]}" --locked
echo "interop: ok"
