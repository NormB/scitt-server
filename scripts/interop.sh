#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Fetches the test vectors of other projects, each at a fixed commit with a
# digest, and runs the library against them.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -I interop/fetch.py
cargo fmt --manifest-path interop/Cargo.toml --check
cargo clippy --manifest-path interop/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path interop/Cargo.toml --locked
echo "interop: ok"
