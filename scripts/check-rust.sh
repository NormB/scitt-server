#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# The checks of the Rust code.
#
#   scripts/check-rust.sh lint     format and clippy
#   scripts/check-rust.sh          everything CI runs: lint, documentation,
#                                  tests, the oldest supported Rust, and
#                                  cargo-deny
#
# Needs cargo-nextest and cargo-deny (scripts/tools.sh) for the second form.
set -euo pipefail
cd "$(dirname "$0")/.."

# All optional features but `openssl`: it takes the place of the default
# feature `aws-lc`, and scripts/check-openssl.sh checks it. A new feature has
# to be added here, or nothing tests it.
features=(--features "scitt/ccf scitt/list scitt/signer")

scripts/check-locks.sh
cargo fmt --all --check
rustfmt --edition 2024 --check packaging/health.rs
cargo clippy --workspace --all-targets "${features[@]}" --locked -- -D warnings
# The libraries as most programs build them, without their optional features.
cargo clippy -p scitt --lib --locked -- -D warnings
cargo clippy -p scitt-client --lib --no-default-features --features aws-lc --locked -- -D warnings
cargo clippy -p scitt-client --all-targets --no-default-features --features "aws-lc cli" --locked -- -D warnings
# The fuzz package is a workspace of its own. So is interop/, which
# scripts/interop.sh checks.
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
case "${1:-}" in
  lint) exit 0 ;;
  "") ;;
  *) echo "usage: scripts/check-rust.sh [lint]" >&2; exit 2 ;;
esac

RUSTDOCFLAGS="-D warnings" cargo doc --workspace "${features[@]}" --no-deps --locked
cargo nextest run --workspace "${features[@]}" --locked --no-fail-fast
# cargo-nextest runs no documentation tests.
cargo test --workspace "${features[@]}" --locked --doc

# On OpenSSL before 3.5, such as that of Ubuntu 24.04, the library refuses all
# keys and says why. scripts/check-openssl.sh has the tests for newer ones.
if pkg-config --exists 'libcrypto >= 3.0' && pkg-config --exists 'libcrypto < 3.5'; then
  cargo test -p scitt --no-default-features --features openssl --locked --test openssl
else
  echo "check-rust: no OpenSSL 3.0 to 3.4 here, its refusal is not tested"
fi

# Each crate builds with the Rust its manifest names, and with nothing newer
# than it by accident.
for manifest in crates/*/Cargo.toml; do
  oldest="$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' "$manifest")"
  [ -n "$oldest" ] || { echo "check-rust: $manifest names no rust-version" >&2; exit 1; }
  rustup toolchain install "$oldest" --profile minimal --no-self-update
  cargo "+$oldest" check -p "$(basename "$(dirname "$manifest")")" "${features[@]}" --locked
done

# With --locked, or it writes a Cargo.lock that does not fit anew.
cargo-deny --locked --all-features check
for package in fuzz interop; do
  cargo-deny --locked --manifest-path "$package/Cargo.toml" --config deny.toml check
done
echo "check-rust: ok"
