#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# The checks of the library built on OpenSSL instead of AWS-LC: clippy and the
# same tests with the same expected results.
#
# Needs OpenSSL 3.5 or later with its headers: libssl-dev of Debian 13, or
# another one that OPENSSL_DIR names.
set -euo pipefail
cd "$(dirname "$0")/.."

"${OPENSSL_DIR:+$OPENSSL_DIR/bin/}openssl" version
features=(-p scitt --no-default-features --features "openssl signer" --locked)
cargo clippy "${features[@]}" --all-targets -- -D warnings
cargo test "${features[@]}" --no-fail-fast

# It builds with the oldest Rust its manifest names too.
oldest="$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' crates/scitt/Cargo.toml)"
rustup toolchain install "$oldest" --profile minimal --no-self-update
cargo "+$oldest" check "${features[@]}"
echo "check-openssl: ok"
