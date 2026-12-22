#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# The checks of `scitt` and `scitt-client` built on OpenSSL instead of AWS-LC:
# clippy and the same tests with the same expected results.
#
# Needs OpenSSL 3.5 or later with its headers: libssl-dev of Debian 13, or
# another one that OPENSSL_DIR names.
set -euo pipefail
cd "$(dirname "$0")/.."

"${OPENSSL_DIR:+$OPENSSL_DIR/bin/}openssl" version
# Leaves the test with scitt-server out of scitt-client: that has AWS-LC.
export RUSTFLAGS="${RUSTFLAGS:-} --cfg scitt_openssl"
library=(-p scitt --no-default-features --features "openssl signer" --locked)
client=(-p scitt-client --no-default-features --features "openssl cli" --locked)
cargo clippy "${library[@]}" --all-targets -- -D warnings
cargo test "${library[@]}" --no-fail-fast
cargo clippy "${client[@]}" --all-targets -- -D warnings
cargo test "${client[@]}" --no-fail-fast

# The program has no second cryptographic library in it.
if cargo tree "${client[@]}" --edges normal --prefix none | grep '^aws-lc'; then
  echo "check-openssl: scitt-client on OpenSSL also has AWS-LC" >&2
  exit 1
fi

# They build with the oldest Rust their manifests name too.
oldest="$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' crates/scitt/Cargo.toml crates/scitt-client/Cargo.toml | sort -u)"
[ "$(wc -w <<<"$oldest")" = 1 ] || { echo "check-openssl: the two crates name different Rust versions" >&2; exit 1; }
rustup toolchain install "$oldest" --profile minimal --no-self-update
cargo "+$oldest" check "${library[@]}"
cargo "+$oldest" check "${client[@]}"
echo "check-openssl: ok"
