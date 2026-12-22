#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# The checks of the crates built on OpenSSL instead of AWS-LC: clippy and the
# same tests with the same expected results.
#
# Needs OpenSSL 3.5 or later with its headers: libssl-dev of Debian 13, or
# another one that OPENSSL_DIR names.
set -euo pipefail
cd "$(dirname "$0")/.."

"${OPENSSL_DIR:+$OPENSSL_DIR/bin/}openssl" version
# Gives the tests of scitt-client a scitt-server on OpenSSL.
export RUSTFLAGS="${RUSTFLAGS:-} --cfg scitt_openssl"
library=(-p scitt --no-default-features --features "openssl experimental-ccf signer" --locked)
client=(-p scitt-client --no-default-features --features "openssl cli" --locked)
server=(-p scitt-server --no-default-features --features openssl --locked)
cargo clippy "${library[@]}" --all-targets -- -D warnings
cargo test "${library[@]}" --no-fail-fast
cargo clippy "${client[@]}" --all-targets -- -D warnings
cargo test "${client[@]}" --no-fail-fast
cargo clippy "${server[@]}" --all-targets -- -D warnings
cargo test "${server[@]}" --no-fail-fast

# The programs have no second cryptographic library in them.
for program in client server; do
  declare -n options="$program"
  if cargo tree "${options[@]}" --edges normal --prefix none | grep '^aws-lc'; then
    echo "check-openssl: scitt-$program on OpenSSL also has AWS-LC" >&2
    exit 1
  fi
done

# The library and the client build with the oldest Rust their manifests name
# too. That of the server is the one that is used above.
oldest="$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' crates/scitt/Cargo.toml crates/scitt-client/Cargo.toml | sort -u)"
[ "$(wc -w <<<"$oldest")" = 1 ] || { echo "check-openssl: the two crates name different Rust versions" >&2; exit 1; }
rustup toolchain install "$oldest" --profile minimal --no-self-update
cargo "+$oldest" check "${library[@]}"
cargo "+$oldest" check "${client[@]}"
echo "check-openssl: ok"
