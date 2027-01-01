#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# The checks of the crates built on OpenSSL instead of AWS-LC: clippy and the
# same tests with the same expected results. And whether OpenSSL still makes the
# certificates of docs/vectors.
#
# Needs OpenSSL 3.5 or later with its headers: libssl-dev of Debian 13, or
# another one that OPENSSL_DIR names.
set -euo pipefail
cd "$(dirname "$0")/.."

openssl="${OPENSSL_DIR:+$OPENSSL_DIR/bin/}openssl"
"$openssl" version
# The vectors that OpenSSL makes are those that the tests read.
# Without git, which does not trust the directory in the container of CI.
before="$(sha256sum docs/vectors/certificates.json)"
python3 -I docs/vectors/certificates.py
[ "$(sha256sum docs/vectors/certificates.json)" = "$before" ] || {
  echo "check-openssl: docs/vectors/certificates.json is not what certificates.py writes" >&2
  exit 1
}
# Gives the tests of scitt-client a scitt-server on OpenSSL.
export RUSTFLAGS="${RUSTFLAGS:-} --cfg scitt_openssl"
library=(-p scitt --no-default-features --features "openssl ccf list signer" --locked)
client=(-p scitt-client --no-default-features --features "openssl mcp" --locked)
server=(-p scitt-server --no-default-features --features openssl --locked)
cargo clippy "${library[@]}" --all-targets -- -D warnings
cargo test "${library[@]}" --no-fail-fast
cargo clippy "${client[@]}" --all-targets -- -D warnings
# That test needs xxd and jq, which the container of CI does not have, and no OpenSSL:
# scripts/check-rust.sh runs it.
cargo test "${client[@]}" --no-fail-fast -- --skip a_proof_is_checked_by_hand
cargo clippy "${server[@]}" --all-targets -- -D warnings
cargo test "${server[@]}" --no-fail-fast

# Another implementation takes the certificates of `cert create`, the classical one
# and that with ML-DSA, with its strict checks: for the right names, only with
# ca.pem, and not as an authority.
place="$(mktemp -d)"
trap 'rm -rf "$place"' EXIT
cargo run "${server[@]}" -- cert create --name localhost --name log.example --dir "$place/tls"
verify=("$openssl" verify -x509_strict -purpose sslserver -no-CApath -no-CAstore)
for file in cert.pem ml-dsa-cert.pem; do
  "${verify[@]}" -CAfile "$place/tls/ca.pem" -verify_hostname log.example "$place/tls/$file"
  "${verify[@]}" -CAfile "$place/tls/ca.pem" -verify_ip 127.0.0.1 "$place/tls/$file"
  if "${verify[@]}" -CAfile "$place/tls/ca.pem" -verify_hostname other.example "$place/tls/$file"; then
    echo "check-openssl: the certificate is good for another name" >&2
    exit 1
  fi
  if "${verify[@]}" -CAfile "$place/tls/$file" -verify_hostname log.example "$place/tls/$file"; then
    echo "check-openssl: the certificate vouches for itself" >&2
    exit 1
  fi
done

# A build has exactly one cryptographic library: with none or with both it stops
# and says why. Each alone is built above and by scripts/check-rust.sh.
refused() { # what the compiler has to say, then the features
  local text="$1" output
  shift
  if output="$(cargo check -p scitt --no-default-features "$@" --locked 2>&1)"; then
    echo "check-openssl: scitt builds, but should not: $*" >&2
    exit 1
  fi
  grep -qF "$text" <<<"$output" || {
    printf '%s\ncheck-openssl: no "%s" above\n' "$output" "$text" >&2
    exit 1
  }
}
refused "scitt needs a cryptographic library"
refused "scitt uses one cryptographic library" --features "aws-lc openssl"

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
