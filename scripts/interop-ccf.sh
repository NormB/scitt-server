#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Builds Microsoft's scitt-ccf-ledger at a fixed commit, starts it on this
# machine without its special hardware ("virtual" mode), and registers
# statements with it.
#
# Needs an x86-64 processor, Docker, Python 3 with venv, and OpenSSL. All of it
# takes about ten minutes on a runner of GitHub, most of it the build.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=5eb9008d7e1e73cd16bfcbea6dcd682d245e0431
port="${CCF_PORT:-8000}"
work="$(mktemp -d)"
export CONTAINER_NAME="scitt-interop-$$" DOCKER_TAG=scitt-interop CCF_PORT="$port"

stop() {
  # Its script removes the container and the volume when the service ends.
  docker stop "$CONTAINER_NAME" > /dev/null 2>&1 || true
  wait || true
  rm -rf "$work"
}
trap stop EXIT

git init --quiet "$work/service"
git -C "$work/service" fetch --quiet --depth 1 https://github.com/microsoft/scitt-ccf-ledger "$commit"
git -C "$work/service" checkout --quiet FETCH_HEAD
(cd "$work/service" && ./docker/build.sh)
(cd "$work/service" && ./docker/run-dev.sh) > "$work/log" 2>&1 &
for _ in $(seq 180); do
  grep -q '^SCITT is running' "$work/log" && break
  kill -0 $! 2> /dev/null || break
  sleep 1
done
grep -q '^SCITT is running' "$work/log" || {
  echo "interop-ccf: the service did not start" >&2
  cat "$work/log" >&2
  exit 1
}

# An issuer as the service wants it: a certificate, issued by another one.
files="$work/files"
mkdir "$files"
for name in root issuer; do
  openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$files/$name.pem"
done
openssl req -x509 -new -key "$files/root.pem" -subj "/CN=scitt-interop-root" -days 2 \
  -addext "keyUsage=critical,keyCertSign" -out "$files/root.crt"
openssl req -new -key "$files/issuer.pem" -subj "/CN=scitt-interop" -out "$files/issuer.csr"
openssl x509 -req -in "$files/issuer.csr" -CA "$files/root.crt" -CAkey "$files/root.pem" -days 2 \
  -extfile <(printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
    "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid") -out "$files/issuer.crt"
for name in root issuer; do
  openssl x509 -in "$files/$name.crt" -outform DER -out "$files/$name.der"
done

SCITT_CCF_URL="https://localhost:$port" SCITT_CCF_FILES="$files" \
  cargo test --manifest-path interop/Cargo.toml --locked --test ccf_ledger -- --ignored || {
  tail -n 50 "$work/log" >&2
  exit 1
}
echo "interop-ccf: ok"
