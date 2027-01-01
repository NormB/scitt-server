#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Whether every Cargo.lock of the repository fits the Cargo.toml beside it. fuzz/ and
# interop/ have their own, which name the crates of the workspace with their versions.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

mapfile -t locks < <(git ls-files 'Cargo.lock' '*/Cargo.lock')
[ "${#locks[@]}" -gt 0 ] || { echo "check-locks: there is no Cargo.lock" >&2; exit 1; }
failed=no
for lock in "${locks[@]}"; do
  cargo metadata --format-version 1 --locked --manifest-path "${lock%lock}toml" > /dev/null || {
    echo "check-locks: $lock does not fit: run cargo metadata --manifest-path ${lock%lock}toml" >&2
    failed=yes
  }
done
[ "$failed" = no ] || exit 1
echo "check-locks: ok"
