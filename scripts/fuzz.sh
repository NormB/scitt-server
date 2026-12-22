#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Runs every fuzz target of fuzz/ for a while, one after another.
#
#   scripts/fuzz.sh [SECONDS]     seconds for each target, 60 by default
#   scripts/fuzz.sh toolchain     prints the nightly Rust it uses
#
# Needs cargo-fuzz and that toolchain. A target that fails does not stop the
# others; the input that made it fail is in fuzz/artifacts/<target>/, and
# `cargo +<toolchain> fuzz run <target> <file>` runs it again.
set -euo pipefail
cd "$(dirname "$0")/.."

# The address sanitizer needs a nightly compiler. It is pinned here only.
toolchain=nightly-2026-10-24
seconds="${1:-60}"
case "$seconds" in
  toolchain) echo "$toolchain"; exit 0 ;;
  '' | *[!0-9]*) echo "usage: scripts/fuzz.sh [SECONDS | toolchain]" >&2; exit 2 ;;
esac

# Named, because the released cargo-fuzz binary would build for musl, which
# has no address sanitizer.
host="$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')"
# Assigned on its own, so that a failure to list ends the script.
targets="$(cargo "+$toolchain" fuzz list)"
[ -n "$targets" ] || { echo "fuzz: there is no target" >&2; exit 1; }
# The test vectors are the first inputs.
python3 -I fuzz/seed.py
failed=()
for target in $targets; do
  echo "fuzz: $target, $seconds s"
  cargo "+$toolchain" fuzz run --target "$host" "$target" -- \
    "-max_total_time=$seconds" -max_len=8192 -print_final_stats=1 || failed+=("$target")
done
[ "${#failed[@]}" = 0 ] || { echo "fuzz: FAILED: ${failed[*]}" >&2; exit 1; }
echo "fuzz: ok"
