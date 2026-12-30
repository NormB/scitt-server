#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Mutation testing of what a change touches, with cargo-mutants: it changes the
# new and changed lines one place at a time (a `<` for a `<=`, a body for `true`)
# and runs the package's tests on each. A change that no test notices is a missed
# mutant, and fails.
#
#   scripts/mutants.sh BASE    the lines that differ between the commit BASE and
#                              the working tree
#
# With more than MUTANTS_LIMIT mutants (100) it tests an even sample of about that
# many, and says so. A mutant that cannot matter goes into .cargo/mutants.toml, with
# the reason. The results stay in target/mutants/mutants.out.
#
# Needs cargo-mutants and cargo-nextest (scripts/tools.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# = 1 ] || { echo "usage: scripts/mutants.sh BASE" >&2; exit 2; }
limit="${MUTANTS_LIMIT:-100}"
# With one target directory for all, the copies of the tree would share programs.
unset CARGO_TARGET_DIR

mkdir -p target/mutants
diff=target/mutants/change.diff
git diff --no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ --merge-base "$1" -- 'crates/*/src/*.rs' > "$diff"
if [ ! -s "$diff" ]; then
  echo "mutants: the change touches no source of a crate"
  exit 0
fi
count="$(cargo mutants --list --in-diff "$diff" | wc -l)"
if [ "$count" = 0 ]; then
  echo "mutants: nothing to change in the lines of this change"
  exit 0
fi
sample=()
if [ "$count" -gt "$limit" ]; then
  parts=$(((count + limit - 1) / limit))
  sample=(--sharding round-robin --shard "0/$parts")
  echo "mutants: $count mutants, more than $limit: only one in $parts is tested"
fi
status=0
cargo mutants --in-diff "$diff" --no-shuffle --output target/mutants --jobs "${MUTANTS_JOBS:-2}" "${sample[@]}" || status=$?
case "$status" in
  # 3: the tests of a mutant did not end, which somebody would notice.
  0 | 3) echo "mutants: ok" ;;
  2)
    echo "mutants: FAILED: no test notices these changes to the code:" >&2
    sed 's/^/  /' target/mutants/mutants.out/missed.txt >&2
    exit 1
    ;;
  *) echo "mutants: FAILED: cargo mutants could not measure (exit $status)" >&2; exit 1 ;;
esac
