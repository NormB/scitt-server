#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Runs here what GitHub runs for a pull request, with the same versions of the tools,
# so that a push only confirms it. It checks the commit that is checked out
# against origin/main, and takes the parts that the change can break.
#
#   scripts/before-pr.sh           exits 0 when all passed, or 1 with what failed
#   scripts/before-pr.sh --push    then pushes the branch to origin, and leaves the
#                                  record "before-pr" on the commit
#
# GitHub runs its checks all the same. The record is there to compare the two.
# scripts/test_before_pr.py fails when a workflow gets a step that is not here, and
# says there why a step is only on GitHub: another processor, or a machine that is
# thrown away.
#
# It needs git, rustup, a C compiler with cmake, Python 3.12 with venv, Docker and
# osv-scanner. It gets the pinned tools itself, but on aarch64 not cargo-mutants and
# cargo-fuzz (scripts/tools.sh has them for x86_64 alone).
set -euo pipefail
cd "$(dirname "$0")/.."

case "$#:${1:-}" in
  0:) push=no ;;
  1:--push) push=yes ;;
  *) echo "usage: scripts/before-pr.sh [--push]" >&2; exit 2 ;;
esac
branch="$(git symbolic-ref --quiet --short HEAD || true)"
if [ "$push" = yes ] && { [ -z "$branch" ] || [ "$branch" = main ]; }; then
  echo "before-pr: --push needs a branch, and not main" >&2
  exit 2
fi
[ -z "$(git status --porcelain)" ] || { echo "before-pr: commit your changes first: it checks a commit" >&2; exit 2; }
git fetch --quiet origin main
if ! git merge-base --is-ancestor origin/main HEAD; then
  echo "before-pr: origin/main has commits that this branch lacks: rebase first" >&2
  exit 2
fi
changed="$(git diff --name-only origin/main HEAD)"
[ -n "$changed" ] || { echo "before-pr: no change against origin/main" >&2; exit 2; }

commit="$(git rev-parse HEAD)"

# The versions that GitHub uses. They are fetched again when their list changes.
tools="$PWD/target/tools"
if ! cat scripts/tools.sh scripts/requirements.txt | cmp -s - "$tools/list"; then
  scripts/tools.sh "$tools" actionlint cargo-deny cargo-nextest gitleaks lychee typos zizmor zola
  python3 -m venv --clear "$tools/python"
  "$tools/python/bin/pip" install --quiet --require-hashes --only-binary :all: -r scripts/requirements.txt
  cat scripts/tools.sh scripts/requirements.txt > "$tools/list"
fi
export PATH="$tools:$tools/python/bin:$PATH"
# The tests write each change of a log through to the disk. In memory they do not wait
# for a busy one, which would end the longest of them after three minutes.
TMPDIR="$(mktemp -d -p /dev/shm before-pr.XXXXXX)"
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT

failed=()
part() { # name, then the command; all parts run, so that one round shows all
  local name="$1" start="$SECONDS" result=ok
  shift
  echo "== $name"
  "$@" || { result=FAILED; failed+=("$name"); }
  echo "== $name: $result, $((SECONDS - start)) s"
}
touches() { grep -qE "$1" <<<"$changed"; }
# Runs a script in the container that ci.yml names, which has a newer OpenSSL, on the
# processors that this script may use.
with_openssl() {
  local image
  image="$(sed -n 's/^    container: //p' .github/workflows/ci.yml)"
  mkdir -p target/openssl
  docker run --rm --user "$(id -u):$(id -g)" --cpuset-cpus "$(taskset -cp $$ | sed 's/.*: //')" \
    --env HOME=/tmp --env CARGO_TERM_COLOR=never --env CARGO_TARGET_DIR=/work/target/openssl \
    --volume "$PWD:/work" --workdir /work "$image" \
    bash -c 'rustup toolchain install && "$@"' bash "$@"
}
programs() {
  python3 -I scripts/programs.py build scitt-server &&
    python3 -I scripts/programs.py build scitt-client &&
    scripts/try-programs.sh archives
}
website() {
  python3 -I scripts/website.py build website/public && python3 -I scripts/website.py published
}

part "repository" scripts/check-repo.sh
part "commit messages" python3 -I scripts/scan_forbidden.py commits origin/main..HEAD
part "known vulnerabilities" osv-scanner scan source --recursive ./
part "website" website
part "rust" scripts/check-rust.sh
part "openssl" with_openssl scripts/check-openssl.sh
part "mutants" scripts/mutants.sh origin/main
if touches '^crates/scitt(-client)?/|^interop/|^scripts/interop\.sh$|^rust-toolchain\.toml$|^\.github/workflows/interop\.yml$'; then
  part "interop" scripts/interop.sh
  part "interop (openssl)" with_openssl scripts/interop.sh openssl
fi
if touches '^(crates|packaging)/|^Cargo\.(toml|lock)$|^rust-toolchain\.toml$|^scripts/(programs\.py|(publish-image|try-programs)\.sh)$|^\.github/workflows/programs\.yml$'; then
  part "programs" programs
fi
if touches '^website/(content|data)/|^scripts/try_it\.py$|^\.github/workflows/docs\.yml$'; then
  part "commands of the docs" python3 -I scripts/try_it.py
fi
if touches '^release-log/|^\.github/workflows/release-log\.yml$'; then
  part "release log" python3 -I release-log/test_release_log.py
fi
if touches '^fuzz/|^crates/scitt(-client)?/src/|^scripts/fuzz\.sh$|^\.github/workflows/fuzz\.yml$'; then
  part "fuzz" scripts/fuzz.sh 30
fi

if [ "$(git rev-parse HEAD)" != "$commit" ] || [ -n "$(git status --porcelain)" ]; then
  failed+=("the tree changed while it was checked")
fi
if [ "${#failed[@]}" -gt 0 ]; then
  printf 'before-pr: FAILED: %s\n' "${failed[@]}" >&2
  exit 1
fi
echo "before-pr: ok: $commit, $SECONDS s"
if [ "$push" = yes ]; then
  git push --force-with-lease --set-upstream origin "$commit:refs/heads/$branch"
  gh api --silent "repos/{owner}/{repo}/statuses/$commit" -f state=success -f context=before-pr \
    -f description="Passed on $(uname -sm)"
  echo "before-pr: pushed $branch and left the record"
fi
