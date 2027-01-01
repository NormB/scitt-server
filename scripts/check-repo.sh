#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# The checks of everything that is not Rust code: refused text and license
# headers, the scripts' own tests, spelling, links inside the repository, the
# shell scripts and the workflows. CI and the commit hook run it.
#
#   scripts/check-repo.sh              needs every tool (scripts/tools.sh) and
#                                      the packages of scripts/requirements.txt
#   scripts/check-repo.sh --if-installed
#                                      leaves out a check whose tool is not on
#                                      the PATH, and says so
set -euo pipefail
cd "$(dirname "$0")/.."

optional=no
case "${1:-}" in
  "") ;;
  --if-installed) optional=yes ;;
  *) echo "usage: scripts/check-repo.sh [--if-installed]" >&2; exit 2 ;;
esac

# Runs a command as the check NAME, and says so when it fails: some tools
# say little themselves.
check() { # name, then the command
  local name="$1"
  shift
  "$@" || {
    echo "check-repo: FAILED: $name ($*)" >&2
    exit 1
  }
}

# The same for a command whose first word is one of the pinned tools.
tool() { # name, then the command
  if [ "$optional" = yes ] && ! command -v "$2" >/dev/null; then
    echo "check-repo: $2 is not installed; only CI checks: $1"
    return
  fi
  check "$@"
}

vectors() {
  local written
  written="$(mktemp -d)" &&
    cp -r docs/vectors/. "$written" &&
    python3 -I "$written/generate.py" &&
    diff -r docs/vectors "$written" &&
    rm -r "$written"
}

check "refused text and license headers" python3 -I scripts/scan_forbidden.py tree
check "tests of the text scan and the sign-off check" python3 -I scripts/test_scripts.py --quiet
check "tests of the website builder" python3 -I scripts/test_website.py --quiet
check "tests of the runner of the pages' commands" python3 -I scripts/test_try_it.py --quiet
check "tests of the release script" python3 -I scripts/test_release.py --quiet
check "tests of the build of the programs" python3 -I scripts/test_programs.py --quiet
check "tests of the check of the lock files" python3 -I scripts/test_locks.py --quiet
check "tests of the changelog check" python3 -I scripts/test_changelog.py --quiet
check "form of the changelog" python3 -I scripts/check_changelog.py
check "steps of the workflows and scripts/before-pr.sh" python3 -I scripts/test_before_pr.py --quiet
check "tests of the search for duplicates" python3 -I scripts/test_duplicates.py --quiet
check "functions that are there twice" python3 -I scripts/check_duplicates.py
# The history of the commit that is checked out, and no other branch: what
# somebody else pushed must not fail this change.
tool "secrets in the history" gitleaks git --no-banner --redact --verbose --log-level warn --log-opts=HEAD
tool "spelling" typos
# Files and headings inside the repository. Links to other sites are checked
# by .github/workflows/links.yml, so that no other site can fail a change.
tool "links inside the repository" lychee --offline --include-fragments --no-progress --quiet '*.md' 'docs/**/*.md'
mapfile -t shell < <(git ls-files '*.sh' '.githooks/*')
tool "shell scripts" shellcheck "${shell[@]}"
tool "syntax of the workflows" actionlint
tool "security of the workflows" zizmor --offline --quiet .github
if [ "$optional" = yes ] && ! python3 -I -c 'import cryptography' 2>/dev/null; then
  echo "check-repo: Python's cryptography is not installed; only CI checks: test vectors"
else
  check "test vectors are what docs/vectors/generate.py writes" vectors
fi
echo "check-repo: ok"
