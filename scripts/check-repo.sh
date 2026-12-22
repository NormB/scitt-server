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

with() { # tool, then the command that needs it
  local tool="$1"
  shift
  if [ "$optional" = yes ] && ! command -v "$tool" >/dev/null; then
    echo "check-repo: $tool is not installed; only CI runs this check"
    return
  fi
  "$@"
}

python3 -I scripts/scan_forbidden.py tree
python3 -I scripts/test_scripts.py --quiet
python3 -I scripts/test_website.py --quiet
python3 -I scripts/test_release.py --quiet
with gitleaks gitleaks git --no-banner --redact --log-level error
with typos typos
# Files and headings inside the repository. Links to other sites are checked
# by .github/workflows/links.yml, so that no other site can fail a change.
with lychee lychee --offline --include-fragments --no-progress --quiet '*.md' 'docs/**/*.md'
mapfile -t shell < <(git ls-files '*.sh' '.githooks/*')
with shellcheck shellcheck "${shell[@]}"
with actionlint actionlint
with zizmor zizmor --offline --quiet .github
# The test vectors are what their generator writes from the specification.
if [ "$optional" = yes ] && ! python3 -I -c 'import cryptography' 2>/dev/null; then
  echo "check-repo: Python's cryptography is not installed; only CI checks the vectors"
else
  written="$(mktemp -d)"
  trap 'rm -rf "$written"' EXIT
  cp -r docs/vectors/. "$written"
  python3 -I "$written/generate.py"
  diff -r docs/vectors "$written"
fi
echo "check-repo: ok"
