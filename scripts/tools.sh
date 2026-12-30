#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Installs the pinned tools that CI and the checks use.
#
#   scripts/tools.sh DIR TOOL...
#
# TOOL is one of the names in the table below. Each tool is the binary of its
# project's own GitHub release, for Linux on x86_64 or aarch64, and is
# unpacked only when its SHA-256 is the one written here. The digests are
# those GitHub lists for the release assets. To move to a new version, change
# the version and both digests together.
set -euo pipefail

pin() { # tool -> version, x86_64 digest, aarch64 digest, URL with {V} and {A}
  case "$1" in
    actionlint) echo "1.7.12 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6 rhysd/actionlint/releases/download/v{V}/actionlint_{V}_linux_{G}.tar.gz" ;;
    cargo-deny) echo "0.22.3 f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c 7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d EmbarkStudios/cargo-deny/releases/download/{V}/cargo-deny-{V}-{A}-unknown-linux-musl.tar.gz" ;;
    cargo-fuzz) echo "0.13.2 b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c none rust-fuzz/cargo-fuzz/releases/download/{V}/cargo-fuzz-{V}-{A}-unknown-linux-musl.tar.gz" ;;
    cargo-mutants) echo "27.1.0 dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e none sourcefrog/cargo-mutants/releases/download/v{V}/cargo-mutants-{A}-unknown-linux-gnu.tar.gz" ;;
    cargo-nextest) echo "0.9.154 4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31 991bd6d0abb41769429936b95e3ae3f925e61a6098cc205d73aca3b1bffabe80 nextest-rs/nextest/releases/download/cargo-nextest-{V}/cargo-nextest-{V}-{A}-unknown-linux-gnu.tar.gz" ;;
    gitleaks) echo "8.30.1 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 gitleaks/gitleaks/releases/download/v{V}/gitleaks_{V}_linux_{N}.tar.gz" ;;
    lychee) echo "0.24.2 1f4e0ef7f6554a6ed33dd7ac144fb2e1bbed98598e7af973042fc5cd43951c9a 91a7bd65685da41b90ccb9bc867a3d649a7818042dae04ff405e55a25bddee4c lycheeverse/lychee/releases/download/lychee-v{V}/lychee-{A}-unknown-linux-gnu.tar.gz" ;;
    typos) echo "1.53.0 e9f7ad767336661a22b4977e929bdb8fef3d3d1ddb630e0cace651058e762681 836dc050ba38f728ec8ed35ecb6d47d2959a8a6a9f22003c2dac0e08e605f7e6 crate-ci/typos/releases/download/v{V}/typos-v{V}-{A}-unknown-linux-musl.tar.gz" ;;
    zizmor) echo "1.33.1 3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43 aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35 zizmorcore/zizmor/releases/download/v{V}/zizmor-{A}-unknown-linux-gnu.tar.gz" ;;
    zola) echo "0.23.6 8f5132b3522412d04e395e0b25f6d68613ad272a873e54a2b3ebf664873024a4 266448fffbf7c7004ca399d0e76dd699541771096d8a42aede98cebe2a029d02 getzola/zola/releases/download/v{V}/zola-v{V}-{A}-unknown-linux-gnu.tar.gz" ;;
    *) echo "tools.sh: no pin for '$1'" >&2; return 1 ;;
  esac
}

[ $# -ge 2 ] || { echo "usage: scripts/tools.sh DIR TOOL..." >&2; exit 2; }
dir="$1"
shift
mkdir -p "$dir"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

arch="$(uname -m)"
for tool in "$@"; do
  line="$(pin "$tool")"
  read -r version sum_x86 sum_arm path <<<"$line"
  case "$arch" in
    x86_64) sum="$sum_x86" goarch=amd64 nodearch=x64 ;;
    aarch64) sum="$sum_arm" goarch=arm64 nodearch=arm64 ;;
    *) echo "tools.sh: no pinned tools for $arch" >&2; exit 1 ;;
  esac
  [ "$sum" != none ] || { echo "tools.sh: $tool has no release binary for $arch; use cargo install $tool@$version" >&2; exit 1; }
  path="${path//"{V}"/$version}"
  path="${path//"{A}"/$arch}"
  path="${path//"{G}"/$goarch}"
  path="${path//"{N}"/$nodearch}"
  # Up to five more tries, so that a short outage does not fail a job.
  curl --fail --silent --show-error --location --proto '=https' \
    --retry 5 --retry-delay 5 --retry-all-errors --connect-timeout 20 \
    --output "$tmp/archive" "https://github.com/$path"
  echo "$sum  $tmp/archive" | sha256sum --check --quiet
  rm -rf "$tmp/unpacked"
  mkdir "$tmp/unpacked"
  tar -xzf "$tmp/archive" -C "$tmp/unpacked"
  found="$(find "$tmp/unpacked" -type f -name "$tool" -print -quit)"
  [ -n "$found" ] || { echo "tools.sh: the $tool archive holds no file $tool" >&2; exit 1; }
  install -m 0755 "$found" "$dir/$tool"
  echo "tools.sh: $tool $version in $dir"
done
