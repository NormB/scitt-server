#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Copies the container image to a registry, in two steps, so that a release can
# do everything that may fail before anybody finds the image by its version.
#
#   scripts/publish-image.sh push ARCHIVE REPOSITORY
#       uploads it without a tag, and prints its digest
#   scripts/publish-image.sh tag REPOSITORY DIGEST VERSION
#       gives it the tag VERSION. A tag that has another image is not changed
#
# Needs skopeo. `docker login` or `skopeo login` comes first.
set -euo pipefail

case "${1:-} $#" in
  "push 3")
    archive="$2" repository="$3"
    digest="sha256:$(skopeo inspect --raw "oci-archive:$archive" | sha256sum | cut -d' ' -f1)"
    skopeo copy --quiet --all --preserve-digests "oci-archive:$archive" "docker://$repository@$digest" >&2
    echo "$digest"
    ;;
  "tag 4")
    repository="$2" digest="$3" version="$4"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    if skopeo inspect --raw "docker://$repository:$version" >"$tmp/manifest" 2>"$tmp/error"; then
      theirs="sha256:$(sha256sum <"$tmp/manifest" | cut -d' ' -f1)"
      [ "$theirs" = "$digest" ] || {
        echo "publish-image: $repository:$version is $theirs already, not $digest" >&2
        exit 1
      }
    elif grep -qi 'manifest unknown' "$tmp/error"; then
      skopeo copy --quiet --all --preserve-digests "docker://$repository@$digest" "docker://$repository:$version" >&2
    else
      # A registry that is down says nothing about the tag.
      cat "$tmp/error" >&2
      exit 1
    fi
    ;;
  *) sed -n '7,10s/^# *//p' "$0" >&2; exit 2 ;;
esac
