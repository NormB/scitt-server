# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""What the release workflow has to decide (RELEASING.md).

  release.py check TAG              TAG is <crate>-v<version>: that crate is in
                                    the workspace at that version, may be
                                    published, and CHANGELOG.md has a section
                                    for it. Prints crate= and version= lines
  release.py notes TAG              prints that section
  release.py kind TAG               prints the option of `gh release create` that says
                                    what kind of release it is
  release.py published CRATE VERSION
                                    prints the SHA-256 crates.io holds for that
                                    version, or nothing when it has no such
                                    version

Exits 0, or 1 with the reason.
"""

import json
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
TAG = re.compile(r"(?P<crate>[a-z][a-z0-9-]*?)-v(?P<version>\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)")


class Refused(Exception):
    """The release cannot go on."""


def parse(tag):
    m = TAG.fullmatch(tag)
    if not m:
        raise Refused(f"the tag {tag!r} is not <crate>-v<version>")
    return m["crate"], m["version"]


def check_version(packages, crate, version):
    """`packages`: the list `cargo metadata` gives."""
    found = [p for p in packages if p["name"] == crate]
    if not found:
        raise Refused(f"the workspace has no crate {crate}")
    if found[0]["version"] != version:
        raise Refused(f"{crate} is at version {found[0]['version']}, not {version}")
    if found[0]["publish"] == []:
        raise Refused(f"{crate} is marked as not to be published")


def notes(changelog, crate, version):
    """The text under the heading `## [<crate> <version>] - <date>`."""
    heading = re.compile(rf"^## \[{re.escape(crate)} {re.escape(version)}\] - \d{{4}}-\d\d-\d\d$", re.M)
    m = heading.search(changelog)
    if not m:
        raise Refused(f"CHANGELOG.md has no section '## [{crate} {version}] - <date>'")
    # The section ends at the next one, or where the link targets begin.
    text = re.split(r"^(?:## |\[[^\]]+\]: )", changelog[m.end():], maxsplit=1, flags=re.M)[0].strip()
    if not text:
        raise Refused(f"the section of {crate} {version} in CHANGELOG.md is empty")
    return text


def kind(crate, version):
    """GitHub shows one release of the repository as the latest. Without an option that is
    the newest one, whatever crate it is of: here it is always one of the server."""
    if "-" in version:
        return "--prerelease"
    return "--latest=true" if crate == "scitt-server" else "--latest=false"


def checksum(index, version):
    """The SHA-256 of `version` in an index file of crates.io, which holds
    one JSON object a line; None when it is not there."""
    for line in index.splitlines():
        entry = json.loads(line)
        if entry["vers"] == version:
            return entry["cksum"]
    return None


def fetch_index(crate):
    # Names of four characters or more: the first two, the next two, the name.
    url = f"https://index.crates.io/{crate[:2]}/{crate[2:4]}/{crate}"
    try:
        with urllib.request.urlopen(url, timeout=30) as answer:
            return answer.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        # The index has no file for a crate that was never published.
        if error.code in (404, 410):
            return ""
        raise


def main(argv):
    try:
        match argv:
            case ["check", tag]:
                crate, version = parse(tag)
                command = ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]
                metadata = subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout
                check_version(json.loads(metadata)["packages"], crate, version)
                notes((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), crate, version)
                print(f"crate={crate}\nversion={version}")
            case ["notes", tag]:
                print(notes((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), *parse(tag)))
            case ["kind", tag]:
                print(kind(*parse(tag)))
            case ["published", crate, version]:
                print(checksum(fetch_index(crate), version) or "")
            case _:
                raise Refused("usage: release.py check TAG | notes TAG | kind TAG | published CRATE VERSION")
    except (Refused, OSError, subprocess.CalledProcessError) as error:
        print(f"release: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
