# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Checks the Developer Certificate of Origin sign-off of commits.

  check_dco.py api OWNER FILE      FILE holds GitHub commit objects, one JSON
                                   value after another, as `gh api
                                   repos/OWNER/REPO/commits/SHA` prints them
  check_dco.py local FILE IDENT    FILE holds a commit message, IDENT is the
                                   output of `git var GIT_AUTHOR_IDENT`

A commit passes when one of these holds:

- Its message has a line `Signed-off-by: Name <address>` that names the
  commit's author address, and that is a GitHub noreply address.
- GitHub verified its signature, and its author and committer are both the
  account OWNER, who holds the rights already.
- GitHub verified its signature, and its author is a bot account.

The last two need GitHub's verdict, so `local` knows only the first.

Exits 0 when every commit passes, 1 when one does not, 2 when nothing could
be checked. CONTRIBUTING.md, "Signing off commits", tells people what to do.
"""

import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from scan_forbidden import SIGN_OFF, is_noreply  # noqa: E402


def sign_off_problem(message, author):
    """Why the sign-off of `message` does not count for `author`, or None."""
    lines = [m for m in map(SIGN_OFF.fullmatch, message.splitlines()) if m]
    if not lines:
        return "no Signed-off-by line"
    if not any(m["name"] and m["email"].lower() == author.lower() for m in lines):
        return "no Signed-off-by line gives a name and the author's address"
    if not is_noreply(author):
        return "the author's address is not a GitHub noreply address"
    return None


def commit_problem(commit, owner):
    """Why one GitHub commit object does not pass, or None."""
    author = commit.get("author") or {}
    committer = commit.get("committer") or {}
    if (commit["commit"].get("verification") or {}).get("verified") is True:
        if author.get("type") == "Bot":
            return None
        if owner.lower() == author.get("login", "").lower() == committer.get("login", "").lower():
            return None
    return sign_off_problem(commit["commit"]["message"], commit["commit"]["author"]["email"])


def read_values(text):
    decoder, values, at = json.JSONDecoder(), [], 0
    while text[at:].strip():
        at += len(text[at:]) - len(text[at:].lstrip())
        value, at = decoder.raw_decode(text, at)
        values.append(value)
    return values


def main(argv):
    try:
        match argv:
            case ["api", owner, path] if owner:
                commits = read_values(pathlib.Path(path).read_text(encoding="utf-8"))
                if not commits:
                    raise ValueError("no commit to check")
                results = [(c["sha"][:12], commit_problem(c, owner)) for c in commits]
            case ["local", path, ident]:
                message = pathlib.Path(path).read_text(encoding="utf-8")
                address = re.search(r"<([^<>]*)>", ident)
                if address is None:
                    raise ValueError("the author has no address")
                results = [("this commit", sign_off_problem(message, address[1]))]
            case _:
                raise ValueError("usage: check_dco.py api OWNER FILE | local FILE IDENT")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"check_dco: nothing was checked: {error}", file=sys.stderr)
        return 2
    failed = False
    for name, problem in results:
        if problem:
            failed = True
            print(f"{name}: {problem}", file=sys.stderr)
    if failed:
        print('See CONTRIBUTING.md, "Signing off commits".', file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
