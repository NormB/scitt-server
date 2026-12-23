# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Finds text that must not be published with this repository, and source
files without a license header.

  scan_forbidden.py tree            every tracked file, its path and its text
  scan_forbidden.py staged          the staged content of each staged file
  scan_forbidden.py message FILE    a commit message or pull request text
  scan_forbidden.py commits RANGE   the message of each commit in RANGE

Prints one line per finding. Exits 0 when there is none, 1 when there is one,
2 when it could not scan. CONTRIBUTING.md, "What a commit may hold", states
the rules for people.

Patterns that name a refused word are written so that this file does not
match itself, for example "(c)laude".
"""

import hashlib
import ipaddress
import os
import posixpath
import re
import subprocess
import sys

# SHA-256 of words this repository does not publish: names of people and of
# private machines, in lower case. Only the digests are here, because a list
# of the words would publish them.
PRIVATE_WORDS = {
    "5102675da5c66884c7bd12d3ffd44423512a1b27a8762a14587b24995c61286e",
    "74fdd1f4680446f16cb52dfeabcf9cef700a735a0d5e31ea93aacd184ef9e420",
    "999de3c71484e001c42b67739ae57ef2ceeb7e36d32c640cbfe219589a5cac79",
    "2572e799420e05c96454a89f1e5ae37546138611f946b4830fc374acccde4389",
}
WORD = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# The SHA-256 of the lines, each whole, that publish such a word on purpose, by file:
# the author's name and address on another site, for the website's footer.
PUBLISHED_LINES = {
    "website/config.toml": {
        "0fece0996cfaffe7ab7e8d4bfe4c447de3099aa10bd5638089fd4b3f753621c2",
        "37b91e11956569cdb91303ae33d5cbd022fe62ff05f5b93e04bd4863f8345ac3",
    },
}

# Assistants with an ordinary meaning (an editor's cursor) are refused only
# where they are credited: in a co-author trailer or a "generated with" line.
_ASSISTANTS = r"(?:c[o]pilot|chatg[p]t|open[a]i|gpt-?\d|gem[i]ni|cod[e]x|curs[o]r|dev[i]n|aid[e]r|ai|llm|assistant)"
PATTERNS = [
    ("credit to an AI tool", re.compile(r"\b(?:(c)laude|a(n)thropic)\b", re.I)),
    ("credit to an AI tool", re.compile("\U0001F916")),
    ("credit to an AI tool", re.compile(r"co-authored-(b)y:.*\b" + _ASSISTANTS + r"\b", re.I)),
    ("credit to an AI tool", re.compile(r"\bgenerated (?:(w)ith|by)\b.*\b" + _ASSISTANTS + r"\b", re.I)),
    # docs/spec.md, LIB-282. In quotation marks a text can name the words.
    ("a promise beyond post-quantum", re.compile(r"(?<!\")\bquantum[- ]?(?:(p)roof|saf[e])\b(?!\")", re.I)),
    ("path on a private machine", re.compile(r"/(?:home|Users)/(?!runner\b)[A-Za-z0-9._-]+")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE (K)EY-----")),
    ("access token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_(p)at_[A-Za-z0-9_]{22,}|cio[A-Za-z0-9]{32}|AKIA[A-Z0-9]{16})\b")),
]

# The lines, each whole, in which a page says how to set up a program that users have.
# That is no credit, and any other line of the page that names it is still refused.
SET_UP = {
    "docs/mcp/README.md": re.compile(
        r"\*\*(C)laude Code:\*\*"
        r"|\*\*(C)laude Desktop\*\* \(`(c)laude_desktop_config\.json`\), and most other programs:"
        r"|(c)laude mcp add scitt -- scitt-client mcp --dir [a-z/]+ \\"
    ),
}

# The last part of a host name is letters, so "tlog-tiles@v1.0.0" is no address.
EMAIL = re.compile(r"[A-Za-z0-9._%+\[\]-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
RESERVED_TLDS = (".example", ".invalid", ".test", ".localhost")
# GitHub's own service address, with which Dependabot signs its commits off.
SERVICE_ADDRESSES = ("support@github.com",)
# <ID>+<login>@users.noreply.github.com, or without the ID for an old account.
# It names an account, not a person's mailbox. scripts/check_dco.py reads the
# same rule.
NOREPLY = re.compile(
    r"(?:[0-9]+\+)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?@users\.noreply\.github\.com",
    re.I,
)
SIGN_OFF = re.compile(r"signed-off-by:[ \t]*(?P<name>[^<\r\n]*?)[ \t]*<(?P<email>[^<>\s]*)>[ \t]*\r?", re.I)

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
DOCUMENTATION_NETS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")
]

HEADER_SUFFIXES = (".rs", ".py", ".sh", ".js", ".scss")
# The mode of a symbolic link in git.
LINK = "120000"
LICENSE_ID = "SPDX-License-Identifier: MIT OR Apache-2.0"


def is_noreply(address):
    """Whether `address`, whole, is a GitHub noreply address."""
    return NOREPLY.fullmatch(address) is not None


def reserved(domain):
    d = domain.lower()
    return d.endswith(RESERVED_TLDS) or any(d == r or d.endswith("." + r) for r in RESERVED_DOMAINS)


def scan_line(text, sign_off_allowed=False):
    """Each (reason, hit) in one line. `sign_off_allowed`: the line is part
    of a commit message, where a whole sign-off line may give a name and a
    noreply address."""
    if sign_off_allowed:
        m = SIGN_OFF.fullmatch(text)
        if m and (is_noreply(m["email"]) or m["email"].lower() in SERVICE_ADDRESSES):
            return
    for reason, pattern in PATTERNS:
        m = pattern.search(text)
        if m:
            yield reason, m.group(0)
    for m in WORD.finditer(text.lower()):
        # The parts of a hyphenated word count on their own too.
        for word in {m.group(0), *m.group(0).split("-")}:
            if hashlib.sha256(word.encode()).hexdigest() in PRIVATE_WORDS:
                yield "private name", word
    for m in EMAIL.finditer(text):
        if not reserved(m.group(1)) and m.group(0).lower() not in SERVICE_ADDRESSES:
            yield "email address", m.group(0)
    for m in IPV4.finditer(text):
        try:
            address = ipaddress.IPv4Address(m.group(1))
        except ValueError:
            continue
        # Four numbers below ten are taken for the number of a section.
        if max(address.packed) >= 10 and not any(address in net for net in DOCUMENTATION_NETS):
            yield "IP address", m.group(1)


def scan_message(text):
    for line in text.splitlines():
        yield from scan_line(line, sign_off_allowed=True)


def scan_file(path, data):
    """Each finding in a file's path and content. A file with a NUL byte is
    binary: only its path is read."""
    yield from scan_line(path)
    if b"\0" in data:
        return
    lines = data.decode("utf-8", errors="replace").splitlines()
    for number, line in enumerate(lines, 1):
        published = hashlib.sha256(line.encode()).hexdigest() in PUBLISHED_LINES.get(path, ())
        set_up = path in SET_UP and SET_UP[path].fullmatch(line)
        allowed = {"private name": published, "credit to an AI tool": set_up}
        for reason, hit in scan_line(line):
            if allowed.get(reason):
                continue
            yield f"line {number}: {reason}", hit
    if (path.endswith(HEADER_SUFFIXES) or path.startswith(".githooks/")) and not any(LICENSE_ID in line for line in lines[:3]):
        yield "no license header", f"expected {LICENSE_ID!r} in the first three lines"


def scan_link(path, target, modes, read):
    """Each finding in a symbolic link. It has to lead to a file of the
    repository, whose content then counts under the name of the link too."""
    yield from scan_line(path)
    yield from scan_line(target)
    file = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    if modes.get(file, LINK) == LINK:
        yield "a link that leads to no file of the repository", target
    else:
        yield from scan_file(path, read(file))


def scan_repository(paths, read, read_link):
    modes = {}
    for entry in names("ls-files", "--stage", "-z", ":/"):
        head, path = entry.split("\t", 1)
        modes[path] = head.split(" ", 1)[0]
    for path in paths:
        if modes.get(path) == LINK:
            found = scan_link(path, read_link(path), modes, read)
        else:
            found = scan_file(path, read(path))
        for reason, hit in found:
            yield path, reason, hit


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def read_staged(path):
    return git("show", f":{path}")


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE).stdout


def names(*args):
    return [n.decode("utf-8", errors="replace") for n in git(*args).split(b"\0") if n]


def findings(argv):
    match argv:
        case ["tree"]:
            yield from scan_repository(names("ls-files", "-z"), read_file, os.readlink)
        case ["staged"]:
            # T: a file that became a link, or the other way round.
            paths = names("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT")
            yield from scan_repository(paths, read_staged, lambda path: os.fsdecode(read_staged(path)))
        case ["message", path]:
            with open(path, encoding="utf-8", errors="replace") as f:
                for reason, hit in scan_message(f.read()):
                    yield "message", reason, hit
        case ["commits", commits]:
            for sha in git("rev-list", commits).decode().split():
                text = git("log", "-1", "--format=%B", sha).decode("utf-8", errors="replace")
                for reason, hit in scan_message(text):
                    yield f"commit {sha[:12]}", reason, hit
        case _:
            raise ValueError("usage: scan_forbidden.py tree | staged | message FILE | commits RANGE")


def main(argv):
    found = False
    try:
        for where, reason, hit in findings(argv):
            found = True
            print(f"{where}: {reason}: {hit}")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"scan_forbidden: nothing was decided: {error}", file=sys.stderr)
        return 2
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
