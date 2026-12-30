# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Finds functions that say the same as another one, under whatever name.

    check_duplicates.py          exits 0, or 1 with one line for each finding
    check_duplicates.py write    writes ACCEPTED anew from what is there now

It reads the functions of crates/*/src that have MIN_TOKENS tokens or more, and no
tests. Two are duplicates when they have the same shape (their runs of RUN tokens,
where every name, text and number counts as the same) and share half of their
names. It sees copies, also with other names in them; it does not see one task
solved in two ways.

ACCEPTED lists the pairs that stay, as "FILE FUNCTION = FILE FUNCTION". A new pair
fails: use the function that is there, or add the line and say why in the pull
request. A line whose pair is gone fails too, so the list only gets shorter.
"""

import collections
import itertools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ACCEPTED = ROOT / "scripts" / "duplicates.txt"
MIN_TOKENS = 80
RUN = 12
SAME_SHAPE = 0.8
SAME_NAMES = 0.5

COMMENT = r"//[^\n]*|/\*.*?\*/"
TEXT = r"""b?r(?P<h>\#*)".*?"(?P=h)|b?"(?:\\.|[^"\\])*"|b?'(?:\\[^']+|\\'|[^'\\])'"""
TOKEN = re.compile(rf"(?P<comment>{COMMENT})|(?P<text>{TEXT})|(?P<name>'?[A-Za-z_]\w*)|(?P<number>\d\w*)|(?P<sign>\S)", re.S)
KEYWORDS = frozenset(
    "as async await break const continue crate dyn else enum false fn for if impl in let loop match mod move mut pub ref"
    " return self Self static struct super trait true type unsafe use where while".split()
)
TESTS = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))? )?mod \w+ \{")

Function = collections.namedtuple("Function", "label size runs names")


def tokens(text):
    """(kind, token) of each token; a keyword has the kind "sign"."""
    for match in TOKEN.finditer(text):
        kind = match.lastgroup if match.lastgroup != "h" else "text"
        if kind != "comment":
            yield ("sign" if match.group() in KEYWORDS else kind), match.group()


def closing(found, start, pairs):
    """The index of the token that closes the one at start."""
    depth = 0
    for index in range(start, len(found)):
        depth += {pairs[0]: 1, pairs[1]: -1}.get(found[index][1], 0)
        if depth == 0:
            return index
    return len(found) - 1


def functions(label, text):
    """Each function of a file that is long enough, without those inside it."""
    test = TESTS.search(text)
    found = list(tokens(text[: test.start()] if test else text))
    index = 0
    while index < len(found) - 1:
        if found[index][1] != "fn" or found[index + 1][0] != "name":
            index += 1
            continue
        name = found[index + 1][1]
        start = index + 2
        while start < len(found) and found[start][1] not in "{;":
            start = closing(found, start, "()" if found[start][1] == "(" else "[]") + 1 if found[start][1] in "([" else start + 1
        if start >= len(found) or found[start][1] == ";":
            index = start
            continue
        end = closing(found, start, "{}")
        body = found[start : end + 1]
        if len(body) >= MIN_TOKENS:
            shape = [token if kind == "sign" else kind for kind, token in body]
            runs = {tuple(shape[at : at + RUN]) for at in range(len(shape) - RUN + 1)}
            yield Function(f"{label} {name}", len(body), runs, {token for kind, token in body if kind == "name"})
        index = end + 1


def share(one, other):
    return len(one & other) / len(one | other) if one | other else 1.0


def duplicates(found):
    """The pairs, as lines of ACCEPTED."""
    pairs = set()
    for one, other in itertools.combinations(sorted(found, key=lambda function: function.size), 2):
        shorter, longer = sorted((len(one.runs), len(other.runs)))
        if shorter < SAME_SHAPE * longer:
            continue
        if share(one.names, other.names) >= SAME_NAMES and share(one.runs, other.runs) >= SAME_SHAPE:
            pairs.add(" = ".join(sorted((one.label, other.label))))
    return pairs


def tree(root):
    for path in sorted(root.glob("crates/*/src/**/*.rs")):
        yield from functions(path.relative_to(root).as_posix(), path.read_text(encoding="utf-8"))


def problems(there, accepted):
    for pair in sorted(there - accepted):
        yield f"new duplicate: {pair}"
    for pair in sorted(accepted - there):
        yield f"no duplicate any more, take the line out of scripts/duplicates.txt: {pair}"


def main(arguments):
    there = duplicates(list(tree(ROOT)))
    if arguments == ["write"]:
        ACCEPTED.write_text("".join(f"{pair}\n" for pair in sorted(there)), encoding="utf-8")
        return 0
    if arguments:
        print("usage: check_duplicates.py [write]", file=sys.stderr)
        return 2
    found = list(problems(there, set(ACCEPTED.read_text(encoding="utf-8").splitlines())))
    for line in found:
        print(f"check_duplicates: {line}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
