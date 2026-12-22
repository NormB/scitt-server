# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Builds the website and checks what would be published.

  website.py build [OUT]    writes a page for each document in docs/, builds
                         website/ with Zola into OUT (default:
                         website/public) and checks the result
  website.py check OUT      only the check
  website.py published      each version that website/data/crates.toml names is
                            on crates.io (asks crates.io)

The pages of docs/ are written to website/content/, which git ignores for
them, so docs/ stays the one source. Exits 0, or 1 with one line for each
thing that is wrong.
"""

import datetime
import html.parser
import json
import pathlib
import posixpath
import re
import subprocess
import sys
import tomllib
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = "https://scitt-server.com"
REPO = "https://github.com/NormB/scitt-server"

# The documents in the order of the navigation: the address, the title, and the
# description. A document in docs/ that is not here fails the
# build, so none is left out by accident.
PAGES = {
    "spec.md": ("specification", "Specification", "The exact rules: what a statement, a log entry and a receipt are, and what the server does."),
    "design.md": ("design", "Design", "How the service is meant to work, what it defends against and what it leaves out."),
    "decisions.md": ("decisions", "Decisions", "Each choice with its options, its reason, and what a change would cost later."),
}

# Claims the front page must not make (docs/design.md, section 14).
CLAIMS = re.compile(r"\b(secure|compliant|compliance|tamper-?proof|gdpr)\b", re.I)

REQUIRED = [
    "index.html", "404.html", "robots.txt", "sitemap.xml", "CNAME", "style.css", "favicon.svg",
    "favicon.ico", "apple-touch-icon.png", "og-image.png", ".well-known/security.txt",
]
# Cloudflare, in front of the site, replaces what looks like an e-mail address,
# `crate@version` too, by "[email protected]", except between these marks.
UNTOUCHED = re.compile(r"<!--email_off-->.*?<!--/email_off-->", re.S)
ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
LINK = re.compile(r"(\]\(|^\[[^\]]+\]:\s*)([^)\s]+)", re.M)
EXPIRES = re.compile(r"^Expires: (\S+)$", re.M)


def page_link(target):
    """A link of a document in docs/, as the site needs it."""
    path, _, fragment = target.partition("#")
    if not path or urllib.parse.urlsplit(target).scheme:
        return target
    if path in PAGES:
        return f"@/{path}" + (f"#{fragment}" if fragment else "")
    # Any other file of the repository is read on GitHub.
    inside = posixpath.normpath(posixpath.join("docs", path))
    kind = "tree" if path.endswith("/") else "blob"
    return f"{REPO}/{kind}/main/{inside}" + (f"#{fragment}" if fragment else "")


def page(name, text, weight):
    """The page of the document `name`: its text without the title, which the
    template shows, and with its links rewritten."""
    address, title, description = PAGES[name]
    heading, _, body = text.partition("\n")
    if not heading.startswith("# "):
        raise ValueError(f"docs/{name} does not begin with a title")
    # Code blocks hold no links; the odd parts of the split are the blocks.
    parts = re.split(r"(^```.*?^```$)", body, flags=re.M | re.S)
    parts[::2] = [LINK.sub(lambda m: m[1] + page_link(m[2]), part) for part in parts[::2]]
    front = "\n".join([
        "+++",
        f"title = {json.dumps(title)}",
        f"description = {json.dumps(description)}",
        f"weight = {weight}",
        f"path = {json.dumps(address)}",
        "[extra]",
        f"source = {json.dumps('docs/' + name)}",
        "+++",
    ])
    return f"{front}\n{''.join(parts)}"


def write_pages(docs, content):
    names = {p.name for p in docs.glob("*.md")}
    if unknown := sorted(names - PAGES.keys()):
        raise ValueError(f"scripts/website.py does not know docs/{unknown[0]}: add it to PAGES")
    if missing := sorted(PAGES.keys() - names):
        raise ValueError(f"docs/{missing[0]} is missing: remove it from PAGES in scripts/website.py if that is meant")
    for old in content.glob("*.md"):
        if old.name != "_index.md":
            old.unlink()
    for weight, name in enumerate(PAGES, 1):
        text = (docs / name).read_text(encoding="utf-8")
        (content / name).write_text(page(name, text, weight), encoding="utf-8")


class Page(html.parser.HTMLParser):
    """What the check needs to know of one built page."""

    def __init__(self, text):
        super().__init__()
        self.ids, self.links, self.wrong, self.words = set(), [], [], []
        self.count = {"h1": 0, "title": 0}
        self.in_svg = False
        self.description = ""
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "svg":
            self.in_svg = True
        if tag in self.count and not self.in_svg:
            self.count[tag] += 1
        if tag in ("script", "style", "iframe", "form"):
            self.wrong.append(f"a <{tag}> element")
        for name in attrs:
            if name == "style" or name.startswith("on"):
                self.wrong.append(f"an attribute {name}")
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "meta" and attrs.get("name") == "description":
            self.description = attrs.get("content") or ""
        # What the browser loads by itself, as opposed to a link to follow.
        loaded = attrs.get("src") or attrs.get("srcset")
        if tag == "link" and attrs.get("rel") != "canonical":
            loaded = attrs.get("href")
        if loaded:
            self.links.append(loaded)
            if local(loaded, "") is None:
                self.wrong.append(f"{loaded}, loaded from another site")
        elif attrs.get("href"):
            self.links.append(attrs["href"])

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        if tag == "svg":
            self.in_svg = False

    def handle_data(self, data):
        self.words.append(data)


def local(link, page_path):
    """The path in the site and the fragment that `link`, on the page at
    `page_path`, names; None for a link to another site."""
    parts = urllib.parse.urlsplit(urllib.parse.urljoin(f"{SITE}/{page_path}", link))
    if f"{parts.scheme}://{parts.netloc}" != SITE:
        return None
    path = urllib.parse.unquote(parts.path).lstrip("/")
    if not path or path.endswith("/"):
        path += "index.html"
    return path, urllib.parse.unquote(parts.fragment)


def check(out, today):
    """Everything wrong with the built site in `out`, a line each."""
    for name in REQUIRED:
        if not (out / name).is_file():
            yield f"{name} is missing"
    for path in out.rglob(".*"):
        if path.name != ".well-known":
            yield f"{path.relative_to(out)} is a hidden file"
    texts = {p.relative_to(out).as_posix(): p.read_text(encoding="utf-8") for p in out.rglob("*.html")}
    pages = {name: Page(text) for name, text in texts.items()}
    for name, text in sorted(texts.items()):
        if m := ADDRESS.search(UNTOUCHED.sub("", text)):
            yield f"{name} has {m[0]!r} outside the email_off marks"
    for name, built in sorted(pages.items()):
        for wrong in built.wrong:
            yield f"{name} has {wrong}"
        if built.count != {"h1": 1, "title": 1} or not built.description:
            yield f"{name} needs one title, one h1 and a description"
        for link in built.links:
            target = local(link, name)
            if target is None:
                continue
            path, fragment = target
            if not (out / path).is_file():
                yield f"{name}: {link} leads nowhere"
            elif fragment and path in pages and fragment not in pages[path].ids:
                yield f"{name}: {link} names no heading of {path}"
    if "index.html" in pages:
        front = pages["index.html"]
        for m in CLAIMS.finditer(" ".join([*front.words, front.description])):
            yield f"index.html says {m[0]!r}"
    security = out / ".well-known/security.txt"
    if security.is_file():
        m = EXPIRES.search(security.read_text(encoding="utf-8"))
        if not m:
            yield "security.txt has no Expires line"
        elif datetime.date.fromisoformat(m[1][:10]) - today < datetime.timedelta(days=30):
            yield f"security.txt expires on {m[1]}: check it and set a later date, at most a year away"


def on_crates_io(name, version):
    return release.checksum(release.fetch_index(name), version) is not None


def unpublished(crates, has):
    """What is wrong with the versions of `crates`, a line each. `has` tells
    whether crates.io has a version of a crate."""
    for crate in crates:
        name, version = crate["name"], crate.get("version")
        if (crate["state"] in ("alpha", "released")) != (version is not None):
            yield f"{name}: the states alpha and released need a version, and no other state has one"
        elif version is not None and not has(name, version):
            yield f"{name} {version} is not on crates.io"


def report(problems):
    for problem in problems:
        print(f"website: {problem}", file=sys.stderr)
    if not problems:
        print("website: ok")
    return 1 if problems else 0


def main(argv):
    match argv:
        case ["build"]:
            out, build = ROOT / "website/public", True
        case ["build", path]:
            out, build = pathlib.Path(path).absolute(), True
        case ["check", path]:
            out, build = pathlib.Path(path), False
        case ["published"]:
            data = tomllib.loads((ROOT / "website/data/crates.toml").read_text(encoding="utf-8"))
            return report(list(unpublished(data["crates"], on_crates_io)))
        case _:
            print("usage: website.py build [OUT] | check OUT | published", file=sys.stderr)
            return 2
    if build:
        write_pages(ROOT / "docs", ROOT / "website/content")
        subprocess.run(["zola", "--root", ROOT / "website", "build", "--force", "--output-dir", out], check=True)
    return report(list(check(out, datetime.date.today())))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
