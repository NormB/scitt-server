# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Builds the website and checks what would be published.

  website.py build [OUT]    writes a page for each document in docs/ and for
                         CHANGELOG.md, builds website/ with Zola into OUT
                         (default: website/public), adds llms.txt and checks
                         the result
  website.py check OUT      only the check
  website.py published      each version that website/data/crates.toml names is
                            on crates.io (asks crates.io)
  website.py newest         no crate has a newer version on crates.io. If one has,
                            each line that names the old one is listed

Those pages are written to website/content/docs/, beside the pages that are
written there by hand, and git ignores them, so docs/ stays the one source.
Exits 0, or 1 with one line for each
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

# The pages that are made from other documents: the address, the title, the
# description, the group and the weight in the sidebar. A document in docs/ that
# is not here fails the build, so none is left out by accident.
PAGES = {
    "docs/spec.md": ("specification", "Specification", "The exact rules: what a statement, a log entry and a receipt are, and what the server does.", "reference", 55),
    "docs/design.md": ("design", "Design", "How the service is meant to work, what it defends against and what it leaves out.", "project", 63),
    "docs/decisions.md": ("decisions", "Decisions", "Each choice with its options, its reason, and what a change would cost later.", "project", 64),
    "CHANGELOG.md": ("docs/changelog", "Changelog", "What each version of the three crates changed.", "project", 65),
    "docs/capacity.md": ("capacity", "Capacity", "What the server was measured to handle, on which machine, with which commands, and what limits it.", "project", 66),
}

# What the site says before such a document, for readers who come from a search.
INTRODUCTIONS = {
    "docs/spec.md": "This is for whoever writes another program that has to work with this one, or reviews the code. To use the programs, "
                    "[get started](@/docs/getting-started.md) and [the reference](@/docs/server.md) are enough. The [glossary](@/docs/glossary.md) explains the words.",
    "docs/design.md": "This is for whoever wants to know why the service works as it does. You do not need it to run one: "
                      "[run it under systemd](@/docs/systemd.md) says how. The [glossary](@/docs/glossary.md) explains the words.",
    "docs/decisions.md": "This is for whoever wants to change something, or asks why it is so: each choice with what else was possible. "
                         "What works today is on the page [status](@/docs/status.md).",
    "CHANGELOG.md": "Look here before you take a new version. If you have 0.1.0, read [upgrade](@/docs/upgrade.md) first.",
    "docs/capacity.md": "These are measurements with their conditions. How large your machine has to be is on the page [sizing](@/docs/sizing.md).",
}

# Claims the front page must not make (docs/design.md, section 14).
CLAIMS = re.compile(r"\b(secure|compliant|compliance|tamper-?proof|gdpr)\b", re.I)

REQUIRED = [
    "index.html", "404.html", "docs/index.html", "robots.txt", "sitemap.xml", "llms.txt", "CNAME",
    "style.css", "search_index.en.js", "elasticlunr.min.js", "favicon.svg",
    "favicon.ico", "apple-touch-icon.png", "og-image.png", ".well-known/security.txt",
]
# Cloudflare, in front of the site, replaces what looks like an e-mail address,
# `crate@version` too, by "[email protected]", except between these marks.
UNTOUCHED = re.compile(r"<!--email_off-->.*?<!--/email_off-->", re.S)
ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
LINK = re.compile(r"(\]\(|^\[[^\]]+\]:\s*)([^)\s]+)", re.M)
# A crate with its version, as in a command, a sentence, an address or a manifest:
# `scitt-server@0.1.0-alpha.2`, `scitt = "0.1.0"`, or of the image: `scitt-server:0.2.0`.
VERSIONED = re.compile(
    r"\b(scitt(?:-server|-client)?)(?:[@/ :-]|-v| = (?:\{ version = )?(?:\"|&quot;)=?)(\d+\.\d+\.\d+(?:-[a-z]+\.\d+)?)"
)
EXPIRES = re.compile(r"^Expires: (\S+)$", re.M)


# The action in release-log/. A page names it by a commit: a branch or a tag can change, and
# the keys of a reader would go to whatever it is then.
ACTION = re.compile(r"scitt-server/(?:release-log@([^\s`]*)|([^/\s]*)/release-log/release_log\.py)")


def page_link(target, directory):
    """A link of a document in `directory`, as the site needs it."""
    path, _, fragment = target.partition("#")
    if not path or urllib.parse.urlsplit(target).scheme:
        return target
    fragment = f"#{fragment}" if fragment else ""
    inside = posixpath.normpath(posixpath.join(directory, path))
    if inside in PAGES:
        return f"@/docs/{file_name(inside)}{fragment}"
    # Any other file of the repository is read on GitHub.
    kind = "tree" if path.endswith("/") else "blob"
    return f"{REPO}/{kind}/main/{inside}{fragment}"


def file_name(source):
    return posixpath.basename(source).lower()


def page(source, text):
    """The page of the document `source`: its text without the title, which the
    template shows, and with its links rewritten."""
    address, title, description, group, weight = PAGES[source]
    heading, _, body = text.partition("\n")
    if not heading.startswith("# "):
        raise ValueError(f"{source} does not begin with a title")
    directory = posixpath.dirname(source)
    # Code blocks hold no links; the odd parts of the split are the blocks.
    parts = re.split(r"(^```.*?^```$)", body, flags=re.M | re.S)
    parts[::2] = [LINK.sub(lambda m: m[1] + page_link(m[2], directory), part) for part in parts[::2]]
    front = "\n".join([
        "+++",
        f"title = {json.dumps(title)}",
        f"description = {json.dumps(description)}",
        f"weight = {weight}",
        f"path = {json.dumps(address)}",
        "[extra]",
        f"group = {json.dumps(group)}",
        f"source = {json.dumps(source)}",
        "+++",
    ])
    return f"{front}\n\n{INTRODUCTIONS[source]}\n{''.join(parts)}"


def write_pages(root):
    names = {f"docs/{p.name}" for p in (root / "docs").glob("*.md")}
    if unknown := sorted(names - PAGES.keys()):
        raise ValueError(f"scripts/website.py does not know {unknown[0]}: add it to PAGES")
    for source in PAGES:
        if not (root / source).is_file():
            raise ValueError(f"{source} is missing: remove it from PAGES in scripts/website.py if that is meant")
        text = (root / source).read_text(encoding="utf-8")
        (root / "website/content/docs" / file_name(source)).write_text(page(source, text), encoding="utf-8")


def read_front(path):
    """The front matter of a page."""
    return tomllib.loads(path.read_text(encoding="utf-8").split("+++")[1])


def documentation(root):
    """(address, front matter) of each page of the documentation, in the order
    of the sidebar. Refuses a page that the sidebar would leave out, and two at
    one place."""
    groups = [name for name, _ in tomllib.loads((root / "website/config.toml").read_text(encoding="utf-8"))["extra"]["docs_groups"]]
    pages, places = [], {}
    for path in (root / "website/content/docs").glob("*.md"):
        if path.name == "_index.md":
            continue
        front = read_front(path)
        if front["extra"].get("group") not in groups:
            raise ValueError(f"{path.name} names no group of docs_groups")
        if (other := places.setdefault(front["weight"], path.name)) != path.name:
            raise ValueError(f"{path.name} and {other} have the same weight")
        pages.append((f"{SITE}/{front.get('path', 'docs/' + path.stem)}/", front))
    pages.sort(key=lambda page: page[1]["weight"])
    order = [groups.index(front["extra"]["group"]) for _, front in pages]
    if order != sorted(order):
        raise ValueError("the weights of the pages mix the groups")
    return pages


def llms_txt(root):
    """The list of the documentation for programs, as llmstxt.org describes."""
    config = tomllib.loads((root / "website/config.toml").read_text(encoding="utf-8"))
    crates = tomllib.loads((root / "website/data/crates.toml").read_text(encoding="utf-8"))
    pages = documentation(root)
    lines = ["# scitt-server", "", f"> {config['description']}", ""]
    lines += [f"- {c['name']} {c.get('version', '')}: {c['text']}" for c in crates["crates"]]
    for group, heading in config["extra"]["docs_groups"]:
        lines += ["", f"## {heading}", ""]
        lines += [f"- [{front['title']}]({address}): {front['description']}" for address, front in pages if front["extra"]["group"] == group]
    return "\n".join(lines) + "\n"


class Page(html.parser.HTMLParser):
    """What the check needs to know of one built page."""

    def __init__(self, text):
        super().__init__()
        self.ids, self.links, self.wrong, self.words = set(), [], [], []
        self.count = {"h1": 0, "title": 0}
        self.in_svg = self.in_script = False
        self.description = ""
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "svg":
            self.in_svg = True
        if tag in self.count and not self.in_svg:
            self.count[tag] += 1
        if tag == "script":
            self.in_script = True
        if tag in ("style", "iframe", "form"):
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
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.wrong.append("a script in the page")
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


def other_versions(text, versions):
    """Each version of a crate in `text` that is not the one in `versions`."""
    for m in VERSIONED.finditer(text):
        if versions.get(m[1]) != m[2]:
            yield f"{m[1]} {m[2]}"


def check(out, today, versions):
    """Everything wrong with the built site in `out`, a line each. `versions`
    has the published version of each crate."""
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
        for m in ACTION.finditer(re.sub(r"<[^>]*>", "", text)):
            commit = m[1] or m[2] or ""
            if not re.fullmatch(r"[0-9a-f]{40}", commit):
                yield f"{name} names the action of release-log/ by {commit!r}, and not by a commit"
        # The changelog, the design and the page on the upgrade name older ones.
        old = name in ("docs/changelog/index.html", "docs/upgrade/index.html")
        if name.startswith("docs/") and not old or name == "index.html":
            for other in other_versions(text, versions):
                yield f"{name} names {other}, which is not the one in website/data/crates.toml"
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
        if (crate["state"] == "released") != (version is not None):
            yield f"{name}: the state released needs a version, and no other state has one"
        elif version is not None and not has(name, version):
            yield f"{name} {version} is not on crates.io"


def newest(index):
    """The highest version in an index file of crates.io that was not taken back and is
    no pre-release, or None."""
    entries = [json.loads(line) for line in index.splitlines()]
    versions = [entry["vers"] for entry in entries if not entry["yanked"] and re.fullmatch(r"[0-9.]+", entry["vers"])]
    return max(versions, key=lambda version: [int(part) for part in version.split(".")], default=None)


def outdated(root, crates, find):
    """For each of `crates` that has a newer version than the site names, a line, and one
    for each place that has the old one. `find` gives the newest version of a crate."""
    texts = [root / "README.md", *sorted((root / "website/content").rglob("*.md"))]
    for crate in crates:
        name, version = crate["name"], crate.get("version")
        if version is None or (new := find(name)) in (None, version):
            continue
        yield f"{name} {new} is on crates.io, and website/data/crates.toml has {version}. These lines have it too:"
        for path in texts:
            # Those that `write_pages` made have their source elsewhere.
            if path.name in made_pages():
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if any(m[1] == name and m[2] == version for m in VERSIONED.finditer(line)):
                    yield f"  {path.relative_to(root)}:{number}: {line.strip()}"


def made_pages():
    return {file_name(source) for source in PAGES}


def read_crates():
    return tomllib.loads((ROOT / "website/data/crates.toml").read_text(encoding="utf-8"))["crates"]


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
            return report(list(unpublished(read_crates(), on_crates_io)))
        case ["newest"]:
            return report(list(outdated(ROOT, read_crates(), lambda name: newest(release.fetch_index(name)))))
        case _:
            print("usage: website.py build [OUT] | check OUT | published | newest", file=sys.stderr)
            return 2
    if build:
        write_pages(ROOT)
        text = llms_txt(ROOT)
        subprocess.run(["zola", "--root", ROOT / "website", "build", "--force", "--output-dir", out], check=True)
        (out / "llms.txt").write_text(text, encoding="utf-8")
    versions = {crate["name"]: crate.get("version") for crate in read_crates()}
    problems = list(check(out, datetime.date.today(), versions))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    problems += [f"README.md names {other}, which is not the one in website/data/crates.toml" for other in other_versions(readme, versions)]
    return report(problems)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
