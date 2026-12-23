# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Runs the commands that the website shows, as a reader would, and compares
what they print with what the pages say.

  try_it.py                 installs the programs as docs/install.md says, then
                            runs the front page and the guides
  try_it.py --bin DIR       leaves out the installation and uses those in DIR
  try_it.py --system        also the guide that sets up a systemd service. It
                            uses sudo and changes this machine: for CI only

A guide is a page in website/content/docs. Each ```sh block is a step. It runs in
a bash of its own, in one directory for all pages of a guide, so a step cannot use
a variable of another one. A ```text block after a step is what it prints on
standard output: `<words>` stands for any text on a line, and a line with only `…`
for any number of lines. A comment before a block says what is special:

  <!-- docs-test: skip REASON -->        never run
  <!-- docs-test: exit 4 -->             the step ends with this status
  <!-- docs-test: background WORDS -->   keeps running; wait until it prints WORDS
  <!-- docs-test: stop -->               stop all that runs in the background first
  <!-- docs-test: file PATH -->          save the block as PATH, with sudo

They combine with `;`. The tables of options and of exit statuses are compared
with `--help`. Exits 0 when all is as the pages say.
"""

import argparse
import dataclasses
import os
import pathlib
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "website/content/docs"

# The guides: pages that go on from each other, in their order.
GUIDES = [
    ["getting-started", "first-statement", "receipts", "client", "http-api", "checkpoints", "policy", "backup",
     "monitoring", "change-keys", "witness", "witnesses", "proofs", "copies", "limits"],
    ["tls"],
    ["issuer-certificates"],
]
SYSTEM = [["systemd"]]
# Pages whose commands all have a reason not to run.
UNTESTED = ["agents", "container", "post-quantum", "signers", "upgrade"]
INSTALL = "install"

BLOCK = re.compile(r"^(?:<!-- docs-test: (?P<marker>.*?) -->\n)?```(?P<language>\w*)\n(?P<code>.*?)^```$", re.M | re.S)
WAIT = 30


class Wrong(Exception):
    """Something is not as the page says."""


@dataclasses.dataclass
class Step:
    place: str
    code: str
    skip: bool = False
    stop: bool = False
    exit: int = 0
    background: str | None = None
    path: str | None = None
    expected: str | None = None


def read_steps(name, text):
    """The steps of a page."""
    steps = []
    for m in BLOCK.finditer(text):
        place = f"{name}.md:{text.count(chr(10), 0, m.start('code'))}"
        marks = [mark.strip().partition(" ") for mark in (m["marker"] or "").split(";") if mark.strip()]
        if m["language"] == "text" and not marks:
            if steps and steps[-1].expected is None and "\n#" not in text[end:m.start()]:
                steps[-1].expected = m["code"]
            continue
        if m["language"] != "sh" and not marks:
            continue
        step = Step(place, m["code"].strip())
        for word, _, rest in marks:
            match word, rest:
                case "skip", _ if rest:
                    step.skip = True
                case "stop", "":
                    step.stop = True
                case "exit", _ if rest.isdigit():
                    step.exit = int(rest)
                case "background", _ if rest:
                    step.background = rest
                case "file", _ if rest:
                    step.path = rest
                case _:
                    raise ValueError(f"{place}: {word!r} {rest!r} is no marker")
        end = m.end()
        steps.append(step)
    return steps


def pattern(expected):
    """The regular expression for what a page says a step prints."""
    lines = []
    for line in expected.splitlines():
        if line.strip() == "…":
            lines.append(r"(?:.*\n)*?")
        else:
            parts = re.split(r"<[a-z][a-z -]*>", line.rstrip())
            lines.append(".+".join(map(re.escape, parts)) + r"[ ]*\n")
    return re.compile("".join(lines))


def matches(expected, printed):
    return pattern(expected).fullmatch(printed.rstrip("\n") + "\n") is not None


class Reader:
    """Runs steps in one directory, and some of them in the background."""

    def __init__(self, work, env):
        self.work, self.env, self.services, self.wrong = work, env, [], []

    def stop(self):
        while self.services:
            service = self.services.pop()
            # The group: the step's shell and what it started.
            os.killpg(service.pid, signal.SIGTERM)
            service.wait(timeout=WAIT)

    def bash(self, code, **options):
        command = ["bash", "-euo", "pipefail", "-c", code]
        return subprocess.Popen(command, cwd=self.work, env=self.env, text=True, encoding="utf-8", **options)

    def start(self, step):
        path = self.work.parent / f"background-{len(self.services)}"
        with open(path, "w", encoding="utf-8") as out:
            service = self.bash(step.code, stdout=out, stderr=out, start_new_session=True)
        self.services.append(service)
        for _ in range(WAIT * 10):
            printed = path.read_text(encoding="utf-8")
            if step.background in printed:
                break
            if service.poll() is not None:
                self.services.pop()
                raise Wrong(f"{step.place}: it ended:\n{printed}")
            time.sleep(0.1)
        else:
            raise Wrong(f"{step.place}: it did not print {step.background!r}:\n{printed}")
        print(printed)
        # The warnings that the program prints are not on the page, so the
        # lines of the page have to be there, in their order.
        if step.expected and not re.search(r"(?:.*\n)*?".join(pattern(line).pattern for line in step.expected.splitlines()), printed):
            self.wrong.append(f"{step.place}: expected\n{step.expected}\nand it printed\n{printed}")

    def run(self, step):
        print(f"\n== {step.place}\n{step.code}\n--", flush=True)
        if step.skip:
            print("(not run)")
            return
        if step.stop:
            self.stop()
        if step.path:
            subprocess.run(["sudo", "tee", step.path], input=step.code + "\n", stdout=subprocess.DEVNULL, text=True, check=True)
        elif step.background:
            self.start(step)
        else:
            process = self.bash(step.code, stdout=subprocess.PIPE)
            printed, _ = process.communicate(timeout=1800)
            print(printed, flush=True)
            if process.returncode != step.exit:
                raise Wrong(f"{step.place}: ended with status {process.returncode}, not {step.exit}")
            if step.expected and not matches(step.expected, printed):
                self.wrong.append(f"{step.place}: expected\n{step.expected}\nand it printed\n{printed}")


def run_all(steps, env):
    """Runs steps in a new directory. Returns what is wrong."""
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory, "work")
        work.mkdir()
        (work / "release.tar.gz").write_bytes(os.urandom(1000))
        reader = Reader(work, env)
        try:
            for step in steps:
                reader.run(step)
        except (Wrong, subprocess.SubprocessError) as error:
            reader.wrong.append(str(error))
        finally:
            reader.stop()
        return reader.wrong


def page_steps(names):
    return [step for name in names for step in read_steps(name, (DOCS / f"{name}.md").read_text(encoding="utf-8"))]


def front_page():
    """The steps of the front page, with the versions filled in, and one that
    changes the file, which `verify` then refuses."""
    data = ROOT / "website/data"
    crates = tomllib.loads((data / "crates.toml").read_text(encoding="utf-8"))["crates"]
    steps = []
    for number, step in enumerate(tomllib.loads((data / "try.toml").read_text(encoding="utf-8"))["steps"], 1):
        code = step["code"].strip()
        for crate in crates:
            code = code.replace("{" + crate["name"] + "}", crate.get("version", "none"))
        serves = "listening on" if step.get("serves") else None
        # The page about the installation runs the same commands.
        steps.append(Step(f"front page, step {number}", code, skip=code.startswith("cargo install"), background=serves))
    verify = next(line for line in code.replace("\\\n", " ").splitlines() if line.startswith("scitt-client verify"))
    steps.append(Step("front page, a changed file", f"echo x >> release.tar.gz\n{verify}", exit=4))
    return steps


def table_rows(text, heading):
    """The cells of the first table under a heading, without its first row."""
    section = re.split(r"^## ", text.partition(f"\n## {heading}\n")[2], maxsplit=1, flags=re.M)[0]
    rows = re.findall(r"^\|(.*)\|$", section, re.M)
    return [[cell.strip() for cell in row.split(" | ")] for row in rows[2:]]


def options_of(text):
    """(option, default) for each option in the text of `--help`."""
    parts = re.split(r"^ +(?:-\w, )?--([a-z-]+)", text, flags=re.M)
    found = {}
    for name, rest in zip(parts[1::2], parts[2::2]):
        default = re.search(r"\[default: ([^\]\s]+)\]", rest)
        found[f"--{name}"] = default[1] if default else None
    return {name: default for name, default in found.items() if name not in ("--help", "--version")}


def compare_options(command, text, helped):
    """What is wrong with the table of a command, a line each."""
    documented = {row[0].strip("`"): row[1] for row in table_rows(text, command)}
    actual = options_of(helped)
    for name in sorted(actual.keys() - documented.keys()):
        yield f"{command}: the page leaves out {name}"
    for name in sorted(documented.keys() - actual.keys()):
        yield f"{command}: there is no {name}"
    for name in sorted(actual.keys() & documented.keys()):
        if actual[name] and f"`{actual[name]}`" != documented[name]:
            yield f"{command} {name}: the default is {actual[name]}, not {documented[name]}"


def compare_help(env):
    """Compares the pages `server` and `client` with the programs."""
    wrong = []

    def helped(command):
        done = subprocess.run([*shlex.split(command), "--help"], env=env, stdout=subprocess.PIPE, text=True, check=True)
        return done.stdout

    def commands(command):
        """The commands that take options, below `command`."""
        text = helped(command)
        names = re.findall(r"^  ([a-z-]+)(?:  |$)", text.partition("Commands:\n")[2].partition("\n\n")[0], re.M)
        names = [name for name in names if name != "help"]
        return [sub for name in names for sub in commands(f"{command} {name}")] or [command]

    for program, page in [("scitt-server", "server"), ("scitt-client", "client")]:
        text = (DOCS / f"{page}.md").read_text(encoding="utf-8")
        actual = commands(program)
        documented = re.findall(rf"^## ({program} .*)$", text, re.M)
        if sorted(actual) != sorted(documented):
            wrong.append(f"{page}.md has {documented}, and the program {actual}")
        for command in set(actual) & set(documented):
            wrong += compare_options(command, text, helped(command))
    status = re.findall(r"^ +(\d+)  ", helped("scitt-client").partition("Exit status:")[2], re.M)
    rows = [row[0] for row in table_rows(text, "Exit status")]
    if not status or status != rows:
        wrong.append(f"client.md has the exit statuses {rows}, and the program {status}")
    return wrong


def main():
    parser = argparse.ArgumentParser(description="Runs the commands that the website shows.")
    parser.add_argument("--bin", type=pathlib.Path)
    parser.add_argument("--system", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        programs = options.bin.absolute() if options.bin else pathlib.Path(directory, "bin")
        env = os.environ | {"PATH": f"{programs}:{os.environ['PATH']}", "CARGO_INSTALL_ROOT": str(programs.parent)}
        wrong = [] if options.bin else run_all(page_steps([INSTALL]), env)
        if not wrong:
            wrong = compare_help(env) + run_all(front_page(), env)
            for guide in GUIDES + (SYSTEM if options.system else []):
                wrong += run_all(page_steps(guide), env)
    for problem in wrong:
        print(f"\ntry_it: WRONG: {problem}", file=sys.stderr)
    if not wrong:
        print("\ntry_it: ok")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
