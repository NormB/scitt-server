# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Runs the commands that the website shows, as a reader would, and compares
what they print with what the pages say.

  try_it.py                 installs the programs as docs/install.md says, then
                            runs the guides
  try_it.py --bin DIR       leaves out the installation and uses those in DIR
  try_it.py --system        also the steps that install a program for everybody,
                            and the guides that set up a systemd service and a
                            container. They use sudo and Docker, and change this
                            machine: for CI only. The guides then run with the
                            programs that the first one installs, as for a reader

A guide is a page in website/content/docs. Each ```sh block is a step. It runs in
a bash of its own, in one directory for all pages of a guide, so a step cannot use
a variable of another one. A ```text block after a step is what it prints on
standard output: `<words>` stands for any text on a line, and a line with only `…`
for any number of lines. A step without one must print nothing there, so a page
cannot leave out what its reader will see. A comment before a block says what is
special:

  <!-- docs-test: skip REASON -->        never run
  <!-- docs-test: system -->             it uses sudo: run only with --system
  <!-- docs-test: exit 4 -->             the step ends with this status
  <!-- docs-test: stderr -->             the text is what it prints on standard error
  <!-- docs-test: both -->               the text is what it prints on both
  <!-- docs-test: background WORDS -->   keeps running; wait until it prints WORDS
  <!-- docs-test: stop -->               stop all that runs in the background first
  <!-- docs-test: file PATH -->          save the block as PATH, with sudo. It is in
                                         the directory of the guide unless it is whole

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
import textwrap
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "website/content/docs"

# The guides: pages that go on from each other, in their order.
GUIDES = [
    ["getting-started", "first-statement", "errors", "keys", "receipts", "client", "server", "agents", "http-api",
     "checkpoints", "post-quantum", "policy", "backup", "monitoring", "change-keys", "witness", "witnesses", "proofs", "copies", "restore", "limits"],
    ["tls"],
    ["issuer-certificates"],
    ["signers"],
    ["personal-data"],
    # They register statements, and the pages of the first guide count the entries.
    ["getting-started", "first-statement", "captures", "lists", "your-program", "release", "keep"],
]
SYSTEM = [["systemd"], ["container"]]
# Pages whose commands all have a reason not to run.
UNTESTED = ["release-log", "upgrade"]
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
    system: bool = False
    stop: bool = False
    stderr: bool = False
    both: bool = False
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
                case ("stop" | "stderr" | "both" | "system"), "":
                    setattr(step, word, True)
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
            subprocess.run(["sudo", "tee", step.path], cwd=self.work, input=step.code + "\n", stdout=subprocess.DEVNULL, text=True, check=True)
        elif step.background:
            self.start(step)
        else:
            errors = subprocess.PIPE if step.stderr else subprocess.STDOUT if step.both else None
            process = self.bash(step.code, stdout=subprocess.PIPE, stderr=errors)
            printed, errors = process.communicate(timeout=1800)
            print(printed, errors or "", flush=True)
            if step.stderr:
                printed = errors
            if process.returncode != step.exit:
                raise Wrong(f"{step.place}: ended with status {process.returncode}, not {step.exit}")
            if step.expected is None and printed.strip():
                self.wrong.append(f"{step.place}: the page does not show that it prints\n{printed}")
            if step.expected is not None and not matches(step.expected, printed):
                self.wrong.append(f"{step.place}: expected\n{step.expected}\nand it printed\n{printed}")


def run_all(steps, env):
    """Runs steps in a new directory. Returns what is wrong."""
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory, "work")
        work.mkdir()
        reader = Reader(work, env)
        try:
            for step in steps:
                reader.run(step)
        except (Wrong, subprocess.SubprocessError) as error:
            reader.wrong.append(str(error))
        finally:
            reader.stop()
        return reader.wrong


def page_steps(names, system=False):
    steps = [step for name in names for step in read_steps(name, (DOCS / f"{name}.md").read_text(encoding="utf-8"))]
    for step in steps:
        step.skip |= step.system and not system
        # Some runners of GitHub have a proxy of their own at 127.0.0.2:443, so nothing
        # else can have port 443 of every address there.
        step.code = step.code.replace("0.0.0.0:443", "127.0.0.1:443")
        step.expected = step.expected and step.expected.replace("0.0.0.0:443", "127.0.0.1:443")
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


def compare_example(command, helped, guide):
    """What is wrong with the example at the end of a help text, a line each."""
    example = helped.partition("\nExample:\n")[2].partition("\n\n")[0]
    if example and textwrap.dedent(example).strip() not in guide:
        yield f"{command}: getting-started.md does not have the example of its help"


def compare_help(env):
    """Compares the pages `server` and `client` with the programs."""
    wrong = []
    guide = (DOCS / "getting-started.md").read_text(encoding="utf-8")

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
            wrong += compare_example(command, helped(command), guide)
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
        wrong = [] if options.bin else run_all(page_steps([INSTALL], options.system), env)
        if not wrong:
            wrong = compare_help(env)
            if options.system and not options.bin:
                # Not those of cargo: a reader has only what the pages install.
                env = dict(os.environ)
            for guide in GUIDES + (SYSTEM if options.system else []):
                wrong += run_all(page_steps(guide, options.system), env)
    for problem in wrong:
        print(f"\ntry_it: WRONG: {problem}", file=sys.stderr)
    if not wrong:
        print("\ntry_it: ok")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
