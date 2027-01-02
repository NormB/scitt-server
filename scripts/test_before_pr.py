# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Compares scripts/before-pr.sh with the workflows: each step that GitHub runs for a
pull request is a part of the script too, or stands here with the reason why not.

A step that is new, or that changed, fails. Look at whether the script does the same,
change it if not, then write the digest that the message names into STEPS.
"""

import hashlib
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts/before-pr.sh").read_text(encoding="utf-8")
SETUP = "no check: it gets the code, the tools or a cache"
REPORT = "no check: it shows or keeps a result"
# A job with one of these conditions runs for no pull request.
ELSEWHERE = ("github.event_name == 'push'", "github.event_name == 'schedule'", "github.ref == 'refs/heads/main'")

# (workflow, step): (digest, the part of before-pr.sh, or a reason with a colon)
STEPS = {
    ("ci.yml", "repository / actions/checkout"): ("ee0bc035", SETUP),
    ("ci.yml", "repository / Install the pinned tools"): ("f1ceafea", SETUP),
    ("ci.yml", "repository / Text, secrets, spelling, links, scripts, workflows and test vectors"): ("62c5b755", "repository"),
    # Only GitHub knows who signed a commit, and the title and the text of the pull request.
    ("ci.yml", "repository / Commit messages and sign-offs"): ("5df55804", "commit messages"),
    ("ci.yml", "repository / Does the change concern the Rust code?"): ("709ce29c", "no check: the script runs the Rust checks for each change"),
    ("ci.yml", "rust / actions/checkout"): ("aaccb973", SETUP),
    ("ci.yml", "rust / Install the toolchain and the pinned tools"): ("d8ce717e", SETUP),
    ("ci.yml", "rust / Swatinem/rust-cache"): ("4e70f523", SETUP),
    ("ci.yml", "rust / Format, clippy, documentation, tests, oldest Rust, cargo-deny"): ("85f16345", "rust"),
    ("ci.yml", "openssl / actions/checkout"): ("aaccb973", SETUP),
    ("ci.yml", "openssl / Install the toolchain"): ("b27cbaf0", SETUP),
    ("ci.yml", "openssl / Swatinem/rust-cache"): ("4e70f523", SETUP),
    ("ci.yml", "openssl / Clippy, tests and the oldest Rust with the library on OpenSSL"): ("7f4936f5", "openssl"),
    ("codeql.yml", "analyze / actions/checkout"): ("aaccb973", SETUP),
    ("codeql.yml", "analyze / github/codeql-action/init"): ("c4c94c49", "only GitHub: CodeQL is not installed here"),
    ("codeql.yml", "analyze / github/codeql-action/analyze"): ("0918508d", "only GitHub: CodeQL is not installed here"),
    ("docs.yml", "commands / actions/checkout"): ("aaccb973", SETUP),
    ("docs.yml", "commands / Install the toolchain"): ("eddc1eac", SETUP),
    # Without --system: those steps change the machine, so only GitHub runs them.
    ("docs.yml", "commands / Run them"): ("e2a91509", "commands of the docs"),
    ("docs.yml", "commands / The site names the newest versions"): ("88e93d3c", "no check: it does not run for a pull request"),
    ("fuzz.yml", "fuzz / actions/checkout"): ("aaccb973", SETUP),
    ("fuzz.yml", "fuzz / Install the nightly toolchain and cargo-fuzz"): ("3472a3e1", SETUP),
    ("fuzz.yml", "fuzz / Run every target"): ("fef4a724", "fuzz"),
    ("fuzz.yml", "fuzz / Keep the input that failed"): ("4ccc9f18", REPORT),
    ("interop-ccf.yml", "ccf / actions/checkout"): ("aaccb973", SETUP),
    ("interop-ccf.yml", "ccf / Install the toolchain"): ("b27cbaf0", SETUP),
    ("interop-ccf.yml", "ccf / Build and start the service, register statements, test conformance"): ("3dae3ca9", "only GitHub: it needs an x86-64 processor"),
    ("interop.yml", "interop / actions/checkout"): ("aaccb973", SETUP),
    ("interop.yml", "interop / Install the toolchain"): ("b27cbaf0", SETUP),
    ("interop.yml", "interop / Swatinem/rust-cache"): ("9c52798a", SETUP),
    ("interop.yml", "interop / Fetch the vectors of other projects and test against them"): ("b51d8705", "interop"),
    ("interop.yml", "openssl / actions/checkout"): ("aaccb973", SETUP),
    ("interop.yml", "openssl / Install the toolchain"): ("b27cbaf0", SETUP),
    ("interop.yml", "openssl / Swatinem/rust-cache"): ("9c52798a", SETUP),
    ("interop.yml", "openssl / The same tests with the library on OpenSSL"): ("c486db1c", "interop (openssl)"),
    ("osv-scanner.yml", "scan / actions/checkout"): ("aaccb973", SETUP),
    ("osv-scanner.yml", "scan / Scan every lock file"): ("035f4bf5", "known vulnerabilities"),
    ("osv-scanner.yml", "scan / Show the findings"): ("955e4cbb", REPORT),
    ("osv-scanner.yml", "scan / Send them to code scanning"): ("84a225cb", REPORT),
    ("pages.yml", "build / actions/checkout"): ("aaccb973", SETUP),
    ("pages.yml", "build / Install Zola"): ("a5db242a", SETUP),
    ("pages.yml", "build / Build and check"): ("6978efd2", "website"),
    ("pages.yml", "build / Every crate version the site names is on crates.io"): ("451c1ce1", "website"),
    ("pages.yml", "build / Keep the result for the next job"): ("e629a3c8", REPORT),
    ("programs.yml", "build / actions/checkout"): ("aaccb973", SETUP),
    ("programs.yml", "build / Install the toolchain"): ("b27cbaf0", SETUP),
    ("programs.yml", "build / Build scitt-server"): ("dbac580d", "programs"),
    ("programs.yml", "build / Build scitt-client"): ("a5d0bf77", "programs"),
    ("programs.yml", "build / Unpack the archives and use the programs"): ("8254ed75", "programs"),
    ("programs.yml", "build / actions/upload-artifact"): ("6a12d129", REPORT),
    ("programs.yml", "build / actions/upload-artifact 2"): ("97e25090", REPORT),
    ("programs.yml", "build / actions/upload-artifact 3"): ("b9235ab4", REPORT),
    ("programs.yml", "macos / actions/checkout"): ("aaccb973", SETUP),
    ("programs.yml", "macos / Install the toolchain"): ("b27cbaf0", SETUP),
    ("programs.yml", "macos / Run the tests of scitt-client, with a service"): ("e5b41042", "only GitHub: it needs macOS"),
    ("programs.yml", "macos / Build scitt-client"): ("a5d0bf77", "only GitHub: it needs macOS"),
    ("programs.yml", "macos / Unpack the archive and use the program"): ("6368e3e8", "only GitHub: it needs macOS"),
    ("programs.yml", "macos / actions/upload-artifact"): ("97e25090", REPORT),
    ("programs.yml", "image / actions/checkout"): ("aaccb973", SETUP),
    ("programs.yml", "image / actions/download-artifact"): ("dcaa7009", SETUP),
    ("programs.yml", "image / Put the image for both platforms together"): ("0ec46213", "only GitHub: it needs the programs for both processors"),
    ("programs.yml", "image / actions/upload-artifact"): ("6551c75a", REPORT),
    ("programs.yml", "try-image / actions/checkout"): ("aaccb973", SETUP),
    ("programs.yml", "try-image / actions/download-artifact"): ("52f513f4", SETUP),
    ("programs.yml", "try-image / actions/download-artifact 2"): ("0e67e500", SETUP),
    ("programs.yml", "try-image / Run it as the README says, confined"): ("19945c88", "only GitHub: it needs the image for both processors"),
    ("programs.yml", "systemd / actions/checkout"): ("aaccb973", SETUP),
    ("programs.yml", "systemd / actions/download-artifact"): ("52f513f4", SETUP),
    ("programs.yml", "systemd / Start a log and a witness that signs for it"): ("3ecc3481", "only GitHub: it needs a machine that is thrown away"),
    ("release-log.yml", "test / actions/checkout"): ("aaccb973", SETUP),
    ("release-log.yml", "test / Releases, jobs at once, killed jobs, old and changed states"): ("a9cfb9e7", "release log"),
    ("release-log.yml", "test / A log that was quiet for forty days"): ("4c74937e", "only GitHub: it sets the clock of the machine"),
}


def steps(text):
    """("job / name", digest) of each step that a pull request runs. A name that a job has
    twice gets a number."""
    for job in re.split(r"^  (?=[\w-]+:$)", text.split("\njobs:\n", 1)[1], flags=re.M)[1:]:
        condition = re.search(r"^    if: (.*)$", job, re.M)
        if condition and any(one in condition[1] for one in ELSEWHERE):
            continue
        seen = {}
        for step in re.split(r"^      - ", job.split("    steps:\n", 1)[1], flags=re.M)[1:]:
            # Not the comments, and not the commit of an action, which Dependabot moves.
            plain = re.sub(r"^\s*#.*\n|@[0-9a-f]{40}.*", "", step, flags=re.M)
            name = re.match(r"(?:name|uses): (.*)", plain)[1]
            seen[name] = seen.get(name, 0) + 1
            if seen[name] > 1:
                name = f"{name} {seen[name]}"
            yield f"{job.split(':')[0]} / {name}", hashlib.sha256(plain.strip().encode()).hexdigest()[:8]


def pull_request(text):
    """Whether a workflow runs for pull requests, and for which paths (None: all)."""
    triggers = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    found = re.search(r"^  pull_request:\n((?:    .*\n?)*)", triggers + "\n", re.M)
    if not found:
        return False, None
    return True, re.findall(r"'([^']+)'", found[1]) or None


def matches(pattern, path):
    """A path pattern of GitHub, of the forms that are used here."""
    form = re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.fullmatch(form, path) is not None


WORKFLOWS = {path.name: path.read_text(encoding="utf-8") for path in sorted((ROOT / ".github/workflows").glob("*.yml"))}


class BeforePr(unittest.TestCase):
    def test_each_step_of_a_pull_request_is_here(self):
        there = {}
        for name, text in WORKFLOWS.items():
            if pull_request(text)[0]:
                there.update({(name, step): digest for step, digest in steps(text)})
        self.assertGreater(len(there), 20, "the workflows were not read")
        self.assertEqual(there, {step: digest for step, (digest, _) in STEPS.items()})

    def test_each_part_that_is_named_exists(self):
        parts = set(re.findall(r'^\s*part "([^"]+)"', SCRIPT, re.M))
        for step, (_, where) in STEPS.items():
            with self.subTest(step=step):
                self.assertTrue(":" in where or where in parts, where)

    def test_a_part_runs_for_each_file_that_its_workflow_runs_for(self):
        conditions = {}
        for form, body in re.findall(r"^if touches '([^']+)'; then\n((?:  .*\n)+)fi$", SCRIPT, re.M):
            conditions.update({part: form for part in re.findall(r'part "([^"]+)"', body)})
        self.assertEqual(set(conditions), {"interop", "interop (openssl)", "programs", "commands of the docs", "fuzz", "release log"})
        files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
        for (workflow, _), (_, where) in STEPS.items():
            if where not in conditions:
                continue
            paths = pull_request(WORKFLOWS[workflow])[1]
            self.assertIsNotNone(paths, f"{workflow} runs for each change")
            for path in files:
                if any(matches(pattern, path) for pattern in paths):
                    self.assertRegex(path, conditions[where], f"{workflow} runs for it, and the part {where!r} does not")

    def test_a_new_step_and_a_changed_one_are_seen(self):
        text = "\njobs:\n  one:\n    steps:\n      - name: A\n        run: a\n      - uses: x/y@" + "0" * 40 + " # v1\n"
        before = dict(steps(text))
        self.assertEqual(set(before), {"one / A", "one / x/y"})
        self.assertEqual(before, dict(steps(text.replace("0" * 40 + " # v1", "1" * 40 + " # v2"))))
        self.assertNotEqual(before, dict(steps(text.replace("run: a", "run: a && b"))))
        self.assertNotEqual(before, dict(steps(text + "      - name: B\n        run: b\n")))


if __name__ == "__main__":
    unittest.main()
