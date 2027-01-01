# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of release_log.py with the published programs, a git repository on this machine in place
of GitHub's, and directories in place of its releases.

  test_release_log.py              loads the programs, as the action does
  BIN=DIR test_release_log.py      uses those in DIR
  CLOCK=1 test_release_log.py      also sets the clock of this machine with sudo: for CI only
"""

import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_log  # noqa: E402
from release_log import CHECKPOINT, RECEIPT, SUMS, Refused  # noqa: E402

REPO = "someone/app"


class Killed(BaseException):
    """The job ended here, and did nothing more."""


class Fake(release_log.GitHub):
    """Releases are directories, and the branch is in a bare repository."""

    def __init__(self, root):
        super().__init__(REPO, "no-token")
        self.root, self.git_env, self.apart, self.at_upload = root, None, 0, None

    remote = property(lambda self: str(self.root / "remote.git"))

    def releases(self):
        found = []
        for path in sorted((self.root / "releases").iterdir(), key=lambda path: path.stat().st_mtime_ns, reverse=True):
            assets = [{"name": file.name, "path": file} for file in sorted(path.iterdir())]
            at = str(path.stat().st_mtime_ns)
            found.append({"tag_name": path.name.replace("%2F", "/"), "assets": assets, "created_at": at,
                          "immutable": path.name.startswith("immutable"),
                          "draft": path.name.startswith("draft"), "published_at": None if path.name.startswith("draft") else at})
        return found

    def download(self, asset, path):
        shutil.copyfile(asset["path"], path)

    def upload(self, tag, files):
        if self.at_upload:
            self.at_upload()
        for file in files:
            target = self.root / "releases" / tag.replace("/", "%2F") / file.name
            if target.exists():
                raise AssertionError(f"{target} would be written over")
            shutil.copyfile(file, target)

    def time(self):
        return time.time() + self.apart


class Releases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        release_log.PATIENCE, release_log.SETTLED = (1, 0), (5, 0.5)
        cls.shared = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.shared.cleanup)
        shared = pathlib.Path(cls.shared.name)
        cls.bin = pathlib.Path(os.environ["BIN"]) if "BIN" in os.environ else release_log.programs(shared)
        release_log.make(REPO, shared / "home", "release-log", cls.bin)
        cls.home = shared / "home"
        cls.secret = (cls.home / "secret.json").read_text()

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        (self.root / "releases").mkdir()
        self.git("init", "--quiet", "--bare", self.root / "remote.git", at=self.root)
        self.git("push", "--quiet", self.root / "remote.git", "release-log", at=self.home / "branch")
        self.github = Fake(self.root)

    def git(self, *words, at=None):
        return subprocess.run(
            ["git", "-c", "user.name=someone", "-c", "user.email=someone@localhost", "-C", str(at or self.root / "remote.git"),
             *map(str, words)], check=True, capture_output=True, text=True, errors="replace").stdout.strip()

    def release(self, tag, **files):
        directory = self.root / "releases" / tag.replace("/", "%2F")
        directory.mkdir()
        for name, text in files.items():
            (directory / name).write_text(text)
        return directory

    def add(self, tag, push=None, secret=None, github=None):
        """One job. What it printed comes back."""
        said = io.StringIO()
        with tempfile.TemporaryDirectory(dir=self.root) as work, contextlib.redirect_stdout(said):
            log = release_log.Log(github or self.github, secret or self.secret, tag, "release-log", pathlib.Path(work), self.bin)
            if push:
                really = log.push
                log.push = lambda before: push(really, before)
            log.add()
        return said.getvalue()

    def refused(self, tag, words, **options):
        before = self.tip()
        with self.assertRaisesRegex(Refused, words):
            self.add(tag, **options)
        self.assertEqual(self.tip(), before)

    def tip(self):
        return self.git("rev-parse", "release-log")

    def entries(self):
        """How many entries the branch has, after a check by somebody with its public keys alone."""
        with tempfile.TemporaryDirectory() as name:
            self.git("clone", "--quiet", "--branch", "release-log", self.root / "remote.git", name, at=self.root)
            said = subprocess.run([self.bin / "scitt-server", "verify", "--from", f"{name}/files", "--checkpoint-key",
                                   self.home / "public-keys/checkpoint-public-keys.txt"], capture_output=True, text=True)
            self.assertEqual(said.returncode, 0, said.stderr)
            return int(said.stdout.split(", ")[1].split()[0])

    def checked(self, directory):
        """What a user does, with the two public keys."""
        keys = self.home / "public-keys"
        said = subprocess.run(
            [self.bin / "scitt-client", "verify", "--statement", directory / RECEIPT, "--file", directory / SUMS, "--issuer-key",
             keys / "issuer-public-key.pem", "--service-key", keys / "receipt-public-key.pem"], capture_output=True, text=True)
        files = subprocess.run(["sha256sum", "--check", "--strict", SUMS], cwd=directory, capture_output=True)
        return said.returncode == 0 and "registered" in [one["what"] for one in json.loads(said.stdout)["proven"]] \
            and files.returncode == 0

    def change(self, path, change):
        """Somebody with write access, and without the keys."""
        with tempfile.TemporaryDirectory() as name:
            self.git("clone", "--quiet", "--branch", "release-log", self.root / "remote.git", name, at=self.root)
            file = pathlib.Path(name) / path
            file.write_bytes(change(file.read_bytes()))
            release_log.commit(name, "A change")
            self.git("push", "--quiet", "origin", "release-log", at=name)

    def test_releases_one_after_the_other(self):
        first, second = self.release("v1", app="one"), self.release("a b/v2+ö", app="two", other="three")
        self.add("v1")
        self.assertIn("--subject: https://github.com/someone/app/releases/tag/a%20b/v2%2B%C3%B6", self.add("a b/v2+ö"))
        self.assertEqual(self.entries(), 4)
        for directory in (first, second):
            self.assertTrue(self.checked(directory))
            self.assertTrue((directory / CHECKPOINT).exists())
        before = self.tip()
        self.assertIn("already", self.add("v1"))
        self.assertEqual(self.tip(), before)

    def test_no_private_key_is_in_the_branch(self):
        self.release("v1", app="one")
        self.add("v1")
        text = self.git("grep", "--text", "-h", "", "release-log")
        for name in release_log.PRIVATE:
            for line in json.loads(self.secret)["keys"][name].splitlines():
                if not line.startswith("-----"):
                    self.assertNotIn(line, text)
        self.assertEqual(self.git("ls-tree", "--name-only", "release-log").split(),
                         ["README.md", "files", "keys", "log.anchor", "receipts"])

    def test_new_writes_every_file_for_its_owner_only(self):
        home, made = self.root / "home", []
        really = {name: getattr(release_log, name) for name in ("programs", "compare_clock")}
        opened = pathlib.Path.write_text

        def write_text(path, *arguments, **options):
            done = opened(path, *arguments, **options)
            made.append((path.name, path.stat().st_mode & 0o077))  # before any chmod
            return done

        before, arguments = os.umask(0o022), sys.argv
        release_log.programs, release_log.compare_clock = lambda _: self.bin, lambda _: None
        pathlib.Path.write_text = write_text
        sys.argv = ["release_log.py", "new", "--files-only", "--repo", REPO, "--home", str(home), "--tags", "v*"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(release_log.main(), 0)
        finally:
            os.umask(before)
            sys.argv, pathlib.Path.write_text = arguments, opened
            for name, function in really.items():
                setattr(release_log, name, function)
        self.assertIn(("secret.json", 0), made)
        files = [home, *home.rglob("*")]
        self.assertIn(home / "operator-key.pem", files)
        self.assertEqual([str(path) for path in files if path.stat().st_mode & 0o077], [])

    def test_jobs_at_once_make_one_log(self):
        # The winner holds the lock of the branch for a while: the others are refused before it has moved.
        hook = self.root / "remote.git/hooks/reference-transaction"
        hook.write_text('#!/bin/sh\n[ "$1" != prepared ] || sleep 1\n')
        hook.chmod(0o755)
        tags = [f"v{number}" for number in range(4)]
        for tag in tags:
            self.release(tag, app=tag)
        together = threading.Barrier(len(tags))
        failed = []

        def first_wait(really, before, waited=set()):  # noqa: B006: one for all threads
            if threading.get_ident() not in waited:
                waited.add(threading.get_ident())
                together.wait(60)
            return really(before)

        def job(tag):
            try:
                with tempfile.TemporaryDirectory(dir=self.root) as work:
                    log = release_log.Log(Fake(self.root), self.secret, tag, "release-log", pathlib.Path(work), self.bin)
                    log.push = lambda before, really=log.push: first_wait(really, before)
                    log.add()
            except BaseException as error:  # noqa: BLE001: shown below
                failed.append(error)

        with contextlib.redirect_stdout(io.StringIO()) as said:
            threads = [threading.Thread(target=job, args=[tag]) for tag in tags]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(failed, [])
        self.assertGreaterEqual(said.getvalue().count("another job was faster"), 3)
        self.assertEqual(self.entries(), 2 + len(tags))
        for tag in tags:
            self.assertTrue(self.checked(self.root / "releases" / tag))

    def test_a_killed_job_is_run_again(self):
        def before_it(really, before):
            raise Killed

        def killed():
            raise Killed

        directory = self.release("v1", app="one")
        with self.assertRaises(Killed):
            self.add("v1", push=before_it)
        self.assertEqual((self.entries(), (directory / RECEIPT).exists()), (2, False))
        self.github.at_upload = killed
        with self.assertRaises(Killed):
            self.add("v1")
        self.assertEqual((self.entries(), (directory / RECEIPT).exists()), (3, False))
        # Until it is run again, nothing shows that the branch is the newest.
        self.release("v2", app="two")
        self.refused("v2", "no release has a release-log.checkpoint")
        self.github.at_upload = None
        self.add("v1")
        self.add("v2")
        self.assertTrue(self.checked(directory))
        self.assertEqual(self.entries(), 4)

    def test_an_older_state_is_refused(self):
        states = []
        for tag in ("v1", "v2", "v3"):
            states.append(self.tip())
            self.release(tag, app=tag)
            self.add(tag)
        newest = self.tip()
        self.release("v4", app="four")
        for state in states:
            self.git("update-ref", "refs/heads/release-log", state)
            self.refused("v4", "OLDER STATE OF THE LOG")
            self.assertFalse((self.root / "releases/v4" / RECEIPT).exists())
        self.git("update-ref", "refs/heads/release-log", newest)
        self.add("v4")
        self.assertEqual(self.entries(), 6)

    def test_an_old_state_as_a_new_commit_is_refused_and_reverted(self):
        """What is left to somebody with write access when the rule of the branch forbids a forced push."""
        self.release("v1", app="one")
        self.add("v1")
        old = self.tip()
        self.release("v2", app="two")
        self.add("v2")
        newest = self.tip()
        back = self.git("commit-tree", "-p", newest, "-m", "Old", f"{old}^{{tree}}", at=self.root / "remote.git")
        self.git("update-ref", "refs/heads/release-log", back)
        # Many drafts with an old checkpoint do not hide the one of the published release.
        for number in range(release_log.KNOWN + 1):
            shutil.copy(self.root / "releases/v1" / CHECKPOINT, self.release(f"draft{number}"))
        self.release("v3", app="three")
        self.refused("v3", "OLDER STATE OF THE LOG")
        with tempfile.TemporaryDirectory() as name:  # as the page says
            self.git("clone", "--quiet", "--branch", "release-log", self.root / "remote.git", name, at=self.root)
            self.git("revert", "--no-edit", f"{newest}..HEAD", at=name)
            self.git("push", "--quiet", "origin", "release-log", at=name)
        self.add("v3")
        self.assertEqual(self.entries(), 5)

    def test_the_second_release_waits_for_the_first(self):
        self.release("v1", app="one")
        self.add("v1")
        place = self.root / "releases/v1" / CHECKPOINT
        place.rename(self.root / "kept")
        self.release("v2", app="two")
        self.github.looked = 0
        really = self.github.releases

        def releases():
            self.github.looked += 1
            if self.github.looked == 3:  # its own release, then the first look for a checkpoint
                (self.root / "kept").rename(place)
            return really()

        self.github.releases = releases
        self.add("v2")
        self.assertEqual(self.entries(), 4)

    def test_keys_go_only_where_the_tags_alone_can_use_them(self):
        tags = [{"name": "v*", "type": "tag"}]
        custom = {"protected_branches": False, "custom_branch_policies": True}
        cases = [(None, [], True), (custom, tags, True), (None, [{"name": "v*", "type": "branch"}], False),
                 (custom, [*tags, {"name": "*", "type": "tag"}], False), ("everybody", [], True), ("stays open", [], False)]
        for policy, there, good in cases:
            with self.subTest(policy=policy, there=there):
                given = []
                github = self.settings(policy, list(there))
                must = release_log.must
                release_log.must = lambda what, *words, **options: given.append(words) or ""
                try:
                    if good:
                        release_log.set_up(github, self.home, "release-log", ["v*"])
                    else:
                        self.assertRaisesRegex(Refused, "No key was given", release_log.set_up, github, self.home, "release-log", ["v*"])
                finally:
                    release_log.must = must
                self.assertEqual(len(given), int(good))

    def settings(self, policy, there):
        """The settings of a repository, as far as set_up asks for them."""
        github, kept = self.github, {"policy": policy}

        def policy_of():
            return None if isinstance(kept["policy"], str) else kept["policy"]

        def api(*words, data=None, **_):
            path, answer = words[-1], {}
            if "deployment-branch-policies" in path:
                if data:
                    there.append(data)
                answer = {"branch_policies": there}
            elif path.endswith("/environments/release-log"):
                if data and policy != "stays open":
                    kept["policy"] = data["deployment_branch_policy"]
                answer = {"deployment_branch_policy": policy_of()}
            elif "/environments?" in path:
                found = {"name": "release-log", "deployment_branch_policy": policy_of()}
                answer = {"environments": [found] if kept["policy"] else []}
            elif "rulesets?" in path:
                answer = []
            return json.dumps(answer).encode()

        github.api = api
        return github

    def test_two_versions_are_refused(self):
        empty = self.tip()
        self.release("v1", app="one")
        self.add("v1")
        (self.root / "releases/v1").rename(self.root / "kept")
        self.git("update-ref", "refs/heads/release-log", empty)
        self.release("v2", app="two")
        self.add("v2")  # nobody remembers v1
        (self.root / "kept").rename(self.root / "releases/v1")
        self.release("v3", app="three")
        self.refused("v3", "TWO VERSIONS")

    def test_changed_files_of_a_release_are_refused(self):
        directory = self.release("v1", app="one")
        self.add("v1")
        (directory / "app").write_text("another one")
        self.assertFalse(self.checked(directory))
        self.refused("v1", "app is not the file that SHA256SUMS of the release names")
        for name in (SUMS, RECEIPT, CHECKPOINT):  # and the one who did it is thorough
            (directory / name).unlink()
        self.release("v2", app="two")
        self.refused("v1", "no release has a|NOT THOSE THAT WERE REGISTERED")

    def test_a_list_for_other_files_is_refused(self):
        first, second = self.release("v1", app="one"), self.release("v2", app="two")
        self.add("v1")
        self.add("v2")
        for name in (SUMS, RECEIPT):
            (second / name).unlink()
        (second / "app").write_text("changed")
        self.refused("v2", "NOT THOSE THAT WERE REGISTERED")
        # The entry of another release is not taken for this one, also if its files are the same.
        receipt = "receipts/v2.scitt"
        self.change(receipt, lambda _: (first / RECEIPT).read_bytes())
        (second / "app").write_text("one")
        self.refused("v2", "it is about .*/v1")

    def test_a_branch_that_somebody_changed_is_refused(self):
        self.release("v1", app="one")
        self.add("v1")
        good = self.tip()
        self.release("v2", app="two")
        cases = {
            "files/tlog/1/statements/0": lambda data: data[:-900] + bytes([data[-900] ^ 1]) + data[-899:],
            "files/tlog/1/checkpoint": lambda data: data.replace(b"\n3\n", b"\n2\n"),
            "log.anchor": lambda data: b"".join(data.splitlines(keepends=True)[:-1]),
        }
        for path, change in cases.items():
            with self.subTest(path=path):
                self.change(path, change)
                self.refused("v2", "not a good log|takes nothing new|OLDER STATE")
                self.git("update-ref", "refs/heads/release-log", good)

    def test_a_list_of_the_project_is_taken_and_checked(self):
        directory = self.release("v1", app="one", extra="x")
        line = subprocess.run(["sha256sum", "--binary", "app"], cwd=directory, capture_output=True, text=True).stdout
        (directory / SUMS).write_text(line)
        self.assertIn("does not name extra", self.add("v1"))
        self.assertEqual((directory / SUMS).read_text(), line)
        for number, (text, words) in enumerate([(line.replace("app", "../app"), "has no such file"), ("", "names no file")]):
            self.release(f"w{number}", app="one", SHA256SUMS=text)
            self.refused(f"w{number}", words)
        self.release("nothing")
        self.refused("nothing", "has no files")

    def test_an_immutable_release_is_refused_before_it_is_registered(self):
        self.release("immutable1", app="one")
        self.refused("immutable1", "no file can be added, and nothing was registered")
        (self.root / "releases/immutable1").rename(self.root / "releases/v1")  # as it was as a draft
        self.add("v1")
        self.assertEqual(self.entries(), 3)

    def test_the_pages_of_a_list(self):
        for text, pages in [(b"", []), (b"[]", [[]]), (b"[1,2]\n[3]\n", [[1, 2], [3]]), (b'{"a":[1]}{"a":[2]}', [{"a": [1]}, {"a": [2]}])]:
            self.github.api = lambda *_, text=text: text
            self.assertEqual(list(self.github.pages("releases")), pages)

    def test_no_right_to_push(self):
        self.release("v1", app="one")
        hook = self.root / "remote.git/hooks/pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        self.refused("v1", "did not take the entry, so nothing was registered")
        self.assertFalse((self.root / "releases/v1" / RECEIPT).exists())

    @unittest.skipUnless("CLOCK" in os.environ, "it changes the clock of this machine")
    def test_forty_quiet_days(self):
        def days(number):
            subprocess.run(["sudo", "date", "--set", f"@{time.time() + number * 86400:.0f}"], check=True, capture_output=True)

        first, second = self.release("v1", app="one"), self.release("v2", app="two")
        self.add("v1")
        days(40)
        try:
            self.add("v2")
        finally:
            days(-40)
        times = []
        for directory in (first, second):
            said = subprocess.run(
                [self.bin / "scitt-client", "verify", "--statement", directory / RECEIPT, "--file", directory / SUMS,
                 "--issuer-key", self.home / "public-keys/issuer-public-key.pem",
                 "--service-key", self.home / "public-keys/receipt-public-key.pem"], capture_output=True, text=True, check=True)
            times.append(json.loads(said.stdout)["issued_at"])
        self.assertGreater(times[1] - times[0], 39 * 86400)

    def test_a_wrong_clock_and_a_bad_secret(self):
        self.release("v1", app="one")
        self.github.apart = -600
        self.refused("v1", "600 seconds apart")
        for secret in ("{}", "nonsense PRIVATE", '{"log": {}, "keys": {"issuer-key.pem": "PRIVATE"}}'):
            with self.assertRaisesRegex(Refused, "secret RELEASE_LOG_KEYS") as raised:
                self.add("v1", secret=secret)
            self.assertNotIn("PRIVATE", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
