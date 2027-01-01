# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""A log for the releases of a project at GitHub, kept in a branch of it, without a server.

  release_log.py new --repo OWNER/REPO --home DIR --tags 'v*'
                        once, on a Linux machine with git and gh: makes the log and its keys
  release_log.py add    in a job, by the action beside this file: registers one release

The branch has the public files of the log, its anchor file, the receipts and the public keys.
Each job makes the log again from them, which checks every entry, adds its own entry, and pushes.
Only the push makes an entry count: git takes it from one of several jobs alone, and a receipt
leaves the job after it. Every release carries a checkpoint, which the next jobs compare with the
branch, so that an older state of the branch is refused.

https://scitt-server.com/docs/release-log/ says what it proves, and what it does not.
"""

import argparse
import base64
import contextlib
import email.utils
import hashlib
import io
import json
import os
import pathlib
import platform
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

PROGRAMS = {
    "scitt-server": ("0.5.0", {
        "aarch64": "139c85ec547543108c960acb8a60abb0de8dff722aa1014f4208933ae1714439",
        "x86_64": "f72ee344a5bf709adc4779b38b07ebb222e2818237f5f0e2c26f37341fba7745",
    }),
    "scitt-client": ("0.6.0", {
        "aarch64": "f1db3db4b9e808bd8a798b3dfe1ce6aef1a7eae9596fc6552cf14915738ca1c8",
        "x86_64": "ab5f2ea635fba347a136d41d4558f842cf46fecf4b1c3b4d6895e0858f69da13",
    }),
}
SUMS, RECEIPT, CHECKPOINT = "SHA256SUMS", "SHA256SUMS.scitt", "release-log.checkpoint"
ENVIRONMENT, SETTING = "release-log", "RELEASE_LOG_KEYS"
PRIVATE = ["issuer-key.pem", "receipt-key.pem", "checkpoint-key.pem"]
PUBLIC = ["issuer-public-key.pem", "receipt-public-key.pem", "checkpoint-public-keys.txt"]
KNOWN = 20  # how many checkpoints of published releases are compared, and of drafts
ROUNDS = 20
PATIENCE = (6, 10)  # how often, and after how many seconds, the checkpoints are looked for again
SETTLED = (5, 2)  # how often, and after how many seconds, a branch that took no push is looked at
START = 300  # seconds that the log may take to start
CLOCK = 300  # seconds


class Refused(Exception):
    """Something that a person has to look at."""


def run(*command, **options):
    """Runs a program, and gives what it printed on both outputs."""
    done = subprocess.run([str(word) for word in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace", **options)
    return done.returncode, done.stdout


def must(what, *command, **options):
    status, text = run(*command, **options)
    if status:
        raise Refused(f"{what}:\n{text.strip()}")
    return text


def programs(directory):
    """Loads the two published programs, and compares them with the checksums above."""
    machine = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())
    if platform.system() != "Linux" or machine not in ("x86_64", "aarch64"):
        raise Refused(f"this needs Linux on x86_64 or arm64, and here is {platform.system()} on {machine}")
    for name, (version, sums) in PROGRAMS.items():
        file = f"{name}-{version}-{machine}-unknown-linux-musl"
        url = f"https://github.com/NormB/scitt-server/releases/download/{name}-v{version}/{file}.tar.gz"
        with urllib.request.urlopen(url, timeout=60) as answer:
            data = answer.read()
        if hashlib.sha256(data).hexdigest() != sums[machine]:
            raise Refused(f"{url} is not the file that this action was made for")
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            (directory / name).write_bytes(archive.extractfile(f"{file}/{name}").read())
        (directory / name).chmod(0o700)
    return directory


def git(directory, *words, env=None):
    # A link in the branch stays a text: it must not lead to another file of this machine.
    return run("git", "-c", "core.symlinks=false", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "user.name=release-log",
               "-c", "user.email=release-log@localhost", "-C", directory, *words, env=env)


def commit(directory, message):
    for words in (["add", "--all", "--force"], ["commit", "--quiet", "-m", message]):
        status, text = git(directory, *words)
        if status:
            raise Refused(f"git {words[0]} failed:\n{text}")


class GitHub:
    """What is asked of GitHub for one repository."""

    def __init__(self, repo, token):
        self.repo = repo
        self.hidden = []  # what a job has to hide beside the token itself
        self.env = dict(os.environ, GH_TOKEN=token, GIT_TERMINAL_PROMPT="0")
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        self.hidden.append(basic)
        # Not an argument: other programs on the machine can read those.
        self.git_env = dict(self.env, GIT_CONFIG_COUNT="1", GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {basic}",
                            GIT_CONFIG_KEY_0=f"http.{self.server}/.extraheader")

    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")

    @property
    def remote(self):
        return f"{self.server}/{self.repo}.git"

    def api(self, *words, into=subprocess.PIPE, data=None):
        if data is not None:
            words = ("--input", "-", *words)
        done = subprocess.run(["gh", "api", *words], stdout=into, stderr=subprocess.PIPE, env=self.env,
                              input=None if data is None else json.dumps(data).encode())
        if done.returncode:
            raise Refused(f"gh api {words[-1]}: {done.stderr.decode(errors='replace').strip()}")
        return done.stdout

    def pages(self, what):
        """Each page of a list. gh writes one after the other, and some versions join lists to one."""
        text, at, decoder = self.api("--paginate", f"repos/{self.repo}/{what}?per_page=100").decode(), 0, json.JSONDecoder()
        while text[at:].strip():
            page, length = decoder.raw_decode(text[at:].lstrip())
            at = len(text) - len(text[at:].lstrip()) + length
            yield page

    def releases(self):
        """All releases, with drafts: the token of a job that may write sees them."""
        return [release for page in self.pages("releases") for release in page]

    def release(self, tag):
        found = [release for release in self.releases() if release["tag_name"] == tag]
        if len(found) > 1:
            raise Refused(f"there are {len(found)} releases for the tag {tag}, drafts among them: delete all but one")
        if not found:
            raise Refused(f"there is no release for the tag {tag}")
        return found[0]

    def download(self, asset, path):
        with open(path, "wb") as file:
            self.api("-H", "Accept: application/octet-stream", f"repos/{self.repo}/releases/assets/{asset['id']}", into=file)

    def upload(self, tag, files):
        must("the files were not added to the release", "gh", "release", "upload", "--repo", self.repo, "--",
             tag, *files, env=self.env)

    @staticmethod
    def time():
        try:
            with urllib.request.urlopen(os.environ.get("GITHUB_API_URL", "https://api.github.com"), timeout=30) as answer:
                date = answer.headers["Date"]
        except urllib.error.HTTPError as error:  # it has the time too
            date = error.headers["Date"]
        return email.utils.parsedate_to_datetime(date).timestamp()


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        while part := file.read(1 << 20):
            digest.update(part)
    return digest.hexdigest()


def list_of(files, directory):
    """The SHA256SUMS of a release, and the names that it leaves out. One that is there is checked."""
    digests = {name: sha256(directory / name) for name in files}
    if SUMS not in digests:
        if not digests:
            raise Refused("the release has no files")
        return "".join(f"{digests[name]}  {name}\n" for name in sorted(digests)).encode(), []
    data = (directory / SUMS).read_bytes()
    listed = set()
    for line in data.decode().splitlines():
        digest, _, name = line.partition(" ")
        name = name[1:] if name[:1] in (" ", "*") else name
        if name not in digests:
            raise Refused(f"{SUMS} of the release names {name!r}, and the release has no such file")
        if digest.lower() != digests[name]:
            raise Refused(f"{name} is not the file that {SUMS} of the release names: one of them was changed")
        listed.add(name)
    if not listed:
        raise Refused(f"{SUMS} of the release names no file")
    return data, sorted(set(digests) - listed - {SUMS})


def compare_clock(github):
    """A log keeps the time of its entries for ever, and takes nothing older than its newest one."""
    away = abs(time.time() - github.time())
    if away > CLOCK:
        raise Refused(f"the clock of this machine and that of GitHub are {away:.0f} seconds apart: put it right first")


class Log:
    """One run of `add`: the release TAG, and a directory for what it needs."""

    def __init__(self, github, secret, tag, branch, work, bin_dir):
        self.github, self.tag, self.branch, self.work, self.bin = github, tag, branch, work, bin_dir
        try:
            kept = json.loads(secret)
            self.about = kept["log"]
            (work / "keys").mkdir()
            for name in PRIVATE + PUBLIC:
                (work / "keys" / name).write_text(kept["keys"][name])
                (work / "keys" / name).chmod(0o600)
        except (ValueError, KeyError, TypeError) as error:
            # Without its text: that could have a part of the secret.
            raise Refused(f"the secret {SETTING} is empty or not what `release_log.py new` made ({type(error).__name__}). "
                          f"Does the job have `environment: {ENVIRONMENT}`, and may this tag use it?") from None
        self.subject = self.about["subjects"] + urllib.parse.quote(tag, safe="/")
        self.state = work / "state"
        self.saved = f"receipts/{urllib.parse.quote(tag, safe='')}.scitt"

    def key(self, name):
        return self.work / "keys" / name

    def client(self, what, *words):
        return must(what, self.bin / "scitt-client", *words)

    def fetch(self):
        """The newest state of the branch."""
        shutil.rmtree(self.state, ignore_errors=True)
        self.state.mkdir()
        git(self.state, "init", "--quiet")
        status, text = git(self.state, "fetch", "--quiet", "--depth", "1", self.github.remote,
                           f"refs/heads/{self.branch}", env=self.github.git_env)
        if status:
            raise Refused(f"the branch {self.branch} cannot be read:\n{text}")
        git(self.state, "checkout", "--quiet", "--detach", "FETCH_HEAD")
        return git(self.state, "rev-parse", "HEAD")[1].strip()

    def known(self):
        """The checkpoints that the newest releases carry, as files. Drafts are counted apart: whoever
        makes many of them, which nobody sees, must not hide the published ones."""
        found, releases = [], self.github.releases()
        for draft in (False, True):
            some = [release for release in releases if release["draft"] == draft
                    and CHECKPOINT in [asset["name"] for asset in release["assets"]]]
            some.sort(key=lambda release: release["published_at"] or release["created_at"], reverse=True)
            for release in some[:KNOWN]:
                asset = next(asset for asset in release["assets"] if asset["name"] == CHECKPOINT)
                file = self.work / f"known-{len(found)}"
                self.github.download(asset, file)
                if file.read_bytes().split(b"\n", 1)[0].decode(errors="replace") != self.about["origin"]:
                    print(f"The release {release['tag_name']} has a checkpoint of another log: it is left out")
                    continue
                found.append(file)
        return found

    def restore(self):
        """Makes the log again from the branch. That checks every entry, and each known checkpoint."""
        others = [file.name for file in (self.state / "receipts").glob("*.scitt") if f"receipts/{file.name}" != self.saved]
        known = self.known()
        for _ in range(PATIENCE[0]):
            if known or not others:
                break
            time.sleep(PATIENCE[1])  # the job of the first release of all is perhaps about to add its checkpoint
            known = self.known()
        if others and not known:
            raise Refused(f"the log has other releases, such as {others[0]}, and no release has a {CHECKPOINT}: nothing "
                          "shows that the branch is the newest state. If the job of that release failed, run it again. "
                          "Otherwise find out who deleted them")
        log = self.work / "log"
        shutil.rmtree(log, ignore_errors=True)
        log.mkdir(mode=0o700)
        for name in PRIVATE[1:] + PUBLIC[1:]:
            shutil.copy(self.key(name), log)
        status, text = run(
            self.bin / "scitt-server", "restore", "--data", log, "--from", self.state / "files", "--url", self.about["url"],
            "--anchor", self.state / "log.anchor", "--checkpoint-key", self.key("checkpoint-public-keys.txt"),
            *(word for file in known for word in ("--checkpoint", file)))
        if status == 3:
            raise Refused(f"THE BRANCH {self.branch} IS AN OLDER STATE OF THE LOG. Nothing was registered. Revert "
                          f"the commits that made it old, as https://scitt-server.com/docs/release-log/#put-it-right says:\n{text}")
        if status == 4:
            raise Refused(f"THE LOG HAS TWO VERSIONS. Nothing was registered. Somebody put an older state back and went on, "
                          f"or has the keys:\n{text}")
        if status:
            raise Refused(f"the branch {self.branch} is not a good log. Nothing was registered:\n{text}")
        return log

    @contextlib.contextmanager
    def service(self, log):
        """The log, on a port of this machine that nobody else has."""
        compare_clock(self.github)
        said = self.work / "serve.txt"
        with open(said, "w") as file:
            process = subprocess.Popen(
                [self.bin / "scitt-server", "serve", "--data", log, "--anchor", self.state / "log.anchor", "--plain-http",
                 "--listen", "127.0.0.1:0", "--confirm-clock"], stdout=file, stderr=file)
        try:
            address, end = None, time.monotonic() + START
            while address is None:
                time.sleep(0.05)
                ended = process.poll() is not None
                for line in said.read_text().splitlines():
                    if line.startswith("listening on ") and line.endswith(", http"):
                        address = line.removeprefix("listening on ").removesuffix(", http")
                    if line.startswith("READ-ONLY"):
                        raise Refused(f"the log takes nothing new, and nothing was registered:\n{line}")
                if address is None and (ended or time.monotonic() > end):
                    raise Refused(f"the log does not start:\n{said.read_text()}")
            yield f"http://{address}"
            process.terminate()
            if process.wait(timeout=60):
                raise Refused(f"the log did not end well:\n{said.read_text()}")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def check(self, statement, sums):
        """What is wrong with the signed and registered list, if anything. The keys are those of the
        secret, not those of the branch."""
        done = subprocess.run(
            [self.bin / "scitt-client", "verify", "--statement", statement, "--file", sums, "--issuer-key",
             self.key("issuer-public-key.pem"), "--service-key", self.key("receipt-public-key.pem")],
            capture_output=True, text=True)
        said = json.loads(done.stdout)
        if done.returncode:
            return said["message"]
        return None if said["subject"] == self.subject else f"it is about {said['subject']}"

    def register(self, log, sums):
        """Adds the entry to the files of the branch. Nothing of it may leave this machine yet."""
        statement, receipt = self.work / "statement", self.work / "receipt"
        for file in (statement, receipt):
            file.unlink(missing_ok=True)
        self.client("the list was not signed", "sign", "--key", self.key("issuer-key.pem"), "--issuer", self.about["issuer"],
                    "--subject", self.subject, "--out", statement, sums)
        with self.service(log) as url:
            self.client("the list was not registered", "register", "--url", url, "--allow-http", "--service-key",
                        self.key("receipt-public-key.pem"), "--out", receipt, statement)
        (self.state / "receipts").mkdir(exist_ok=True)
        self.client("the receipt was not added", "attach", "--statement", statement, "--receipt", receipt,
                    "--out", self.state / self.saved)
        must("the log was not written", self.bin / "scitt-server", "export", "--data", log, "--out", self.state / "files")
        commit(self.state, f"Release {self.tag}")

    def push(self, before):
        """True if the entry counts now, False if another job was faster."""
        status, text = git(self.state, "push", "--quiet", self.github.remote, f"HEAD:refs/heads/{self.branch}",
                           env=self.github.git_env)
        if not status:
            return True
        # A faster job can hold the branch before it has moved it.
        for _ in range(SETTLED[0]):
            now = git(self.state, "ls-remote", self.github.remote, f"refs/heads/{self.branch}", env=self.github.git_env)[1]
            if now.split("\t")[0] != before:
                return False
            time.sleep(SETTLED[1])
        raise Refused(f"the branch {self.branch} did not take the entry, so nothing was registered. Does the job have "
                      f"`contents: write`?\n{text}")

    def add(self):
        release = self.github.release(self.tag)
        files = self.work / "files"
        files.mkdir()
        assets = {asset["name"]: asset for asset in release["assets"]}
        if release.get("immutable") and not {SUMS, RECEIPT, CHECKPOINT} <= set(assets):
            raise Refused(f"the release {self.tag} is published and immutable, so no file can be added, and nothing was "
                          "registered. Register the next one while it is a draft: "
                          "https://scitt-server.com/docs/release-log/#if-a-workflow-of-yours-makes-the-release")
        ours = [name for name in assets if name not in (RECEIPT, CHECKPOINT)]
        for name in ours:
            self.github.download(assets[name], files / name)
        data, left_out = list_of(ours, files)
        sums = files / SUMS
        sums.write_bytes(data)
        if left_out:
            print(f"::warning::{SUMS} of the release does not name {', '.join(left_out)}: the log says nothing about them")
        for _ in range(ROUNDS):
            before = self.fetch()
            log = self.restore()
            if (self.state / self.saved).exists():
                print(f"The release {self.tag} is in the log already")
                break
            self.register(log, sums)
            if self.push(before):
                print(f"The release {self.tag} is in the log, with commit {git(self.state, 'rev-parse', 'HEAD')[1].strip()}")
                break
            print("another job was faster: once more, from the new state")
            time.sleep(random.uniform(0, 3))
        else:
            raise Refused(f"another job was faster {ROUNDS} times, so nothing was registered. Run this one again")
        text = self.check(self.state / self.saved, sums)
        if text:
            raise Refused(f"THE FILES OF {self.tag} ARE NOT THOSE THAT WERE REGISTERED. Somebody changed them, or its "
                          f"{SUMS}. For other files make another release:\n{text}")
        out = self.work / "out"
        out.mkdir()
        shutil.copy(sums, out / SUMS)
        shutil.copy(self.state / self.saved, out / RECEIPT)
        shutil.copy(self.state / "files/tlog/1/checkpoint", out / CHECKPOINT)
        if RECEIPT in assets:
            self.github.download(assets[RECEIPT], self.work / "theirs")
        if RECEIPT in assets and (self.work / "theirs").read_bytes() != (out / RECEIPT).read_bytes():
            raise Refused(f"{RECEIPT} of the release is not the one in the log. Delete it there, and run the job again")
        missing = [out / name for name in (SUMS, RECEIPT, CHECKPOINT) if name not in assets]
        if missing:
            self.github.upload(self.tag, missing)
        print("the release has " + ", ".join((SUMS, RECEIPT, CHECKPOINT)))
        print(f"what your users give to --subject: {self.subject}")


def make(repo, home, branch, bin_dir):
    """The keys and the first state of the log, in the new directory HOME."""
    address = f"https://github.com/{repo}"
    about = {"issuer": address, "subjects": f"{address}/releases/tag/",
             "url": f"https://raw.githubusercontent.com/{repo}/{branch}/files"}
    home.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=home) as name:
        work = pathlib.Path(name)
        log, state = work / "log", work / "branch"
        must("no key was made", bin_dir / "scitt-client", "keygen", "--out", work / "issuer-key.pem")
        must("no log was made", bin_dir / "scitt-server", "init", "--data", log, "--anchor", work / "log.anchor",
             "--url", about["url"], "--name", f"{address}/tree/{branch}",
             "--issuer", about["issuer"], work / "issuer-key.pem.pub", "--subject-prefix", about["issuer"], about["subjects"])
        (work / "issuer-key.pem").rename(log / "issuer-key.pem")
        (work / "issuer-key.pem.pub").rename(log / "issuer-public-key.pem")
        state.mkdir()
        must("the log was not written", bin_dir / "scitt-server", "export", "--data", log, "--out", state / "files")
        shutil.copy(work / "log.anchor", state)
        (state / "keys").mkdir()
        for key in PUBLIC:
            shutil.copy(log / key, state / "keys")
        about["origin"] = (state / "files/tlog/1/checkpoint").read_text().split("\n", 1)[0]
        (state / "README.md").write_text(
            f"# The log of the releases of {repo}\n\nOnly a job writes here. Do not change, merge or delete this branch: "
            "a log that loses an entry\ncannot go on. [What this is, and how to check a release]"
            "(https://scitt-server.com/docs/release-log/).\n")
        must("no branch was made", "git", "init", "--quiet", f"--initial-branch={branch}", state)
        commit(state, "A new log")
        shutil.copy(log / "operator-key.pem", home)
        secret = json.dumps({"log": about, "keys": {key: (log / key).read_text() for key in PRIVATE + PUBLIC}})
        (home / "secret.json").write_text(secret)
        (home / "secret.json").chmod(0o600)
        shutil.copytree(state / "keys", home / "public-keys")
        state.rename(home / "branch")  # the last step: with it, HOME is complete


def set_up(github, home, branch, tags):
    """The settings of the repository. Each step can be there already from a run that stopped.
    The keys go into the environment only when nothing but the tags can use it."""
    base = f"repos/{github.repo}"
    there = [one for page in github.pages("environments") for one in page["environments"] if one["name"] == ENVIRONMENT]
    if not there or not (there[0]["deployment_branch_policy"] or {}).get("custom_branch_policies"):
        github.api("--method", "PUT", f"{base}/environments/{ENVIRONMENT}",
                   data={"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}})
    policies = f"{base}/environments/{ENVIRONMENT}/deployment-branch-policies"

    wanted = {(tag, "tag") for tag in tags}

    def who():
        if not (json.loads(github.api(f"{base}/environments/{ENVIRONMENT}"))["deployment_branch_policy"] or {}).get(
                "custom_branch_policies"):
            raise Refused(f"every branch can use the environment {ENVIRONMENT}. No key was given away")
        return {(one["name"], one.get("type")) for one in json.loads(github.api(f"{policies}?per_page=100"))["branch_policies"]}

    for name, kind in sorted(wanted - who()):
        github.api("--method", "POST", policies, data={"name": name, "type": kind})
    if (found := who()) != wanted:
        raise Refused(f"the environment {ENVIRONMENT} has to be for {sorted(wanted)}, and is for {sorted(found)}. No key was "
                      "given away. Change that in the settings of the repository, or name other tags")
    must("the secret was not set", "gh", "secret", "set", SETTING, "--env", ENVIRONMENT, "--repo", github.repo,
         input=(home / "secret.json").read_text(), env=github.env)
    status, text = git(home / "branch", "push", "--quiet", github.remote, f"{branch}:refs/heads/{branch}", env=github.git_env)
    if status:
        raise Refused(f"the branch was not pushed:\n{text}")
    name = f"The log in {branch}"
    if name not in [one["name"] for page in github.pages("rulesets") for one in page]:
        github.api("--method", "POST", f"{base}/rulesets", data={
            "name": name, "target": "branch", "enforcement": "active",
            "conditions": {"ref_name": {"include": [f"refs/heads/{branch}"], "exclude": []}},
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]})


def new(arguments):
    home = arguments.home
    if home.exists() and not (home / "branch").exists():
        raise Refused(f"{home} is there, and has no log")
    if not arguments.files_only:
        print(f"This changes {arguments.repo} at GitHub:\n"
              f"  - a branch {arguments.branch} with the log, and a rule that nobody may delete it or push it by force\n"
              f"  - an environment {ENVIRONMENT} with the secret {SETTING}, for the tags {' '.join(arguments.tags)} alone")
        if input("Go on? [yes/no] ").strip() != "yes":
            raise Refused("nothing was done")
    if not home.exists():
        compare_clock(GitHub)
        with tempfile.TemporaryDirectory() as directory:
            make(arguments.repo, home, arguments.branch, programs(pathlib.Path(directory)))
    if not arguments.files_only:
        token = must("gh has no login", "gh", "auth", "token").strip()
        set_up(GitHub(arguments.repo, token), home, arguments.branch, arguments.tags)
    print(f"Done. In {home}:\n"
          "  operator-key.pem   take it off this machine, and keep it: it alone can change who may register\n"
          f"  secret.json        the value of {SETTING}. Keep a copy offline: without it the log ends\n"
          "  public-keys        for your users: put them into your repository and on your website")


def add(environ):
    # The programs that this one starts must not have them.
    secret, token = environ.pop("RELEASE_LOG_KEYS", ""), environ.pop("RELEASE_LOG_TOKEN", "")
    with tempfile.TemporaryDirectory(dir=environ.get("RUNNER_TEMP")) as directory:
        work = pathlib.Path(directory)
        (work / "bin").mkdir()
        log = Log(GitHub(environ["GITHUB_REPOSITORY"], token), secret, environ["RELEASE_LOG_TAG"],
                  environ["RELEASE_LOG_BRANCH"], work, work / "bin")
        if environ.get("GITHUB_ACTIONS"):
            # GitHub hides the secret only as a whole.
            hidden = [line for name in PRIVATE for line in log.key(name).read_text().splitlines() if not line.startswith("-----")]
            for text in [*hidden, *log.github.hidden]:
                print(f"::add-mask::{text}", flush=True)
        programs(work / "bin")
        log.add()


def main():
    os.umask(0o077)  # each file is for its owner only from its first byte on
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("new", help="make the log and its keys, and set up the repository")
    one.add_argument("--repo", required=True, help="the repository at GitHub, as OWNER/REPO")
    one.add_argument("--home", required=True, type=pathlib.Path, help="a new directory for the keys, outside of any repository")
    one.add_argument("--tags", required=True, nargs="+", help="the tags of your releases, such as 'v*'")
    one.add_argument("--branch", default="release-log", help="the branch for the log (default: %(default)s)")
    one.add_argument("--files-only", action="store_true", help="only write the directory, and change nothing at GitHub")
    commands.add_parser("add", help="register a release: the action does it")
    arguments = parser.parse_args()
    try:
        if arguments.command == "new":
            new(arguments)
        else:
            add(os.environ)
    except (Refused, OSError, subprocess.SubprocessError) as error:
        first, _, rest = str(error).partition("\n")
        print(f"{'::error::' if os.environ.get('GITHUB_ACTIONS') else 'release_log: '}{first}", file=sys.stderr)
        for line in rest.splitlines():  # with a mark, so that none is a command for the runner
            print(f"| {line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
