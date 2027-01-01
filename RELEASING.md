# Releasing a crate

This page says how a release is made: who does what, and how anyone can check
the result.

Each crate has its own version and its own tag, `<crate>-v<version>`, for
example `scitt-v0.1.0`. A signed tag on a commit of `main` starts
`.github/workflows/release.yml`; nothing else does. The workflow

1. checks that the tag, the version in the manifest and the section in
   [CHANGELOG.md](CHANGELOG.md) agree, and runs every check of the Rust code
2. builds the crate file and `SHA256SUMS`
3. for `scitt-server` and `scitt-client`, builds the programs and the container image and
   tests them (`.github/workflows/programs.yml`): init, serve, register and verify, from
   the archives, in the image and under systemd, on both platforms
4. attests with [Sigstore](https://www.sigstore.dev/) which commit and workflow
   all the files came from
5. for `scitt-server`, uploads the image to `ghcr.io/normb/scitt-server` without a tag, and
   attests it
6. publishes the crate on crates.io and compares the checksum crates.io gives
   with the attested one
7. for `scitt-server`, gives the image the version as its tag
8. creates a GitHub release with the crate file, the programs, their SBOMs, the checksums
   and the attestation. Only a release of `scitt-server` becomes the "latest" one

The upload to crates.io is the step that cannot be undone, so everything that is built is
built before it. If a program or the image fails, nothing is published: at most an image
without a tag is in the registry, which nobody is told of. After the upload only steps 7
and 8 are left, and both can be run again.

A pull request that changes the crates or the packages runs step 3 too, and publishes
nothing.

A version on crates.io can never be replaced. It can be yanked: projects that
use it already keep it, and new ones do not get it. An owner can delete a whole
crate, but only under the [conditions of crates.io](https://crates.io/policies),
for example within 72 hours of its first version, so a release is planned as if
it were for good.

## The programs

`scripts/programs.py` builds them, on your machine as in the workflow, and
`scripts/try-programs.sh` tests them. For Linux they are static, with musl: such a
program has no oldest glibc to run on, and it is the whole content of the image. They are
compiled in the container image of Rust that the script names by its digest, without a
network. The version of Rust there has to be that of `rust-toolchain.toml`: change both
together. `scitt-server` has mimalloc in place of the allocator of musl, with which some
requests take more than twice the processor time.

`scitt-client` is also built for macOS 11 and later, on Apple silicon and on Intel, each on
a machine of its kind. There is no container for that: cargo of the machine builds it, with
the versions and checksums of `Cargo.lock`, and it uses the libraries of the system. Apple
does not sign it.

The SBOM lists the crates that `cargo tree` finds in the program, with their checksums and
licenses. The C code of AWS-LC, of SQLite and of mimalloc is part of the crates
`aws-lc-sys`, `libsqlite3-sys` and `libmimalloc-sys`; Rust's standard library and musl are
not listed.

## What a version promises

- **Logs.** A log made with 0.1.0 opens in every later version 0.x of `scitt-server`, or
  that version has a command that converts it. So do its key files, its anchor file and
  the state of a witness. A rule for statements that becomes stricter holds for new
  entries only, because `verify` repeats every decision.
- **Libraries and commands** follow the rules of
  [Cargo](https://doc.rust-lang.org/cargo/reference/semver.html) for 0.x: a change that
  breaks a caller needs the next 0.x version. For a command, that is a change of an option, of the
  meaning of an exit status, or of a member of the JSON output. New ones may come, and
  text for people may change. The feature `ccf` of `scitt` is an exception, because a
  draft defines its format.

`crates/scitt-server/tests/logs` has a log and a witness made by released versions, and
a test opens them. What is there is never changed: if the test fails, the program is
wrong.

## Settings, made once

### On GitHub

The repository is public. Under Settings, Environments, there is an
environment `crates-io` whose deployment branches and tags allow only tags of
the form `*-v*`. It has no required reviewer: whoever can push a signed tag that
GitHub verifies, on a commit of `main`, makes a release.

The image needs no setting before the first release that has one. The workflow makes the
package `scitt-server` with its own short-lived token. **After that release, look at the
package once**, under Packages in the profile of the owner: it has to be public (Package
settings, Change visibility) and linked to this repository. GitHub makes a new package
private. If the job "image without a tag" is refused, give this repository the role Write
under Manage Actions access, and run the failed jobs again.

### On crates.io, for the first version of each crate

crates.io accepts a trusted publisher only for a crate that
[exists already](https://crates.io/docs/trusted-publishing), so the owner of
the crate publishes the first version by hand:

1. Sign in to crates.io with the GitHub account that will own the crate, and
   confirm an email address under Account Settings.
2. Under Account Settings, API Tokens, make a token with the scope
   `publish-new` only, for this crate name only, that expires in a day.
3. In a fresh clone, make the signed tag but do not push it (step 3 of the next
   section), then publish from that commit:

   ```sh
   git status --porcelain   # prints nothing
   cargo login              # asks for the token
   cargo publish --locked -p scitt
   cargo logout
   ```

   Then revoke the token.
4. On the page of the crate: Settings, Trusted Publishing, Add, GitHub, with

   | Field | Value |
   |---|---|
   | Repository owner | `NormB` |
   | Repository name | `scitt-server` |
   | Workflow filename | `release.yml` |
   | Environment | `crates-io` |

5. In the same settings, turn on the option that allows publishing by trusted
   publishers only, so that no API token can publish the crate from then on.
6. Push the tag. The workflow finds the version on crates.io, compares its
   checksum with the file it built from the tagged commit, uploads nothing, and
   makes the attestation and the GitHub release.

## Each release

1. In a pull request: set the version in the crate's `Cargo.toml`, update
   `Cargo.lock`, and move the entries of `[Unreleased]` in CHANGELOG.md that
   concern the crate under a heading of the form
   `## [scitt 0.1.0] - 2027-01-31`. Only the sentence about security fixes
   (CONTRIBUTING.md, "Changelog entries") can stand before the first entry: what
   users must know first is the first entry. Read it once more as a user would.
   For `scitt-server`, add a log made by the new version if its formats have something
   new: `cargo test -p scitt-server --test old_logs -- --ignored`.
   Run the commands of the pages with the new programs too: `cargo build --release
   --workspace`, then `python3 -I scripts/try_it.py --bin target/release`. A default
   that changed breaks them, and step 5 is then the time to publish new pages.
2. Merge it when CI passes. `scitt-server` and `scitt-client` each name one exact
   version of `scitt`. If that is new too, its tag goes first, alone: wait until its run
   has ended and the version is on crates.io. The runs of the other two can go at the
   same time then. A run that was too early fails before it uploads anything, and can be
   started again.
3. Tag that commit and push the tag:

   ```sh
   git switch main && git pull
   git tag -s scitt-v0.1.0 -m "scitt 0.1.0"
   git push origin scitt-v0.1.0
   ```

4. Watch the workflow to the end. Nothing asks before the upload.

5. `python3 -I scripts/website.py newest` lists each line of the site and of README.md
   that has the old version. The workflow "Commands of the docs" runs it once a week, and
   fails until this step is done. In a pull request, change these lines, and the state
   and the version of the crate in `website/data/crates.toml`. Update the pages for what
   changed, above all `status.md`, `post-quantum.md` and what they say about later
   versions, and SECURITY.md. The workflow "Commands of the docs" installs the
   published programs, runs the commands of the pages and compares the options.

A release tag cannot be moved or deleted: the rules of the repository refuse
it. If the workflow fails, there are two cases:

- The cause was outside the repository, such as a site that did not answer: run
  the failed jobs again. If the job "crates.io" failed after its upload, run all jobs
  again instead: the first one then sees that the version is there. A version
  that is on crates.io with the same checksum is not uploaded twice, and a tag of
  the image that is there already is not changed.
- The cause is in the tagged commit: fix it on `main` and release the next
  version. The failed one is never published; say so in its section of
  CHANGELOG.md.

If a published version is broken, yank it
(`cargo yank -p scitt --version 0.1.0`) and release the next one.

## Checking a release

With the [GitHub CLI](https://cli.github.com/), and the files of the GitHub
release in the current directory:

```sh
sha256sum -c SHA256SUMS
gh attestation verify scitt-0.1.0.crate --repo NormB/scitt-server \
  --bundle scitt-0.1.0.intoto.jsonl \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```

This works for each file of the release: put the name of a program's archive in the place
of the crate file. The container image, which needs no file:

```sh
gh attestation verify oci://ghcr.io/normb/scitt-server:0.2.0 --repo NormB/scitt-server \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```

The file cargo downloads from crates.io is the same one: `Cargo.lock` of a
project that uses the crate names the same SHA-256.
