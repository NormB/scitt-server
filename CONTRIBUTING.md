# Contributing to scitt-server

The project is young, and the design can still change where no log depends on it.
The most useful contribution today is a flaw found in the design. Code is
welcome too; for anything larger than a small fix, open an issue first, so
that the discussion comes before the work.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
[GOVERNANCE.md](GOVERNANCE.md) says who decides what.

A security problem never goes in an issue: see [SECURITY.md](SECURITY.md).

## Setting up

You need git, Python 3 and [rustup](https://rustup.rs/), on Linux or another
Unix. Turn on the commit hooks and install the tools the checks use:

```sh
git config core.hooksPath .githooks
scripts/tools.sh ~/.local/bin actionlint cargo-deny cargo-nextest gitleaks lychee typos zizmor
```

`scripts/tools.sh` has binaries for Linux on x86_64 and aarch64, each checked
against a SHA-256 in that file. Elsewhere, install the same versions another
way. The hooks leave out a check whose tool is missing and say so; CI runs
all of them. The check of the test vectors needs the Python package
`cryptography`; `scripts/requirements.txt` has the version CI uses.

## Making a change

1. Write the test first, run it, and read why it fails.
2. Make the change.
3. Run what CI runs:

   ```sh
   scripts/check-repo.sh   # text, secrets, spelling, links, scripts, workflows, test vectors
   scripts/check-rust.sh   # format, clippy, documentation, tests, oldest Rust, cargo-deny
   ```

   For a change to `crates/scitt/src/crypto/`, run `scripts/check-openssl.sh`
   too, on a system with OpenSSL 3.5 or later. CI runs it for every change to
   the Rust code.

   For a change to `packaging/`, or to how the programs are built, run
   `scripts/programs.py build scitt-server`, the same with `scitt-client`, and
   `scripts/try-programs.sh archives`. They need Docker. The workflow "Programs"
   also tests the container image and the systemd units.

   Code that reads input from outside also has a target in `fuzz/`.
   `scripts/fuzz.sh` runs them all, with a nightly Rust and cargo-fuzz; CI does
   so every night.

4. If somebody who uses the project would notice the change, add an
   [entry](#changelog-entries) under `[Unreleased]` in
   [CHANGELOG.md](CHANGELOG.md).
5. Commit with a signature and a sign-off (below).
6. Run `scripts/before-pr.sh`. It runs the checks of a pull request on your machine, as far
   as the change can break them, and says what failed. It also changes your lines of a crate
   one place at a time, and fails when no test notices (`scripts/mutants.sh`). That needs
   `cargo-mutants`; `scripts/tools.sh` has it for x86_64, and
   `cargo install --locked cargo-mutants@27.1.0` builds it elsewhere.
7. Open a pull request against `main`. With `--push` the script pushes the branch before
   that, and leaves a record on the commit. A step that is new in a workflow has to be in
   the script too, or `scripts/test_before_pr.py` fails.

A pull request is merged as one commit, whose message is the title and text of
the pull request. Say there what changed and why.

What the reviewer looks for:

- Each change of behavior has a test that fails without it.
- A function that is there already is used, not written again. `scripts/check_duplicates.py`
  finds copies; those that stay are in `scripts/duplicates.txt`.
- `unsafe` code is refused, and clippy's pedantic lints pass.
- `crates/scitt` only computes. Its `clippy.toml` refuses files, network, clock and programs there.
- Comments and documentation say what the code does now, in plain words.
- A claim about a standard names the document and the section.

## Changelog entries

An entry is an outline for somebody who decides whether to take a new version:

```markdown
### Added

- **`scitt-server`: a signed checkpoint can be fetched by its size.**
  - Effect: `GET /tlog/1/checkpoint/{size}` answers with it.
  - Do: Nothing.
  - Limit: Only sizes that the log had after a registration.
  - Docs: [Checkpoints](https://scitt-server.com/docs/checkpoints/)
```

- An entry says what the program does now. A release with security fixes has the sentence
  "This release contains security fixes. Install it." before its first heading, and nothing more about them.
- The lead is one bold sentence of at most 15 words, and names the crate.
- The labels are `Was`, `Effect`, `Do`, `Limit` and `Docs`, each at most once,
  with at most 25 words. `Effect` or `Was` is always there.
- The headings are `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` and
  `Security`.

`scripts/check_changelog.py` checks this. Sections of versions that were released
in an older form stay as they are.

## The website

`website/` holds the site scitt-server.com, built with
[Zola](https://www.getzola.org/). The guides and the reference are in
`website/content/docs/`. The pages for the specification, the design, the decisions
and the changelog are made from `docs/` and `CHANGELOG.md`, so change them there. To
build and check it, then look at it:

```sh
scripts/tools.sh ~/.local/bin zola
python3 -I scripts/website.py build
zola --root website serve
```

The site has no inline script or style, and loads nothing from another site.

The pages describe the published versions. Each command on them is run by
`scripts/try_it.py`, which also compares what it prints, and the tables of options
with `--help`; the script says how a page marks a command that is special. The
workflow "Commands of the docs" runs it for each change of the pages. Say what a
later version will do as "from" that version.

## Signing off commits

Each commit carries a
[Developer Certificate of Origin](https://developercertificate.org/) sign-off:
a line with which you state that you have the right to submit the change under
the licenses of this project. CI refuses a pull request with a commit that
lacks it.

The line names your GitHub noreply address, because a commit message is public
for good. GitHub shows that address under Settings, Emails, when "Keep my
email addresses private" is on.

```sh
git config user.email '<ID>+<login>@users.noreply.github.com'
git commit -S -s
```

`-s` adds the line; `-S` signs the commit with your
[SSH or GPG key](https://docs.github.com/en/authentication/managing-commit-signature-verification),
which the pre-push hook requires. For commits you already made:

```sh
git rebase --exec 'git commit --amend --no-edit --reset-author -S -s' origin/main
```

Two kinds of commit pass without the line, if GitHub verified their signature:
those of the repository owner, who holds the rights already, and those of
bot accounts such as Dependabot. In the owner's own clone the commit hook is told so with
`git config dco.exempt true`.

## What a commit may hold

[AI_POLICY.md](AI_POLICY.md) says how AI coding agents take part in the work.

`scripts/scan_forbidden.py` reads every file, commit message and pull request
text. It refuses:

- email addresses, except those reserved for examples (`example.com`) and the
  noreply address of a sign-off
- IP addresses, except those reserved for documentation (RFC 5737) and
  loopback
- names of people, paths on a private machine, private keys and access tokens
- credit to an AI tool
- "quantum-proof" and "quantum-safe" outside quotation marks: say
  "post-quantum", with FIPS 203 or FIPS 204
- a Rust, Python, shell, JavaScript or SCSS file without the license header:

  ```text
  SPDX-License-Identifier: MIT OR Apache-2.0
  SPDX-FileCopyrightText: The scitt-server contributors
  ```

## Dependencies

Few, and each for a reason. `deny.toml` lists the licenses a dependency may
have; GPL, LGPL and AGPL are not among them. New versions are taken as soon as
they are released: Dependabot proposes them once a week, and CI has to pass.

Actions in workflows are pinned by commit. The tools in `scripts/tools.sh` are
pinned by SHA-256 and updated by hand, and so is the container image that the
jobs on OpenSSL run in (`ci.yml` and `interop.yml`), and the images that
`scripts/programs.py` and `scripts/try-programs.sh` name. OSV-Scanner looks for known
vulnerabilities in every lock file, and CodeQL reads the code, on each pull
request and once a week.

## License of contributions

Unless you say otherwise, a contribution you submit is under both licenses of
this project, [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE), without
other terms.
