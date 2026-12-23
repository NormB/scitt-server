# Releasing a crate

This page says how a release is made: who does what, and how anyone can check
the result.

Each crate has its own version and its own tag, `<crate>-v<version>`, for
example `scitt-v0.1.0`. A signed tag on a commit of `main` starts
`.github/workflows/release.yml`; nothing else does. The workflow

1. checks that the tag, the version in the manifest and the section in
   [CHANGELOG.md](CHANGELOG.md) agree, and runs every check of the Rust code
2. builds the crate file and `SHA256SUMS`
3. attests with [Sigstore](https://www.sigstore.dev/) which commit and workflow
   both came from
4. publishes the crate on crates.io and compares the checksum crates.io gives
   with the attested one
5. creates a GitHub release with the crate file, the checksums and the
   attestation

A version on crates.io can never be replaced. It can be yanked: projects that
use it already keep it, and new ones do not get it. An owner can delete a whole
crate, but only under the [conditions of crates.io](https://crates.io/policies),
for example within 72 hours of its first version, so a release is planned as if
it were for good.

## Settings, made once

### On GitHub

The repository is public. Under Settings, Environments, there is an
environment `crates-io` whose deployment branches and tags allow only tags of
the form `*-v*`. It has no required reviewer: whoever can push a signed tag that
GitHub verifies, on a commit of `main`, makes a release.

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
   `## [scitt 0.1.0] - 2027-01-31`. No text stands before the first entry: what
   users must know first is the first entry. Read it once more as a user would.
2. Merge it when CI passes. If `scitt` and `scitt-server` are both released,
   `scitt` goes first.
3. Tag that commit and push the tag:

   ```sh
   git switch main && git pull
   git tag -s scitt-v0.1.0 -m "scitt 0.1.0"
   git push origin scitt-v0.1.0
   ```

4. Watch the workflow to the end. Nothing asks before the upload.

5. In a pull request, change the state and the version of the crate in
   `website/data/crates.toml`. `scripts/website.py build` then names each place on
   the site and in README.md that has the old version. Update the pages for what
   changed, above all `status.md`, `post-quantum.md` and what they say about later
   versions, and SECURITY.md. The workflow "Commands of the docs" installs the
   published programs, runs the commands of the pages and compares the options.

A release tag cannot be moved or deleted: the rules of the repository refuse
it. If the workflow fails, there are two cases:

- The cause was outside the repository, such as a site that did not answer: run
  the failed jobs again. A version that is on crates.io with the same checksum
  is not uploaded twice.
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

The file cargo downloads from crates.io is the same one: `Cargo.lock` of a
project that uses the crate names the same SHA-256.
