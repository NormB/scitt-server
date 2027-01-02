+++
title = "Install"
description = "Ready-made programs for Linux, a container image, or cargo, and how to check where they came from."
weight = 13

[extra]
group = "start"
+++

There are three ways to install the programs. Take the first one if you run Linux on x86_64 or
aarch64: it needs nothing else.

| Way | Needs |
|---|---|
| [Program](#take-the-program) | Linux on x86_64 or aarch64, of any age. From version 0.6 on `scitt-client` also for [macOS](#on-macos) |
| [Container](@/docs/container.md) | Docker or another program for containers. It has the service only |
| [cargo](#install-with-cargo) | Linux or another Unix, Rust and a C compiler |

`scitt-server` is the service that keeps the log. `scitt-client` signs, registers and checks. You
need only the client if somebody else runs the service.

## Take the program

Download both programs and compare them with their checksums:

```sh
url=https://github.com/NormB/scitt-server/releases/download
cpu=$(uname -m)-unknown-linux-musl
curl -fsSLO $url/scitt-server-v0.5.0/scitt-server-0.5.0-$cpu.tar.gz
curl -fsSLO $url/scitt-client-v0.7.0/scitt-client-0.7.0-$cpu.tar.gz
curl -fsSL $url/scitt-server-v0.5.0/SHA256SUMS $url/scitt-client-v0.7.0/SHA256SUMS \
  | sha256sum -c --ignore-missing
```

```text
scitt-server-0.5.0-<cpu>-unknown-linux-musl.tar.gz: OK
scitt-client-0.7.0-<cpu>-unknown-linux-musl.tar.gz: OK
```

If a line does not say `OK`, the download is broken: delete the file and get it again. Now
unpack and install them:

<!-- docs-test: system -->
```sh
tar -xzf scitt-server-0.5.0-*.tar.gz
tar -xzf scitt-client-0.7.0-*.tar.gz
sudo install scitt-server-0.5.0-*/scitt-server \
  scitt-client-0.7.0-*/scitt-client /usr/local/bin/
scitt-server --version
scitt-client --version
```

```text
scitt-server 0.5.0
scitt-client 0.7.0
```

You can delete the archives and the directories now. The programs are static, so they need no library of the system. The archive of the server also has
[systemd units](@/docs/systemd.md). Beside each archive on the
[page of the releases](https://github.com/NormB/scitt-server/releases) is a list of the crates in
the program (SBOM).

### On macOS

From version 0.6 on, each release of `scitt-client` has a program for macOS 11 and later, for Apple silicon and for
Intel. The server is for Linux only. Take the number of the
[newest release](https://github.com/NormB/scitt-server/releases) as `version`:

<!-- docs-test: skip it needs macOS -->
```sh
version=...
url=https://github.com/NormB/scitt-server/releases/download/scitt-client-v$version
cpu=$(uname -m | sed s/arm64/aarch64/)-apple-darwin
curl -fsSLO $url/scitt-client-$version-$cpu.tar.gz
curl -fsSL $url/SHA256SUMS | grep $cpu.tar.gz | shasum -a 256 -c
tar -xzf scitt-client-$version-$cpu.tar.gz
sudo mkdir -p /usr/local/bin
sudo install scitt-client-$version-$cpu/scitt-client /usr/local/bin/
scitt-client --version
```

**Take `curl`, not a browser.** Apple has not signed the program. A browser marks what it loads, and macOS does not
start a marked program without asking you. If you have it from a browser, check it with `shasum` first, and then take
the mark away: `xattr -d com.apple.quarantine scitt-client`.

## Install with cargo

This builds the programs from their source. You need Rust 1.99 for `scitt-server`, or 1.85 for
`scitt-client`, which [rustup](https://rustup.rs/) installs, and a C compiler. On Debian or
Ubuntu, the compiler and what the guides use:

```sh
sudo apt-get update -qq >/dev/null
sudo apt-get install -y -qq build-essential curl jq openssl >/dev/null
```

```sh
cargo install --quiet --locked scitt-server@0.5.0
cargo install --quiet --locked scitt-client@0.7.0
```

Both print nothing if all went well. The programs are in `~/.cargo/bin`. Check the result:

```sh
scitt-server --version
scitt-client --version
```

```text
scitt-server 0.5.0
scitt-client 0.7.0
```

## Build on OpenSSL

A build has one cryptographic library. The default is AWS-LC, built from source.
With the feature `openssl` it is the OpenSSL of the system, version 3.5 or later,
as in Debian 13:

<!-- docs-test: skip it needs OpenSSL 3.5, and the CI job openssl builds and tests this -->
```sh
sudo apt-get install -y -qq libssl-dev pkg-config
cargo install --locked scitt-server@0.5.0 --no-default-features --features openssl
cargo install --locked scitt-client@0.7.0 --no-default-features --features cli,openssl
```

[Cryptography](@/docs/cryptography.md) has the differences.

## Check where a release came from

A checksum shows that a download is complete. It does not show who made it. So each release on
GitHub also has a signed statement of the commit and the workflow that made its files. The
[GitHub CLI](https://cli.github.com/) checks it, and needs `gh auth login` first:

```sh
gh release download scitt-server-v0.5.0 --repo NormB/scitt-server --dir release
cd release
sha256sum -c SHA256SUMS
gh attestation verify scitt-server-0.5.0.crate --repo NormB/scitt-server \
  --bundle scitt-server-0.5.0.intoto.jsonl \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```

```text
scitt-server-0.5.0.crate: OK
…
```

This is for the crate file, the same one that cargo downloads. For a program, put the name of its
archive in the place of `scitt-server-0.5.0.crate`.

### Check without an account

[cosign](https://docs.sigstore.dev/cosign/) is a program of the Sigstore project that checks the same signature. It
needs no account. If you have version 3 of it, leave out the first three commands:

<!-- docs-test: system -->
```sh
cosign=https://github.com/sigstore/cosign/releases/download/v3.1.7
curl -fsSLO $cosign/cosign-linux-amd64
curl -fsSL $cosign/cosign_checksums.txt | sha256sum -c --ignore-missing
sudo install cosign-linux-amd64 /usr/local/bin/cosign
```

```text
cosign-linux-amd64: OK
```

This is for x86_64. On aarch64 the name of the file ends in `arm64`. Now check the archive of the server:

<!-- docs-test: system -->
```sh
url=https://github.com/NormB/scitt-server/releases/download/scitt-server-v0.5.0
curl -fsSLO $url/scitt-server-0.5.0.intoto.jsonl
curl -fsSLO $url/scitt-server-0.5.0-x86_64-unknown-linux-musl.tar.gz
cosign verify-blob-attestation --bundle scitt-server-0.5.0.intoto.jsonl --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/NormB/scitt-server/.github/workflows/release.yml@refs/tags/scitt-server-v0.5.0 \
  scitt-server-0.5.0-x86_64-unknown-linux-musl.tar.gz 2>&1
```

```text
Verified OK
```

The long address names the project, the workflow and the version that made the file. For the client, put
`scitt-client` in the place of `scitt-server` everywhere except in `NormB/scitt-server`.

## Upgrade

[Upgrade from 0.1.0](@/docs/upgrade.md) has every change that can break something. For every
version:

- A log made with 0.1.0 opens in every later version 0.x, or that version has a command
  that converts it.
- [Make a backup](@/docs/backup.md) before.
- The [changelog](@/docs/changelog.md) says what each version changes.

## Uninstall

If you took the programs:

<!-- docs-test: skip the next guides need the programs -->
```sh
sudo rm /usr/local/bin/scitt-server /usr/local/bin/scitt-client
```

If you used cargo:

<!-- docs-test: skip the next guides need the programs -->
```sh
cargo uninstall scitt-server scitt-client
```

The directory of a log stays, and so does its anchor file.

## If it does not work

- [`command not found`, `Exec format error`](@/docs/errors.md#command-not-found)
- `curl: (22) The requested URL returned error: 404`: there is no program for your processor.
  `uname -m` has to print `x86_64` or `aarch64`. Use cargo on any other.

## Next

- [Get started](@/docs/getting-started.md): register a file and check it, on your machine.
- [Run it under systemd](@/docs/systemd.md): a service that others can use.
