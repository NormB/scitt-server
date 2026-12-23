+++
title = "Install"
description = "Ready-made programs for Linux, cargo, or a container image, and how to check where they came from."
weight = 11

[extra]
group = "start"
+++

Three ways: a program that is ready to run, cargo, or a
[container image](@/docs/container.md).

| Way | Needs |
|---|---|
| [Program](#take-the-program) | Linux on x86_64 or aarch64, of any age |
| [Container](@/docs/container.md) | Docker or another program for containers |
| [cargo](#install-with-cargo) | Linux or another Unix, Rust and a C compiler |

## Install with cargo

You need Rust 1.99 for `scitt-server`, or 1.85 for `scitt-client`, which
[rustup](https://rustup.rs/) installs, and a C compiler. On Debian or Ubuntu, the compiler
and what the guides use:

```sh
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential curl jq openssl >/dev/null
```

```sh
cargo install --quiet --locked scitt-server@0.2.0
cargo install --quiet --locked scitt-client@0.2.0
```

These are the versions that the pages describe. Check the result:

```sh
scitt-server --version
scitt-client --version
```

```text
scitt-server 0.2.0
scitt-client 0.2.0
```

Next: [getting started](@/docs/getting-started.md).

## Take the program

Each [release](https://github.com/NormB/scitt-server/releases) has both programs for Linux on
x86_64 and aarch64. They are static, so they need no library of the system. With the
[GitHub CLI](https://cli.github.com/):

```sh
target=$(uname -m)-unknown-linux-musl
mkdir -p programs ~/.local/bin
for name in scitt-server scitt-client; do
  gh release download $name-v0.2.0 --repo NormB/scitt-server --dir programs/$name
  (cd programs/$name && sha256sum -c --quiet --ignore-missing SHA256SUMS)
  tar -xzf programs/$name/$name-0.2.0-$target.tar.gz -C programs
  install programs/$name-0.2.0-$target/$name ~/.local/bin/
done
```

The archive of the server also has [systemd units](@/docs/systemd.md). Beside each archive is a
list of the crates in the program (SBOM).

## Build on OpenSSL

A build has one cryptographic library. The default is AWS-LC, built from source.
With the feature `openssl` it is the OpenSSL of the system, version 3.5 or later,
as in Debian 13:

<!-- docs-test: skip it needs OpenSSL 3.5, and the CI job openssl builds and tests this -->
```sh
sudo apt-get install -y -qq libssl-dev pkg-config
cargo install --locked scitt-server@0.2.0 --no-default-features --features openssl
cargo install --locked scitt-client@0.2.0 --no-default-features --features cli,openssl
```

[Cryptography](@/docs/cryptography.md) has the differences.

## Check where a release came from

Each release on GitHub has the crate file, the programs, their checksums and a signed
statement of the commit and the workflow that made them:

```sh
gh release download scitt-server-v0.2.0 --repo NormB/scitt-server --dir release
cd release
sha256sum -c SHA256SUMS
gh attestation verify scitt-server-0.2.0.crate --repo NormB/scitt-server \
  --bundle scitt-server-0.2.0.intoto.jsonl \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```

```text
scitt-server-0.2.0.crate: OK
…
```

The crate file that cargo downloads is the same one. For a program, put the name of its archive
in the place of the crate file.

## Upgrade

[Upgrade from 0.1.0](@/docs/upgrade.md) has every change that can break something. For every
version:

- A log made with 0.1.0 opens in every later version 0.x, or that version has a command
  that converts it.
- [Make a backup](@/docs/backup.md) before.
- The [changelog](@/docs/changelog.md) says what each version changes.

## Uninstall

<!-- docs-test: skip the next guides need the programs -->
```sh
cargo uninstall scitt-server scitt-client
```

The directory of a log stays, and so does its anchor file.
