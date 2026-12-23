+++
title = "Install"
description = "Both programs with cargo, on AWS-LC or on OpenSSL, and how to check where a crate came from."
weight = 11

[extra]
group = "start"
+++

There are no ready-made programs to download yet. cargo builds both from
crates.io in a few minutes.

## What you need

| Need | For |
|---|---|
| Linux or another Unix | Both programs. They check who can read a private key |
| Rust 1.99 for `scitt-server`, 1.85 for `scitt-client` | [rustup](https://rustup.rs/) installs it |
| A C compiler | The cryptographic library and SQLite, which are built from source |

On Debian or Ubuntu, the C compiler and what the guides use:

```sh
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential curl jq openssl >/dev/null
```

## Install with cargo

```sh
cargo install --quiet --locked scitt-server@0.1.0-alpha.3
cargo install --quiet --locked scitt-client@0.1.0-alpha.3
```

The version has to be named, because it is an alpha. Check the result:

```sh
scitt-server --version
scitt-client --version
```

```text
scitt-server 0.1.0-alpha.3
scitt-client 0.1.0-alpha.3
```

Next: [getting started](@/docs/getting-started.md).

## Build on OpenSSL

A build has one cryptographic library. The default is AWS-LC, built from source.
With the feature `openssl` it is the OpenSSL of the system, version 3.5 or later,
as in Debian 13:

<!-- docs-test: skip it needs OpenSSL 3.5, and the CI job openssl builds and tests this -->
```sh
sudo apt-get install -y -qq libssl-dev pkg-config
cargo install --locked scitt-server@0.1.0-alpha.3 --no-default-features --features openssl
cargo install --locked scitt-client@0.1.0-alpha.3 --no-default-features --features cli,openssl
```

[Cryptography](@/docs/cryptography.md) has the differences.

## Check where a crate came from

Each release on GitHub has the crate file, its checksum and a signed statement
of the commit and the workflow that made it. With the
[GitHub CLI](https://cli.github.com/):

```sh
gh release download scitt-server-v0.1.0-alpha.3 --repo NormB/scitt-server --dir release
cd release
sha256sum -c SHA256SUMS
gh attestation verify scitt-server-0.1.0-alpha.3.crate --repo NormB/scitt-server \
  --bundle scitt-server-0.1.0-alpha.3.intoto.jsonl \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```

```text
scitt-server-0.1.0-alpha.3.crate: OK
…
```

The file that cargo downloads is the same one.

## Upgrade

- An alpha can have another format of the log. A log made with 0.1.0-alpha.2 does
  not open with 0.1.0-alpha.3, and there is no way to convert one.
- 0.1.0-alpha.3 requires post-quantum algorithms.
  [Older peers](@/docs/post-quantum.md#older-peers-and-what-they-cost) says what
  stops working, and the option for each.
- The [changelog](@/docs/changelog.md) says what each version changes.
- Before a new version, [make a backup](@/docs/backup.md).

## Uninstall

<!-- docs-test: skip the next guides need the programs -->
```sh
cargo uninstall scitt-server scitt-client
```

The directory of a log stays, and so does its anchor file.
