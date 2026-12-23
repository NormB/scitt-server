# scitt-server

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg">
  <img src="assets/brand/lockup-light.svg" alt="scitt-server" height="48">
</picture>

[![CI](https://github.com/NormB/scitt-server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NormB/scitt-server/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/NormB/scitt-server/badge)](https://scorecard.dev/viewer/?uri=github.com/NormB/scitt-server)
[![crates.io](https://img.shields.io/crates/v/scitt-server)](https://crates.io/crates/scitt-server)
[![docs.rs](https://img.shields.io/docsrs/scitt-server)](https://docs.rs/scitt-server)

A small transparency service that anyone can host, for
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html): Supply Chain Integrity,
Transparency and Trust. It records signed statements in a log that can only
grow, and answers with receipts that anyone can check offline.

> [!WARNING]
> **Experimental: do not use it for anything real.** The programs and the format
> of the log will change, nobody outside the project has reviewed them, and the
> users of a service have to trust its operator.

> [!IMPORTANT]
> **What is registered is public and stays.** Issuer, subject and digest of a
> statement cannot be taken back. Never put personal data in them, and never the
> bare digest of something that can be guessed.

**Status: alphas.** Three crates are on crates.io:

| Crate | What it is | Version | Documentation |
|---|---|---|---|
| `scitt-server` | The service: one program and one SQLite file | [![crates.io](https://img.shields.io/crates/v/scitt-server)](https://crates.io/crates/scitt-server) | [README](crates/scitt-server/README.md) |
| `scitt-client` | A command that signs, registers and checks | [![crates.io](https://img.shields.io/crates/v/scitt-client)](https://crates.io/crates/scitt-client) | [README](crates/scitt-client/README.md) |
| `scitt` | The library under both | [![crates.io](https://img.shields.io/crates/v/scitt)](https://crates.io/crates/scitt) | [README](crates/scitt/README.md) |

**Known limitations:**

- No witnesses: an operator can show different logs to different people, and
  nobody notices unless users compare checkpoints.
- No certificates of issuers: the policy lists each issuer with its public keys.
- No rate limits, only limits on size, time, connections and waiting requests.
- No way to change the keys of a log, to repair one that lost entries, or to
  start a successor.
- One process for each log.

The site is [scitt-server.com](https://scitt-server.com/).

## What it is for

Someone signs a statement: "this file is version 2", "this log ended here at
noon". The service records it and gives back a receipt. Anyone can later check
the receipt and know that the statement was recorded and has not been changed,
without trusting the person who made it.

That works only if somebody independent runs the service. So the aim is a
service that is easy to run:

- one program, with no other server to install
- a log that shows if anything in it was changed or removed
- receipts that can be checked offline
- the interfaces of the SCITT standards, so that no one is tied to it

It is meant for any project that signs statements.

## What it is not

- **Not a place for content or personal data.** It takes hashes only.
- **Not a proof that a statement is true.** A receipt shows that the statement
  was recorded, and that it has not changed since.

## What is built

| Part | Today |
|---|---|
| Interface | `POST /entries`, `GET /entries/{id}` and the keys, after [draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11) |
| Receipts | COSE receipts ([RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html)) with ES256, or with ML-DSA-65 against quantum computers |
| Log | A Merkle tree ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html)) in one SQLite file, with a signed checkpoint for each commit |
| Reading it | Everybody can read the whole log: tiles and checkpoints in the formats of [C2SP](https://c2sp.org/), statements with their times |
| Policy | Who may register is an entry of the log, signed by an operator key that is not on the server |
| Old copies | An anchor file outside the log shows a start from an old backup; the service then registers nothing |
| Network | TLS 1.3 and 1.2, with the post-quantum key exchange X25519MLKEM768 first |
| Operation | Backup while it runs, a check of the whole log offline, numbers for Prometheus |
| Cryptography | AWS-LC, or OpenSSL 3.5 or later, chosen when building. Nothing is validated under FIPS 140-3 |

## Install

Linux or another Unix, Rust 1.99 and a C compiler:

```sh
cargo install --locked scitt-server@0.1.0-alpha.2 scitt-client@0.1.0-alpha.2
```

[Try it](https://scitt-server.com/#try) then runs a service and a client on one
machine. There are no ready-made programs to download.

## Documents

- [Design](docs/design.md): what is planned and why
- [Decisions](docs/decisions.md): options, choices, what a change would cost
- [Specification](docs/spec.md): the exact rules, with
  [test vectors](docs/vectors/README.md)
- [Changelog](CHANGELOG.md)

This is an independent open-source project. It is not a product or a reference
implementation of the IETF.

## Building

The toolchain is pinned in `rust-toolchain.toml`.

```sh
cargo build --release
scripts/check-rust.sh   # format, clippy, documentation, tests
```

[CONTRIBUTING.md](CONTRIBUTING.md#setting-up) says which tools the checks need.

## Contributing

- [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change. Every commit
  is signed and carries a DCO sign-off.
- A flaw in the design is the most useful thing to report now: in an issue, or,
  if it is a security problem, as [SECURITY.md](SECURITY.md) describes.
- [GOVERNANCE.md](GOVERNANCE.md) says who decides, and
  [MAINTAINERS.md](MAINTAINERS.md) lists the maintainers.
- [AI_POLICY.md](AI_POLICY.md) says how AI coding agents take part in the work,
  and which gates every change passes.

## Related projects

- [sipnab](https://sipnab.com/) reads SIP calls and shows why they failed.
- [vcon-server](https://vcon-server.com/) stores conversation records, encrypted.

They are the first two projects that this service is designed with.

## Support the project

[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/NormB)

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
