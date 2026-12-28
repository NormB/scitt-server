# scitt-server

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg">
  <img src="assets/brand/lockup-light.svg" alt="scitt-server" height="48">
</picture>

[![CI](https://github.com/NormB/scitt-server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NormB/scitt-server/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/NormB/scitt-server/badge)](https://scorecard.dev/viewer/?uri=github.com/NormB/scitt-server)
[![crates.io](https://img.shields.io/crates/v/scitt-server)](https://crates.io/crates/scitt-server)
[![docs.rs](https://img.shields.io/docsrs/scitt-server)](https://docs.rs/scitt-server)

A tamper-evident log for signed statements, with receipts anyone can check offline.

scitt-server is a transparency service for
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html): Supply Chain Integrity,
Transparency and Trust. Tamper-evident means that a change or a removal shows to
whoever kept a receipt or a checkpoint of the log.

**Post-quantum by default.** Algorithms that are meant to resist quantum computers
are required. Whatever is weaker is an option that says so:

| Where | Default |
|---|---|
| Connections | TLS 1.3 with ML-KEM only |
| Receipts | ML-DSA-65, or ML-DSA-87 |
| Checkpoints | ML-DSA-44 |
| Issuers | ML-DSA only, unless the signed policy admits a classical algorithm for an issuer |

ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) protects traffic
that is recorded today. ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
protects signatures for the years a log lives. The price: larger statements, and
peers that do not know the algorithms yet.
[Post-quantum](https://scitt-server.com/docs/post-quantum/) says how to serve older
peers.

> [!IMPORTANT]
> **What is registered is public and stays.** Issuer, subject and digest of a
> statement cannot be taken back. Never put personal data in them, and never the
> bare digest of something that can be guessed.
> [Personal data and the law](https://scitt-server.com/docs/personal-data/) has the reasons
> and the sources.

Three crates are on crates.io:

| Crate | What it is | Version | Documentation |
|---|---|---|---|
| `scitt-server` | The service, with all it needs in the program | [![crates.io](https://img.shields.io/crates/v/scitt-server)](https://crates.io/crates/scitt-server) | [Server](https://scitt-server.com/docs/server/) |
| `scitt-client` | A command that signs, registers and checks | [![crates.io](https://img.shields.io/crates/v/scitt-client)](https://crates.io/crates/scitt-client) | [Client](https://scitt-server.com/docs/client/) |
| `scitt` | The library under both | [![crates.io](https://img.shields.io/crates/v/scitt)](https://crates.io/crates/scitt) | [Library](https://scitt-server.com/docs/library/) |

**Known limitations:**

- Without witnesses, which the policy of a log has to name, an operator can show
  different logs to different people, and nobody notices unless users compare
  checkpoints. `scitt-client` checks their signatures with a policy of yours.
- Whether the certificate of an issuer was revoked is not checked.
- The limits for clients are for each address and each issuer. They do not stop a flood from
  many addresses.
- Lost entries of a log come back only if somebody has a copy or an export of it, with
  [`restore`](crates/scitt-server/README.md#get-lost-entries-back).
- No way to start a successor, or to remove a statement.
- One log for each process, and about 1,500 issuers for each log. [Capacity](docs/capacity.md)
  has what was measured, and [the design](docs/design.md#growing-further) how both go.

No independent audit has been made. A log made with 0.1.0 opens in every later version
0.x, or that version has a command that converts it.

The documentation is at [scitt-server.com](https://scitt-server.com/docs/).

## What it is for

Someone signs a statement: "this file is version 2", "this log ended here at
noon". The service records it and gives back a receipt. Anyone can later check
the receipt and know that the statement was recorded and has not been changed,
without trusting the person who made it.

That works only if somebody independent runs the service. So the aim is a
service that is easy to run:

- nothing else to install: no database server and no queue
- a log that shows if anything in it was changed or removed
- receipts that can be checked offline
- the interfaces of the SCITT standards, so that no one is tied to it

It is meant for any project that signs statements.

## What it is not

- **Not a place for content or personal data.** It takes hashes only.
- **Not a proof that a statement is true.** A receipt shows that the statement
  was recorded, and that it has not changed since. When it was recorded is the
  word of the operator.

## What is built

[Status](https://scitt-server.com/docs/status/) has the same with what is not built, and what comes next.

| Part | Today |
|---|---|
| Interface | `POST /entries`, `GET /entries/{id}` and the keys, after [draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11) |
| Receipts | COSE receipts ([RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html)) with ML-DSA-65 or ML-DSA-87, and with ES256 for clients that ask for it |
| Log | A Merkle tree ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html)), with a signed checkpoint for each commit |
| Reading it | Everybody can read the whole log: tiles and checkpoints in the formats of [C2SP](https://c2sp.org/), statements with their times |
| Policy | Who may register is an entry of the log, signed by an operator key that is not on the server |
| Keys | Which keys sign is an entry too. A key can be [replaced, or withdrawn](https://scitt-server.com/docs/change-keys/) if it was stolen |
| Witness | The program can be a [witness](https://scitt-server.com/docs/witness/) for the logs of other operators |
| Old copies | An anchor file outside the log shows a start from an old backup; the service then registers nothing |
| Network | TLS 1.3, only with a post-quantum key exchange (ML-KEM) |
| Operation | Backup while it runs, a check of the whole log offline, numbers for Prometheus |
| Other services | [`scitt-conformance`](crates/scitt-conformance/README.md) tests any service against RFC 10103, the final text of SCRAPI, which waits for its publication |
| Cryptography | AWS-LC, or OpenSSL 3.5 or later, chosen when building. Nothing is validated under FIPS 140-3 |

## Install

Linux or another Unix, Rust 1.99 and a C compiler:

```sh
cargo install --locked scitt-server@0.2.2 scitt-client@0.2.2
```

From 0.2.0 on, each [release](https://github.com/NormB/scitt-server/releases) also has
programs that need no compiler, static ones for Linux on x86_64 and aarch64. The service
is a container image too, `ghcr.io/normb/scitt-server`.
[Without a compiler](crates/scitt-server/README.md#without-a-compiler) has the steps.

Then:

1. [Get started](https://scitt-server.com/docs/getting-started/): start a service on your machine, register a file and check it.
2. [Look inside your first statement](https://scitt-server.com/docs/first-statement/): what it proves, and what not.
3. [Run it under systemd](https://scitt-server.com/docs/systemd/), with TLS.

## Documents

- [Documentation](https://scitt-server.com/docs/): guides, concepts and reference
- [Threat model and limits](https://scitt-server.com/docs/threat-model/)
- [Other services](https://scitt-server.com/docs/comparison/), and when to take one of them
- [Capacity](docs/capacity.md): what the service was measured to handle, and the limits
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
- [consent-server](https://consent-server.com/), in design, asks before a
  conversation is recorded, used, shared or kept.

sipnab and vcon-server are the first two projects that this service is designed with.

## Support the project

[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/NormB)

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
