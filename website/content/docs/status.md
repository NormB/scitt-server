+++
title = "Status"
description = "What is built, what is not, and what comes next."
weight = 51

[extra]
group = "project"
+++

Everything is an **experimental alpha**. Do not use it for anything real.

| Crate | Version |
|---|---|
| scitt-server | [0.1.0-alpha.3](https://crates.io/crates/scitt-server/0.1.0-alpha.3) |
| scitt-client | [0.1.0-alpha.3](https://crates.io/crates/scitt-client/0.1.0-alpha.3) |
| scitt | [0.1.0-alpha.4](https://crates.io/crates/scitt/0.1.0-alpha.4) |

## Built

| Part | What works |
|---|---|
| Interface | The four resources of SCRAPI 11, and read-only ones for the whole log |
| Post-quantum by default | ML-KEM for connections, ML-DSA for signatures. Every weaker choice is an [option by name](@/docs/post-quantum.md) |
| Statements | Hashes only, signed with ML-DSA, or with a classical algorithm by an issuer that the policy names for it |
| Receipts | COSE receipts with ML-DSA-65 or ML-DSA-87 |
| Log | One SQLite file, one commit for statements that come at the same time |
| Checkpoints | One for each commit, with ML-DSA-44, and with Ed25519 beside it if the operator wants |
| Tiles | The tree and the statements, for everybody |
| Policy | In the log, with changes that an operator signs elsewhere |
| Old copies | Found at the start with an anchor file |
| Operation | TLS with renewal, backup, `verify`, metrics, a limit for free disk |
| Client | Keys, statements, registration, checks offline |
| Library | All of it without network and files, on AWS-LC or OpenSSL |

## Not built

| Part | What that means today |
|---|---|
| Witnesses | An operator could show different logs to different people |
| Change of the keys of a log | A stolen key ends the log |
| A second receipt key | A log has receipts of one algorithm |
| Certificates of issuers | Each issuer is listed with its keys |
| Rate limits | A flood has to be stopped before the service |
| Repair, successor | A log that lost entries can only be read |
| Removal of a statement | What is registered stays |
| Programs to download | cargo builds them |

Nobody outside the project has reviewed the design or the code.

## Next

In this order:

1. A change of keys, and the second receipt
2. Witnesses, and a mode in which two operators witness each other
3. Certificates of issuers
4. Rate limits
5. A successor of a log, and repair
6. Programs for Linux with checksums and attestation, and a container image

No dates are promised. The [design](@/docs/design.md) has the reasons and the
[specification](@/docs/spec.md) the rules.

## Standards

| Document | What it covers | State |
|---|---|---|
| [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) | The SCITT architecture | Published |
| [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) | COSE receipts | Published |
| [RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html) | Statements over a hash | Published |
| [SCRAPI](https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/) | The HTTP interface | Approved, waiting to be published as an RFC |
