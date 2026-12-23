+++
title = "Status"
description = "What is built, what is not, and what comes next."
weight = 51

[extra]
group = "project"
+++

| Crate | Version |
|---|---|
| scitt-server | [0.1.0](https://crates.io/crates/scitt-server/0.1.0) |
| scitt-client | [0.1.0](https://crates.io/crates/scitt-client/0.1.0) |
| scitt | [0.1.0](https://crates.io/crates/scitt/0.1.0) |

No independent audit of the design or the code has been made. The
[threat model](@/docs/threat-model.md) says what users have to trust an operator for.

## What stays as it is

- A log made with 0.1.0 opens in every later version 0.x, or that version has a
  command that converts it. The same is true for its keys, its anchor file and the
  state of a witness.
- Libraries, options and exit statuses follow the
  [rules of Cargo](https://doc.rust-lang.org/cargo/reference/semver.html) for 0.x: a
  change that breaks a caller needs 0.2.0.
- The entry of a statement is computed in the same way as long as a log lives. Its
  signed policy names the rule.

## Built

| Part | What works |
|---|---|
| Interface | The four resources of SCRAPI 11, and read-only ones for the whole log |
| Post-quantum by default | ML-KEM for connections, ML-DSA for signatures. Every weaker choice is an [option by name](@/docs/post-quantum.md) |
| Statements | Hashes only, signed with ML-DSA, or with a classical algorithm by an issuer that the policy names for it |
| Receipts | COSE receipts with ML-DSA-65 or ML-DSA-87, and with ES256 for clients that ask for it |
| Keys | [Replaced or withdrawn](@/docs/change-keys.md) by a statement that an operator signs. A log can have several operators |
| Log | In this version one SQLite file, one commit for statements that come at the same time |
| Checkpoints | One for each commit, with ML-DSA-44, and with Ed25519 beside it if the operator wants |
| Tiles | The tree and the statements, for everybody |
| Policy | In the log, with changes that an operator signs elsewhere |
| Witness | [For the logs of other operators](@/docs/witness.md): it signs a checkpoint only if that extends the last one |
| Old copies | Found at the start with an anchor file |
| Operation | TLS with renewal, backup, `verify`, metrics, a limit for free disk |
| Client | Keys, statements, registration, checks offline, withdrawn keys |
| Library | All of it without network and files, on AWS-LC or OpenSSL |

## Not built

| Part | What that means today |
|---|---|
| Sending checkpoints to witnesses | An operator could show different logs to different people |
| Cosignatures in the client | `scitt-client` does not read checkpoints |
| A change of the ML-DSA-44 checkpoint key | If it is stolen, the log has to end |
| Certificates of issuers | Each issuer is listed with its keys |
| Rate limits | A flood has to be stopped before the service |
| Repair, successor | A log that lost entries can only be read |
| Removal of a statement | What is registered stays. [`init --allow-removal`](@/docs/policy.md#removal) keeps the way open |
| Programs to download | cargo builds them |

## Next

In this order:

1. Checkpoints that the log sends to its witnesses
2. Certificates of issuers
3. Rate limits
4. A successor of a log, repair, and removal
5. Programs for Linux with checksums and attestation, and a container image

No dates are promised. The [design](@/docs/design.md) has the reasons and the
[specification](@/docs/spec.md) the rules.

## Standards

| Document | What it covers | State |
|---|---|---|
| [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) | The SCITT architecture | Published |
| [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) | COSE receipts | Published |
| [RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html) | Statements over a hash | Published |
| [SCRAPI](https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/) | The HTTP interface | Approved, waiting to be published as an RFC |
