+++
title = "Status"
description = "What is built, what is not, and what stays as it is."
weight = 61

[extra]
group = "project"
+++

Read this before you plan with the programs: what works today, what does not, and what later versions will
keep.

| Crate | Version |
|---|---|
| scitt-server | [0.5.0](https://crates.io/crates/scitt-server/0.5.0) |
| scitt-client | [0.5.1](https://crates.io/crates/scitt-client/0.5.1) |
| scitt | [0.3.0](https://crates.io/crates/scitt/0.3.0) |

No independent audit of the design or the code has been made. The
[threat model](@/docs/threat-model.md) says what users have to trust an operator for.

## What stays as it is

- A log made with 0.1.0 opens in every later version 0.x, or that version has a
  command that converts it. The same is true for its keys, its anchor file and the
  state of a witness.
- Libraries, options and exit statuses follow the
  [rules of Cargo](https://doc.rust-lang.org/cargo/reference/semver.html) for 0.x: a
  change that breaks a caller needs the next 0.x version.
- The entry of a statement is computed in the same way as long as a log lives. Its
  signed policy names the rule.

## Built

| Part | What works |
|---|---|
| Interface | The four resources of RFC 10103, and read-only ones for the whole log |
| Post-quantum by default | ML-KEM for connections, ML-DSA for signatures, and for [certificates](@/docs/tls.md#two-certificates) if you have them. Every weaker choice is an [option by name](@/docs/post-quantum.md) |
| Statements | Hashes only, signed with ML-DSA, or with a classical algorithm by an issuer that the policy names for it. [By key or by certificate](@/docs/issuer-certificates.md) |
| Receipts | COSE receipts with ML-DSA-65 or ML-DSA-87, and with ES256 for clients that ask for it |
| Keys | [Replaced or withdrawn](@/docs/change-keys.md) by a statement that an operator signs. A log can have several operators |
| Log | In this version one SQLite file, one commit for statements that come at the same time |
| Checkpoints | One for each commit, with ML-DSA-44, and with Ed25519 beside it if the operator wants |
| Tiles | The tree and the statements, for everybody |
| Policy | In the log, with changes that an operator signs elsewhere |
| Witnesses | The log [asks them](@/docs/witnesses.md) to sign each new checkpoint. Receipts can [wait for them](@/docs/witnesses.md#let-receipts-wait). The program can also [be one](@/docs/witness.md) |
| Copies | [Followed, searched and exported](@/docs/copies.md), with a check of every decision of the operator |
| Old copies | Found at the start with an anchor file and with the witnesses. Lost entries can be [given back](@/docs/restore.md) |
| Limits | For [each address and each issuer](@/docs/limits.md), as the operator chooses |
| To try | [One command](@/docs/server.md#scitt-server-try) makes and runs a log for this machine |
| Operation | TLS with renewal, backup that keeps the last copies, `verify`, metrics, a limit for free disk |
| Packages | Static programs for Linux, a [container image](@/docs/container.md) and [systemd units](@/docs/systemd.md), with checksums and attestation |
| Client | Keys, statements, registration, checks offline, withdrawn keys, [receipts of several services](@/docs/receipts.md), [proofs with witnesses](@/docs/proofs.md) |
| Many files | [One statement for thousands of files](@/docs/lists.md). Each can be shown alone, and taken out later |
| Keys elsewhere | Operators and issuers can sign with a [KMS, an HSM or a smart card](@/docs/signers.md) |
| AI agents | [Tools](@/docs/agents.md) to check and to register, for programs with the Model Context Protocol |
| Library | All of it without network and files, on AWS-LC or OpenSSL |

## Not built

| Part | What that means today |
|---|---|
| Many logs in one process | One process serves one log. A policy has room for about 1,500 issuers with their own keys |
| A change of the ML-DSA-44 checkpoint key | If it is stolen, the log has to end |
| Revocation of certificates | It is not checked. Take the root or the issuer out of the policy |
| Successor | A log that lost entries, and that nobody has a copy of, can only be read |
| Removal of a statement | What is registered stays. [`init --allow-removal`](@/docs/policy.md#removal) keeps the way open |

No dates are promised. The [design](@/docs/design.md) has the reasons and the
[specification](@/docs/spec.md) the rules.

## Standards

| Document | What it covers | State |
|---|---|---|
| [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) | The SCITT architecture | Published |
| [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) | COSE receipts | Published |
| [RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html) | Statements over a hash | Published |
| [RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html) | The HTTP interface, also called SCRAPI | Published |
