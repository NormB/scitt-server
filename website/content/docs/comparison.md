+++
title = "Other services"
description = "What other transparency services do, as read on 22 December 2026, and when to take one of them."
weight = 62

[extra]
group = "project"
+++

scitt-server is not the first. These exist, and are not connected with this
project. Each was read at its source on 22 December 2026, in the revision that the
[design](@/docs/design.md#sources) names; they may have changed since.

| Project | What it is | License | Differs from scitt-server in |
|---|---|---|---|
| [scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger) | Microsoft's service on the Confidential Consortium Framework | MIT | Trusted hardware (AMD SEV-SNP), x86-64 only, set up by votes of its members; an older revision of SCRAPI |
| [capsule-anchor](https://github.com/action-state-group/capsule-anchor) | A Python service with a public instance | Apache-2.0 | PostgreSQL recommended in production; its SCRAPI address takes one kind of log checkpoint, other statements use its own addresses |
| [scittles](https://github.com/vcon-dev/scittles) | Python and SQLite, from the vCon community | MIT | An older SCRAPI; for an embedded payload the tree holds the hash of the payload, not the signature |
| [transparency-service](https://github.com/tradeverifyd/transparency-service) | Go, experimental by its own description | Apache-2.0 | Last change read: November 2025 |
| [Rekor v2](https://github.com/sigstore/rekor-tiles) | The log of Sigstore, on tiles | Apache-2.0 | An interface and entries of its own; not SCITT |

## What this one adds

- The current SCRAPI for any issuer that a policy admits
- Hashes only, checked by the program
- The policy in the log, signed by an operator
- A defined answer to a restored backup
- Keys that can be replaced and withdrawn, in the log
- Witnesses named in the policy, and a witness for other logs in the same program
- Copies that check every decision of the operator, and give lost entries back
- Post-quantum algorithms for receipts, checkpoints and TLS, required by default
- No database server and no queue beside it

## When to take another

| You need | Take |
|---|---|
| Proof by hardware of what the service runs | scitt-ccf-ledger |
| A public instance to try | capsule-anchor |
| Signatures of software that others can look up | Rekor, with Sigstore |

The crate [`scitt`](https://docs.rs/scitt) checks receipts of any service that
uses the tree of RFC 9162, and with a feature those of scitt-ccf-ledger.
