+++
title = "Sizing"
description = "How much processor, disk and memory a service needs, and what to set for a large one."
weight = 37

[extra]
group = "how-to"
+++

One service writes to one log. Plan for the disk first, because a log only grows.

## Disk

| What | Size |
|---|---|
| An entry with a statement signed with ML-DSA-65 | About 4.8 KB |
| A certificate with ML-DSA-65 in a statement | About 5.5 KB more for each |
| A checkpoint | About 3.4 KB for each commit. Statements that come at the same time share one |

| New entries | Disk in a year |
|---|---|
| 1 a second | About 150 GB |
| 10 a second | About 1.5 TB |
| 100 a second | About 15 TB |

The checkpoints come on top. If each statement comes alone, add 3.4 KB for each.

- An answer is sent after the entry is on the disk. So a disk that syncs quickly gives quick
  answers: watch `scitt_commit_seconds`.
- With less than 256 MiB free, nothing is registered. `--min-free-disk` changes that.

## Processor

A registration or a receipt takes about 0.5 ms of a core, measured with ML-DSA-65 on arm64 at
2.6 GHz.

## Settings for many clients

| Option | Default | Change it when |
|---|---|---|
| `--max-connections` | 4096 | `scitt-client` or others wait for a connection |
| `--max-waiting` | 4096 | Clients get the status 503 with the word `queue` |
| `--requests-per-minute` | 12000 for each address | Many programs share one address, or a [proxy](@/docs/limits.md#behind-a-proxy) is in front |
| `--entries-per-minute` | 6000 for each issuer | A build system registers more |
| `--connections-per-address` | A quarter of all | As for the requests |

## Take readers away from the service

`scitt-server export` writes the log as [files](@/docs/copies.md#hand-out-the-files), which any
web server or cache can serve. Tiles and full bundles of statements never change. The service
then has only the registrations and the receipts.

## A start and a check

- A start compares the newest 65,536 entries with the tree. The older ones follow while the
  service runs, and it stops if one is wrong. `scitt_unchecked_entries` says how many are left.
  `--check-all` compares all of them first.
- `scitt-server verify` checks every signature, and uses all processors.
