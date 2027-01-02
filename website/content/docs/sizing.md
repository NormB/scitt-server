+++
title = "Sizing"
description = "How much disk and processor time a service needs, and what to set for a large one."
weight = 40

[extra]
group = "how-to"
+++

For a team, any machine does: a service that gets 100 statements a day needs about 0.3 GB of disk in a year.
Read this page if you expect many more, or a log that lives for years.

One process serves one log. Plan for the disk first, because a log only grows.
[Capacity](@/docs/capacity.md) has what was measured, on which machine and with which commands.

## Disk

| What | Size |
|---|---|
| An entry with a statement signed with ML-DSA-65 | About 4.2 KB |
| The same with ES256 | About 0.35 KB |
| A certificate with ML-DSA-65 in a statement | About 5.5 KB more for each |
| A checkpoint | About 3.4 KB for each commit. Statements that come at the same time share one |

Computed from that, for ML-DSA-65:

| New entries | Disk in a year, if many share a checkpoint | If each comes alone |
|---|---|---|
| 1 a second | 130 GB | 240 GB |
| 10 a second | 1.3 TB | 2.4 TB |
| 100 a second | 13 TB | 24 TB |

- An answer is sent after the entry is on the disk. So a disk that syncs quickly gives quick
  answers: watch `scitt_commit_seconds`.
- With less than 256 MiB free, nothing is registered. `--min-free-disk` changes that.

## Processor

A registration or a receipt takes about 0.5 ms of a core, measured with ML-DSA-65 on arm64 at
2.6 GHz.

## Issuers

A policy has at most 4 MiB, which is about 1,500 issuers with a key for ML-DSA-65 each. Issuers
that share a [certificate authority](@/docs/issuer-certificates.md) need less room there.

## Settings for many clients

| Option | Default | Change it when |
|---|---|---|
| `--max-connections` | 4096 | `scitt-client` or others wait for a connection |
| `--max-waiting` | 4096 | Clients get the status 503 with the word `queue` |
| `--requests-per-minute` | 12000 for each address | Many programs share one address, or a [proxy](@/docs/limits.md#behind-a-proxy) is in front |
| `--entries-per-minute` | 6000 for each issuer | A build system registers more |
| `--connections-per-address` | A quarter of all | As for the requests |

## Move a log

Stop the service, move the whole directory and the anchor file, and name the new place of that
file with `--anchor` at each start. No command can give a log another address yet.

## Take readers away from the service

`scitt-server export` writes the log as [files](@/docs/copies.md#hand-out-the-files), which any
web server or cache can serve. Tiles and full bundles of statements never change. The service
then has only the registrations and the receipts.

## A start and a check

- A start compares the newest 65,536 entries with the tree. The older ones follow while the
  service runs, and it stops if one is wrong. `scitt_unchecked_entries` says how many are left.
  `--check-all` compares all of them first.
- The first start after 0.1.0, after `restore` or from a `backup` compares everything
  first. So does a start after somebody else changed the database.
- If an entry is wrong, the service stops, and the reason is in `damage.txt` in the directory of
  the log.
- `scitt-server verify` checks every signature, and uses all processors.

## Next

- [Monitoring](@/docs/monitoring.md): see what your service really needs.
- [Limits and proxies](@/docs/limits.md).
