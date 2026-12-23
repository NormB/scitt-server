# What the service was measured to handle

State: 23 December 2026, for the version after 0.1.0. "Before" is commit `80515be`,
which has the service of 0.1.0.

**The machine:** 14 ARM processors at 2.6 GHz, 122 GB of memory, one NVMe SSD, Linux
6.8, Rust 1.99. **It was not idle.** Other programs kept 60 to 130 threads running on
its 14 processors all the time (the "load" below), and the clients of each measurement
ran on it too. So the numbers for each second are lower than what a machine of its own
gives, and differ from round to round. Processor time differs much less: compare that.

"Processor time" is that of the service for one request, on all threads, with TLS where
the table says so. Statements and receipts have ML-DSA-65 signatures, and each
statement was signed before.

## Registrations

Each client sends its next statement when it has the receipt for the last. Medians of
three rounds of five seconds, new and old in turn, on the SSD, load 62 to 131.

| Clients | | Before: receipts in a second | 503 in 5 s | Processor time | After: receipts in a second | 503 | Processor time |
|---|---|---|---|---|---|---|---|
| 1 | HTTP | 63 | 0 | 1.47 ms | 41 | 0 | 1.66 ms |
| 64 | HTTP | 1,498 | 0 | 0.45 ms | 1,049 | 0 | 0.49 ms |
| 256 | HTTP | 1,583 | 52,099 | 0.59 ms | 1,243 | 0 | 0.44 ms |
| 1,000 | HTTP | 906 | 52,339 | 0.63 ms | 1,911 | 0 | 0.46 ms |
| 4,000 | HTTP | 1,199 | 49,745 | 0.62 ms | 5,294 | 0 | 0.46 ms |
| 64 | TLS | 964 | 0 | 0.49 ms | 1,743 | 0 | 0.53 ms |
| 256 | TLS | 1,341 | 53,040 | 0.67 ms | 3,314 | 0 | 0.48 ms |
| 1,000 | TLS | 1,256 | 52,249 | 0.67 ms | 4,999 | 0 | 0.47 ms |
| 4,000 | TLS | 882 | 44,620 | 0.80 ms | 4,099 | 0 | 0.51 ms |

**With few clients the new service was slower here:** 41 receipts in a second in place of
63 with one client, and 1,049 in place of 1,498 with 64. Each statement went through a
thread of its own for writing. Since then the thread that brings a statement writes it
itself if nobody else writes. This table is from before that change, and is measured
again before the release.

**The limits for one client were off** (see the commands), because one address and one
issuer sent everything. By default an issuer registers 6,000 new entries in a minute.

With 4,000 clients the old service also closed 3,000 to 3,700 connections. It used 72 MiB
of memory at most, the new one 259 MiB.

With the log in a file system in memory, so that no disk is waited for, the new service
gave 2,564 to 8,157 receipts in a second to 1,000 clients over HTTP, for 0.37 ms of
processor time each. The old one gave 1,103 to 1,304, for 0.56 ms.

**What limits it:** signatures, not the database. A registration has two ML-DSA-65
signatures and the check of one:

| One operation, one processor | Sign | Verify |
|---|---|---|
| ML-DSA-65 | 169 µs | 56 µs |
| ML-DSA-87 | 206 µs | 90 µs |
| ES256 | 18 µs | 49 µs |

Writing an entry into the log, in large commits, takes 33 µs of processor time with
ML-DSA-65 and 26 µs with ES256. One log has one writer, so that is its limit: about
30,000 entries in a second [computed, not measured].

## Reads

A log of one million entries, 4.2 GB. One round, load 77 to 115, over HTTP.

| Answers in a second | Before, 64 clients | After, 64 | Before, 1,000 | After, 1,000 |
|---|---|---|---|---|
| Receipt, signed for each request | 1,599 | 5,417 | 1,336 | 6,304 |
| Statement | 7,574 | 22,175 | 1,631 | 35,293 |
| Tile | 11,764 | 24,063 | 8,885 | 48,170 |
| Checkpoint | 17,158 | 23,473 | 11,021 | 27,000 |

With 1,000 clients the old service answered most requests with 503. A proof took 145 µs
of processor time before, and 48 µs after, because the hashes that every proof needs are
kept in memory: 32 MB at most.

## A start

Until the service listens. "Before" compared every entry first.

| Entries | Size | Before | After | Memory after |
|---|---|---|---|---|
| 1,000,000 | 4.2 GB | 8.1 to 14.4 s | 0.34 to 0.49 s | 72 MiB |
| 10,000,000 | 42 GB | 1,235 s | 0.81 to 0.85 s; 4.9 s with nothing of the log in memory | 73 MiB |

The new one compares the newest 65,536 entries first and the others while it runs, with
half of one processor. How long that takes, and how fast the service is meanwhile, has
not been measured yet. The time before for ten million entries is one run, with not all
of the log in memory. The first start after 0.1.0 compares every entry, as before.

## Checks, backups and disk

- **`verify`** checks every signature again. One million entries took 85 and 102 s
  before, and 19 and 22 s after, because it uses all processors.
- **`backup`** copies the whole log: 92 s for one million entries, 1,219 s for ten
  million (42 GB), with 10 MiB of memory. The service can run meanwhile. This has not
  changed.
- **Disk.** An entry with ML-DSA-65 takes about 4.2 KB, and one with ES256 about 0.35 KB.
  Each commit adds a checkpoint of about 3.4 KB, so a log that gets one statement at a
  time grows by about 7.6 KB for each.

## What was in the way

| Limit | Now |
|---|---|
| 128 requests at a time, 256 connections; the others got 503 | 4,096 of each. `--max-waiting`, `--max-connections` |
| Every read and every signature waited for the one lock of the log | Reads have connections of their own. Only the write is in order |
| A thread stood still for each statement that waited for the disk | No thread waits |
| A commit took 128 statements at most | 4,096, or 32 MiB |
| A proof read the same tiles again and again | Hashes of older tiles stay in memory |
| Each statement compared its issuer with every issuer of the policy | One look into a table |
| A start read the whole log | It reads the newest entries. The others follow |
| `verify` used one processor | It uses all |

## What still limits it

- **One process for each log.** Many logs in one process, a policy that names thousands
  of issuers outside of its own statement, backups that copy only what is new, and
  entries in an object store need a new form of storage or new statements.
  [The design](design.md#growing-further) has the way and its cost.
- **A log of more than ten million entries** has not been measured in all of this yet.

## The commands

```sh
cargo build --release -p scitt-server

# A log of one million entries. SCITT_CAPACITY_SIGNATURES=copied is faster, and
# nothing but `verify` finds it.
SCITT_CAPACITY_LOG=/data/million SCITT_CAPACITY_ENTRIES=1000000 \
  cargo test --release -p scitt-server --lib make_a_log -- --ignored --nocapture

# Registrations, into a new log in $TMPDIR. Limits for one client are off, because
# here one address and one issuer send everything.
export SCITT_CAPACITY_CLIENTS=1,64,256,1000,4000 SCITT_CAPACITY_SECONDS=5
SCITT_CAPACITY_OPTIONS="--entries-per-minute none --requests-per-minute none
  --connections-per-address none" \
  cargo test --release -p scitt-server --test capacity registrations -- --ignored --nocapture

# Reads and a start
SCITT_CAPACITY_LOG=/data/million \
  cargo test --release -p scitt-server --test capacity reads -- --ignored --nocapture
SCITT_CAPACITY_LOG=/data/million \
  cargo test --release -p scitt-server --test capacity start -- --ignored --nocapture

# Signatures, on one processor
cargo test --release -p scitt-server --test capacity signatures -- --ignored --nocapture
```

`SCITT_CAPACITY_PROGRAM` names another `scitt-server`, for example an older one.
