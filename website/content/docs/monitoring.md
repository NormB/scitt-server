+++
title = "Monitoring"
description = "Numbers for Prometheus, what to watch, and what the service says on standard error."
weight = 32

[extra]
group = "how-to"
+++

A service that still answers can have stopped registering, for example because the disk is full. Turn on the
metrics, and let a program such as [Prometheus](https://prometheus.io/) tell you.

This page goes on from [backup](@/docs/backup.md): the service is stopped.

## Turn it on

`--metrics` serves numbers in the text format of Prometheus, on an address of this
machine only:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --metrics 127.0.0.1:9090 \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

Is it registering? 0 means yes:

```sh
curl -s http://127.0.0.1:9090/metrics | grep '^scitt_read_only'
```

```text
scitt_read_only{reason="disk"} 0
scitt_read_only{reason="anchor"} 0
scitt_read_only{reason="clock"} 0
```

No issuer, subject or address is in the numbers.

## Four alarms to begin with

Tell Prometheus where the service is:

```yaml
scrape_configs:
  - job_name: scitt-server
    static_configs:
      - targets: ["127.0.0.1:9090"]
rule_files: ["scitt.yml"]
```

And save these rules as `scitt.yml` beside its configuration:

```yaml
groups:
  - name: scitt
    rules:
      - alert: ScittDown
        expr: up{job="scitt-server"} == 0
        for: 5m
      - alert: ScittRegistersNothing
        expr: max by (instance, reason) (scitt_read_only) == 1
        for: 2m
      - alert: ScittDiskGetsFull
        expr: scitt_disk_free_bytes{disk="log"} < 2e9
      - alert: ScittCertificateEnds
        expr: scitt_tls_certificate_end_timestamp_seconds - time() < 14 * 86400
```

If one of them comes, the table says what to do. With [witnesses](@/docs/witnesses.md), add
`scitt_quorum_missing_seconds > 600`.

## All numbers

A log with [witnesses](@/docs/witnesses.md) has five more than another one, and two more if its receipts
wait for them. This lists those of your service:

```sh
curl -s http://127.0.0.1:9090/metrics | grep -c '^# TYPE'
```

```text
23
```

| Metric | Meaning | Look when |
|---|---|---|
| `scitt_read_only` | 1 if nothing is registered; `reason` is `disk`, `anchor` or `clock`, and with witnesses `witness` or `witnesses-unasked` | It is 1. For `anchor` and `witness`, read [backup](@/docs/backup.md) before you do anything. For `clock`, see [the clock](#the-clock) |
| `scitt_disk_free_bytes` | Free space for the log and for the anchor file, by `disk` | It nears 256 MiB for `log`, or 1 MiB for `anchor` |
| `scitt_commit_seconds` | Time to write a batch of entries and sync it | It grows: the disk is slow |
| `scitt_queue` | Requests that use the log or wait for it | It nears `--max-waiting`. More get the status 503 |
| `scitt_unchecked_entries` | Older entries that are still compared after a start | It does not fall to 0 |
| `scitt_last_complete_check_timestamp_seconds` | When every entry had been compared last, in seconds since 1970 | It is long ago |
| `scitt_metrics_read_errors_total` | Numbers that could not be read | It is over 0 |
| `scitt_rate_limited_total` | Requests refused by a [limit](@/docs/limits.md), by `address` or `issuer` | It grows: somebody asks too often, or your limit is too low |
| `scitt_connections_refused_total` | Connections closed because their address had too many | It grows |
| `scitt_long_answers_refused_total` | Long answers refused because their address had its [share](@/docs/limits.md#what-is-limited) of the memory | It grows |
| `scitt_rate_forgotten_addresses_total` | Addresses that were forgotten too early | It grows: there are too many addresses to limit each |
| `scitt_quorum_missing_seconds` | For how long the log grew and too few witnesses signed | It nears `--quorum-warning` |
| `scitt_receipts_waiting`, `scitt_receipts_waiting_seconds` | How many entries [wait for witnesses](@/docs/witnesses.md#let-receipts-wait), and the age of the oldest | The age is over 60 seconds |
| `scitt_cosignature_size`, `scitt_cosignature_timestamp_seconds` | Size and time of the last signature of each `witness` | One stands still |
| `scitt_cosignature_failures_total` | Attempts that gave no good signature, by `witness` | It grows |
| `scitt_refusals_total` | Refusals by the first word of the [problem](@/docs/http-api.md#errors) | `storage` is over 0, or one word jumps |
| `scitt_entries` | Entries in the log | It stands still although statements come |
| `scitt_entries_by_signature` | Entries by `signature`: `post-quantum` or `classical` | You wonder whether an issuer still needs a classical key |
| `scitt_tls_handshakes_total` | TLS connections by `result`: `post-quantum`, `classical`, `refused-without-ml-kem`, `refused-without-common-signature`, `ended-by-client-unknown-ca` or `failed` | A `refused` one grows: clients are too old. Or `ended-by-client-unknown-ca`: they do not trust your certificate |
| `scitt_tls_certificate_chosen_total` | How often each `certificate`, `ml-dsa` or `classical`, was given to a client | You wonder whether a client still needs the classical one |
| `scitt_tls_certificate_end_timestamp_seconds` | When each `certificate` ends, in seconds since 1970 | It is less than 14 days away |
| `scitt_classical_tls_allowed` | 1 with `serve --allow-classical-tls` | It is 1 and should not be |
| `scitt_clock_behind_seconds` | How far the newest entry is ahead of the clock | It is over 0: the clock went back, and new entries get the time of the newest |
| `scitt_build_info` | The version | After an upgrade |

## What it says

The service writes to standard error, which under systemd is the journal:

| Message | Meaning |
|---|---|
| `READ-ONLY: ...` | Nothing is registered, and why: the anchor file does not confirm the log, a disk is almost full, or the clock is far ahead |
| `READ-ONLY ended: ...` | The disk has room again, or the clock is right again |
| `REFUSED: ...` | Statements in the name of an issuer of your policy were refused, how many and why. At most once a minute for each issuer and reason. Somebody else can have sent them |
| `CLOCK: ...` | The newest entry is ahead of the clock: see [the clock](#the-clock). At the start and once a day |
| `CLOCK TAKEN: ...` | The time that is taken for right, because the log had none to compare with: once after an update from 0.4.0 or older, and with `--allow-wrong-times` if the file `clock` is missing. Look whether it is right |
| `CLOCK CONFIRMED: ...` | At a start with `--confirm-clock`. Leave it out at the next one |
| `WRONG TIMES ALLOWED: ...` | At each start with `--allow-wrong-times`, and once a day, while an entry is more than an hour ahead of the clock |
| `NOT NEEDED: --allow-wrong-times ...` | No entry is ahead of the clock. Take it out: with it the log goes on when the clock is wrong |
| `NO EFFECT: --confirm-clock ...` | The newest entry is ahead of the clock, and this option does not help: see [the clock](#the-clock) |
| `NOT NEEDED: --confirm-clock ...` | It is still in the command. Take it out: with it every start takes the clock for right |
| `KEY WITHOUT A CERTIFICATE: ...`, `CERTIFICATE WITHOUT A KEY: ...` | One is not used, because the other is missing in its file |
| `INSECURE: plain HTTP on ...` | At every start with `--insecure-plain-http-on-network` |
| `Plain HTTP: ...` | At every start with `--plain-http` or the option before: a proxy in front has to require ML-KEM |
| `WRONG ADDRESS: ...` | The log was made with an address of another scheme, `http` or `https`, than the one it is served at. That is in its answers |
| `CLIENT LIMITS: ...` | No proxy is named. If there is one, read [limits and proxies](@/docs/limits.md) |
| `NO EFFECT: ...` | A limit for an issuer that the policy does not have, or for this machine |
| `WITNESS: ...` | A witness of the log gave no good signature, or is well again |
| `CLASSICAL TLS TO WITNESSES ALLOWED: ...`, `HTTP TO WITNESSES ALLOWED: ...` | At every start with the option |
| `CONVERTED: ...` | The database has a [new format](@/docs/upgrade.md), and an older version cannot open it any more |
| `CLASSICAL TLS ALLOWED: ...` | At every start with `--allow-classical-tls` |
| `CLASSICAL ISSUER: ...` | At every start, for each issuer that may sign without ML-DSA |
| `CLASSICAL RECEIPT KEY: ...` | At every start, for an active receipt key that is not ML-DSA |
| `WITHDRAWN RECEIPT KEY: ...` | At every start, for each [withdrawn key](@/docs/change-keys.md#if-a-receipt-key-was-stolen), with the reason |
| `CERTIFICATE ENDS: ...`, `CERTIFICATE EXPIRED: ...` | From 14 days before the end, at a start, after a SIGHUP and once a day |
| `TWO AUTHORITIES: ...` | The two certificates are from different ones: read [TLS](@/docs/tls.md#two-certificates) |
| `the old certificate stays: ...` | After a SIGHUP, the new files are wrong |
| `The anchor file is on the same file system as the log. ...` | One snapshot can take both back |

A process that ends by itself has the reason in its last line. After a failed
write it always ends: nobody knows then what is on the disk, and the next start
checks the newest entries before it answers.

## The clock

Every entry has the time of its registration, and that never goes back. One entry with a year that is too late would
give every later one that year too. So the service takes nothing new while its clock is more than 31 days ahead of the
last good time that it knows. It gives receipts all the same, and the journal has both times:

- **The clock is wrong.** Put it right. The service goes on by itself.
- **The clock is right,** and the service was off for that long. Start it once with `--confirm-clock`, and leave
  that out afterwards. If the clock was more than 31 days behind for a time, the right one needs it too.

An error of less than 31 days is not found, nor are several such steps. Use a time service such as `chrony` or `systemd-timesyncd`, and watch
`scitt_clock_behind_seconds`.

**An entry from the future.** If the newest entry is more than an hour ahead of the clock, nothing new is taken either.
`scitt-server verify` counts such entries in a line with `TIMES`. Look at the clock first:

- **The clock is wrong now.** Put it right. The service goes on by itself.
- **The entry is wrong:** the clock was wrong when it was made. No command takes it out. If it is only some days ahead,
  you can wait: the service goes on when the clock has passed it. Else make a new log with `scitt-server init`, in a new
  directory and with another name. If you must go
  on with this one, start it each time with `--allow-wrong-times`: every new entry gets the wrong time of that one
  until the clock has passed it.

## Is it up?

`GET /` answers 200 with a short text. It says that the process answers, not that
it registers: `scitt_read_only` says that.

## Check the log itself

`scitt-server verify --data ./log` checks every statement, signature and
checkpoint while the service runs. Run it as a regular job, and keep checkpoints
elsewhere: with `--checkpoint FILE` it also shows that the log continues them.

<!-- docs-test: stop -->
```sh
scitt-server verify --data ./log --checkpoint kept.txt | tail -n 1
```

```text
The log continues each of the 1 checkpoints given.
```

## If it does not work

- **`curl` gets no connection on port 9090:** the service was started without `--metrics`, or with another
  address. The numbers are on this machine only, so a Prometheus elsewhere needs a tunnel or an agent here.
- `127.0.0.1:9090: Address in use`: a Prometheus on the same machine has that port too. Take
  `--metrics 127.0.0.1:9095`.

## Next

- [Backup and restore](@/docs/backup.md): what `READ-ONLY` means.
- [Sizing](@/docs/sizing.md): how fast the disk fills.
