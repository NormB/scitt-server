+++
title = "Monitoring"
description = "Numbers for Prometheus, what to watch, and what the service says on standard error."
weight = 30

[extra]
group = "how-to"
+++

This page goes on from [backup](@/docs/backup.md): the service is stopped.

## Turn it on

`--metrics` serves numbers in the text format of Prometheus, on an address of this
machine only:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --metrics 127.0.0.1:9090 \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```sh
curl -s http://127.0.0.1:9090/metrics | grep '^# TYPE'
```

```text
# TYPE scitt_build_info gauge
# TYPE scitt_entries gauge
# TYPE scitt_unchecked_entries gauge
# TYPE scitt_last_complete_check_timestamp_seconds gauge
# TYPE scitt_entries_by_signature gauge
# TYPE scitt_tls_handshakes_total counter
# TYPE scitt_classical_tls_allowed gauge
# TYPE scitt_tls_certificate_end_timestamp_seconds gauge
# TYPE scitt_tls_certificate_chosen_total counter
# TYPE scitt_commit_seconds histogram
# TYPE scitt_refusals_total counter
# TYPE scitt_connections_per_address gauge
# TYPE scitt_connections_refused_total counter
# TYPE scitt_rate_limit_per_minute gauge
# TYPE scitt_rate_limit_exceptions gauge
# TYPE scitt_rate_limited_total counter
# TYPE scitt_rate_forgotten_addresses_total counter
# TYPE scitt_clock_behind_seconds gauge
# TYPE scitt_queue gauge
# TYPE scitt_disk_free_bytes gauge
# TYPE scitt_read_only gauge
# TYPE scitt_metrics_read_errors_total counter
```

A log with [witnesses](@/docs/witnesses.md) has five more, and two more if its receipts wait for
them. No issuer, subject or address is
in them.

## What to watch

| Metric | Meaning | Look when |
|---|---|---|
| `scitt_read_only` | 1 if nothing is registered; `reason` is `disk` or `anchor`, and with witnesses `witness` or `witnesses-unasked` | It is 1. For `anchor` and `witness`, read [backup](@/docs/backup.md) before you do anything |
| `scitt_disk_free_bytes` | Free space for the log and for the anchor file, by `disk` | It nears 256 MiB for `log`, or 1 MiB for `anchor` |
| `scitt_commit_seconds` | Time to write a batch of entries and sync it | It grows: the disk is slow |
| `scitt_queue` | Requests that use the log or wait for it | It nears `--max-waiting`. More get the status 503 |
| `scitt_unchecked_entries` | Older entries that are still compared after a start | It does not fall to 0 |
| `scitt_last_complete_check_timestamp_seconds` | When every entry had been compared last, in seconds since 1970 | It is long ago |
| `scitt_metrics_read_errors_total` | Numbers that could not be read | It is over 0 |
| `scitt_rate_limited_total` | Requests refused by a [limit](@/docs/limits.md), by `address` or `issuer` | It grows: somebody asks too often, or your limit is too low |
| `scitt_connections_refused_total` | Connections closed because their address had too many | It grows |
| `scitt_long_answers_refused_total` | From 0.2.2 on: long answers refused because their address had its [share](@/docs/limits.md) of the memory | It grows |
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

For Prometheus:

```yaml
scrape_configs:
  - job_name: scitt-server
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

## What it says

The service writes to standard error, which under systemd is the journal:

| Message | Meaning |
|---|---|
| `READ-ONLY: ...` | The anchor file does not confirm the log, and why |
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
