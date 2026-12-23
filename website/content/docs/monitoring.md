+++
title = "Monitoring"
description = "Numbers for Prometheus, what to watch, and what the service says on standard error."
weight = 26

[extra]
group = "how-to"
+++

This page goes on from [backup](@/docs/backup.md): the service is stopped.

## Turn it on

`--metrics` serves numbers in the text format of Prometheus, on an address of this
machine only:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --metrics 127.0.0.1:9090 --listen 127.0.0.1:8443 \
  --tls-cert tls/cert.pem --tls-key tls/key.pem
```

```sh
curl -s http://127.0.0.1:9090/metrics | grep '^# TYPE'
```

```text
# TYPE scitt_build_info gauge
# TYPE scitt_entries gauge
# TYPE scitt_entries_by_signature gauge
# TYPE scitt_tls_handshakes_total counter
# TYPE scitt_classical_tls_allowed gauge
# TYPE scitt_commit_seconds histogram
# TYPE scitt_refusals_total counter
# TYPE scitt_clock_behind_seconds gauge
# TYPE scitt_queue gauge
# TYPE scitt_disk_free_bytes gauge
# TYPE scitt_read_only gauge
```

No issuer, subject or address is in them.

## What to watch

| Metric | Meaning | Look when |
|---|---|---|
| `scitt_read_only` | 1 if nothing is registered; `reason` is `disk` or `anchor` | It is 1. For `anchor`, read [backup](@/docs/backup.md) before you do anything |
| `scitt_disk_free_bytes` | Free space for the log and for the anchor file, by `disk` | It nears 256 MiB for `log`, or 1 MiB for `anchor` |
| `scitt_commit_seconds` | Time to write a batch of entries and sync it | It grows: the disk is slow |
| `scitt_queue` | Requests that use the log or wait for it | It nears 128. More get the status 503 |
| `scitt_refusals_total` | Refusals by the first word of the [problem](@/docs/http-api.md#errors) | `storage` is over 0, or one word jumps |
| `scitt_entries` | Entries in the log | It stands still although statements come |
| `scitt_entries_by_signature` | Entries by `signature`: `post-quantum` or `classical` | You wonder whether an issuer still needs a classical key |
| `scitt_tls_handshakes_total` | TLS connections by `result`: `post-quantum`, `classical`, `refused-without-ml-kem` or `failed` | `refused-without-ml-kem` grows: clients are too old |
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
| `Plain HTTP: ...` | At every start without a certificate: a proxy in front has to require ML-KEM |
| `CLASSICAL TLS ALLOWED: ...` | At every start with `--allow-classical-tls` |
| `CLASSICAL ISSUER: ...` | At every start, for each issuer that may sign without ML-DSA |
| `CLASSICAL RECEIPT KEY: ...` | At every start, for an active receipt key that is not ML-DSA |
| `WITHDRAWN RECEIPT KEY: ...` | At every start, for each [withdrawn key](@/docs/change-keys.md#if-a-receipt-key-was-stolen), with the reason |
| `the old certificate stays: ...` | After a SIGHUP, the new files are wrong |
| `The anchor file is on the same file system as the log. ...` | One snapshot can take both back |

A process that ends by itself has the reason in its last line. After a failed
write it always ends: nobody knows then what is on the disk, and the next start
checks the whole log.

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
