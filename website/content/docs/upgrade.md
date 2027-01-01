+++
title = "Upgrade from 0.1.0"
description = "Every change that can break something, what to do about it, and the way back."
weight = 40

[extra]
group = "how-to"
+++

**From 0.2, 0.3 or 0.4 to 0.5.0**, read this part only. It is enough to
[install the new program](@/docs/install.md) and to start the service again.

**If the log has an entry from the future,** the service registers nothing after the update. Look before it: 0.4.1 says so
in `scitt-server verify --data ./log`, in a line with `TIMES`. What to do is on the page about
[the clock](@/docs/monitoring.md#the-clock).

**If the file of `--tls-cert` has two certificates:** the service gives clients both from 0.4.1 on, not only the first.
Before that, give the clients the authority of the ML-DSA certificate too.

**Look at the clock.** The journal has a line `CLOCK TAKEN` with the time that the first start takes for right. If it is wrong,
stop the service at once and put the clock right: the time of an entry cannot be changed. More is on the page about
[the clock](@/docs/monitoring.md#the-clock).

**If you keep a [copy of a log](@/docs/copies.md) of 0.2 or 0.3:** the first `follow` of 0.4 converts it, and 0.3.0 cannot read it
after that. The [README](https://github.com/NormB/scitt-server/blob/main/crates/scitt-server/README.md#before-you-upgrade-to-04)
says what to keep. A log does not change.

**From 0.2**, one more change can stop a script: `scitt-client sign` refuses a subject that looks like a telephone number, an email
address or a SIP address.
[Look beforehand](https://github.com/NormB/scitt-server/blob/main/crates/scitt-client/README.md#before-you-upgrade-to-03)
whether you have such subjects.

The rest of this page is for a log or a program from version 0.1.0. `scitt-server --version` shows it.

A log made with 0.1.0 opens in 0.2.0. Some options and outputs are different, so read the first
two tables before you replace the program.

## The service

| What changed | What to do |
|---|---|
| **It does not start without a certificate**, on a loopback address too | Give `--tls-cert` and `--tls-key`. Behind a [proxy](@/docs/tls.md#behind-a-proxy) on the same machine, add `--plain-http`. If you had `--insecure-plain-http-on-network`, nothing changes |
| **The default port is 8443**, not 8080 | Add `--listen 127.0.0.1:8080` if your proxy asks there |
| **One client has [limits](@/docs/limits.md)**: 12000 requests a minute for an address, 6000 new entries for an issuer, a quarter of all connections | Behind a proxy, name it with `--trusted-proxy`, or all clients share one limit. Set your own numbers, or `none` |
| `init --url` with `http` needs `--allow-http`, and takes `localhost` and loopback addresses only | Use `https`. A log that was made with `http` opens as it is, and keeps that address |
| A witness asks a log over `http` only with `--allow-http-to-logs` | Use `https` in the file of logs |
| A start compares only the newest 65,536 entries first, and the others while it runs. The first start after 0.1.0 still compares all | Nothing. `--check-all` is as before |
| 4,096 connections and 4,096 waiting requests, not 256 and 128 | Nothing, or set your own with `--max-connections` and `--max-waiting` |
| A policy of witnesses with one name in two groups is refused | Give each witness one place |

## The client

| What changed | What to do |
|---|---|
| **`verify` counts only post-quantum signatures**. With a classical one that is needed it ends with status 11, not 0 | Add `--allow-classical-signatures` where you accept them. Leave out `--require-post-quantum`, which does nothing now |
| **The output of `verify` has a list of receipts** | Read `receipts[0].service` in place of `service`, and `keys_statements[0]` in place of `keys_statement`. The output of `register` is as before |
| `verify` reads receipts inside a statement. With a service key, a wrong one ends it with status 4 | Nothing |
| An `http` URL needs `--allow-http`, for this machine too | Use `https`, with `--ca` for a certificate of your own |

## The libraries

| Crate | What changed |
|---|---|
| `scitt-server` | `apply` takes a `&WitnessAccess`: pass `&WitnessAccess::default()` for a log without witnesses. `Service::read_only` returns a `String`, and `Registered::receipt` an `Option`. `Setup::allow_http` allows an `http` address. `Options` needs `tls`, `plain_http` or `insecure_plain_http_on_network` |
| `scitt-client` | `Settings::allow_http` allows an `http` URL |
| `scitt` | A statement or a receipt is signed only with the key that it names. A time in a CBOR tag is an error of `Category::Claims`, not `Category::Encoding` |

The [changelog](@/docs/changelog.md) has the rest.

## Upgrade a log

**The database gets a new format, and 0.1.0 cannot open it after that.** Make a backup first,
with either version:

<!-- docs-test: skip it needs a log of 0.1.0 -->
```sh
scitt-server backup --data ./log --out ./before-0.2.0
```

1. Install 0.2.0 and check the log with it. This changes nothing:
   `scitt-server verify --data ./log`.
2. Stop the old service.
3. Start the new one with the options of the first table. It converts the log, and says so
   once:

```text
CONVERTED: the log had format 6 of its database and has 7 now. scitt-server 0.1.0 cannot open it any more.
```

A log with 100,000 entries answered 1.6 seconds after this start. A log that is
[read-only](@/docs/backup.md) because nothing confirms it is not converted.

The start also writes `operator-public-key.pem`, which your users need to check
[withdrawn keys](@/docs/change-keys.md#what-users-of-the-service-do).

## Go back

0.1.0 refuses a converted log, and changes nothing in it:

```text
scitt-server: the log has format 7, and this version of scitt-server has 6. It was made by a newer version
```

The backup opens with 0.1.0, with the private keys from their own backup. **Go back only if
nothing was registered since the upgrade.** Otherwise the backup is an older copy, which must
never go on as the log.

## From an older version than 0.1.0

A log made with 0.1.0-alpha.3 opens. One with a text in `runs_until` of its policy that is no
date is refused. A log made with an older alpha does not open.

## Next

- [Get started](@/docs/getting-started.md) shows the commands as they are now.
- [Changelog](@/docs/changelog.md): what each version changed.
