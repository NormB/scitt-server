+++
title = "Server commands and options"
description = "Every command and option of scitt-server, with its default, its exit status and its limits."
weight = 51

[extra]
group = "reference"
+++

Look here for an option of `scitt-server` or an exit status. To learn it,
[get started](@/docs/getting-started.md) is better.

| You want to | Command |
|---|---|
| Try it with one command | [`try`](#scitt-server-try) |
| Make a log | [`init`](#scitt-server-init), and [`cert create`](#scitt-server-cert-create) for a certificate to try it |
| Run the service | [`serve`](#scitt-server-serve) |
| Check the log | [`verify`](#scitt-server-verify) |
| Copy it, or give it lost entries back | [`backup`](#scitt-server-backup), [`restore`](#scitt-server-restore) |
| Let somebody register, or stop it | [`policy next`](#scitt-server-policy-next), [`policy sign`](#scitt-server-policy-sign), [`policy apply`](#scitt-server-policy-apply) |
| Change a key | [`keys make`](#scitt-server-keys-make), [`keys next`](#scitt-server-keys-next), [`keys sign`](#scitt-server-keys-sign), [`keys apply`](#scitt-server-keys-apply) |
| Go on without the anchor file | [`override next`](#scitt-server-override-next), [`override sign`](#scitt-server-override-sign), [`override apply`](#scitt-server-override-apply) |
| Follow the log of somebody else | [`follow`](#scitt-server-follow), [`search`](#scitt-server-search), [`export`](#scitt-server-export) |
| Be a witness | [`witness init`](#scitt-server-witness-init), [`witness serve`](#scitt-server-witness-serve), [`witness evidence`](#scitt-server-witness-evidence) |

There is no configuration file. What concerns one machine is an option; what
decides who may register is the [policy](@/docs/policy.md) in the log.

The examples go on from [your first statement](@/docs/first-statement.md): the service runs. A test runs
them, and compares the tables with `scitt-server <command> --help`.

## scitt-server try

Makes a key, a certificate and a log in a new or empty directory, runs the log, and says what to type next.
Started again, it goes on with the same log, also after weeks: it takes the clock for right, and makes new
certificates at each start. From version 0.5 on.

**It is for this machine only,** and never becomes a real log: every key is in that one directory, also the
[operator key](@/docs/keys.md), which belongs elsewhere. The name of the log begins with
`urn:scitt-server:try:`, so each receipt says what it is, and `scitt-client` says that it proves nothing to
others. Whoever forwards the port to a network can still show the log to others.

| Option | Default | Meaning |
|---|---|---|
| `--port` | `8443` | The port on this machine, for a new directory. It is in the address of the log and stays |

<!-- docs-test: background starts it again -->
```sh
scitt-server try ./try --port 9443
```

```text
…
listening on 127.0.0.1:9443, https

A LOG TO TRY, on this machine only. Its receipts are worth nothing to others.

  name of the log    urn:scitt-server:try:<uuid>
  address            https://localhost:9443
  files              ./try: keys, certificate, log. Delete it when you are done.

In a second terminal, in this directory, with scitt-client:

  1. Sign a file:
     echo hello > hello.txt
     scitt-client sign --key ./try/issuer.pem --issuer https://issuer.example \
       --subject urn:example:hello --out hello.statement hello.txt
…
```

The three steps that it says, and what the last one answers:

```sh
echo hello > hello.txt
scitt-client sign --key ./try/issuer.pem --issuer https://issuer.example \
  --subject urn:example:hello --out hello.statement hello.txt >/dev/null
scitt-client register --text --url https://localhost:9443 --ca ./try/tls/ca.pem \
  --service-key ./try/log/receipt-public-key.pem \
  --out hello.receipt hello.statement >/dev/null
scitt-client verify --text --statement hello.statement --file hello.txt \
  --issuer-key ./try/issuer.pem.pub --receipt hello.receipt \
  --service-key ./try/log/receipt-public-key.pem --subject urn:example:hello
```

```text
Signed, registered and not changed. By a log to try: this proves nothing to others.
…
```

## scitt-server init

Makes a new log: database, keys, and a policy that names the issuers.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log. It must be empty or not exist |
| `--url` | Required | The address at which clients reach the service |
| `--allow-http` | Off | Take an `http` URL, for `localhost` and loopback addresses only |
| `--name` | The URL | The name of the log in its receipts, a URI, for ever |
| `--anchor` | Beside the directory of the log, with `.anchor` added to its name | Where to keep the [anchor file](@/docs/backup.md#the-anchor-file), best on another disk |
| `--algorithm` | `ml-dsa-65` | The algorithm that signs the receipts and the statements of the operator: `ml-dsa-65` or `ml-dsa-87` |
| `--operator-key` | None | A file with the public key of one more [operator](@/docs/keys.md#several-operators), for ML-DSA in PEM. Can be repeated |
| `--classical-receipt-key` | Off | Make a receipt key for ES256 too. It signs only for clients that ask for it |
| `--classical-checkpoint-key` | Off | Sign checkpoints with Ed25519 too, for readers that do not know ML-DSA-44 |
| `--allow-removal` | Off | Announce that statements may be [removed](@/docs/policy.md#removal) one day. Without it that is never possible, and this version cannot do it yet |
| `--confirm-clock` | Off | Take the clock of this machine for right, although it is more than ten years after the release of this program |
| `--issuer` | One issuer at least, of any kind | Who may register: a name and a file with its public key for ML-DSA in PEM. Can be repeated |
| `--classical-issuer` | None | The same for an issuer that [cannot use ML-DSA yet](@/docs/policy.md#an-issuer-without-ml-dsa) |
| `--issuer-root` | None | An issuer by certificate: a name and a file with the [certificate](@/docs/issuer-certificates.md) that its own has to lead to. Can be repeated |
| `--classical-issuer-root` | None | The same with a classical root, and with classical keys of the issuer |
| `--subject-prefix` | None: every subject | How the [subjects of an issuer](@/docs/policy.md#limit-an-issuer) have to begin: its name and the start. Can be repeated, and one of them is enough |
| `--witnesses` | None | A file with the [witnesses](@/docs/witnesses.md) of the log, and how many of them have to sign |
| `--receipt-after-quorum` | `false` | `true`: a statement gets its receipt only once [enough witnesses](@/docs/witnesses.md#let-receipts-wait) have signed |

```sh
scitt-server init --data ./second-log --url https://second.example \
  --name https://second.example/log --issuer https://issuer.example issuer.pem.pub | head -n 1
```

```text
log:         https://second.example/log
```

## scitt-server serve

Runs the service, until it gets SIGINT or SIGTERM. A SIGHUP reads the TLS files
again.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--listen` | `127.0.0.1:8443` | The address and port to listen on |
| `--tls-cert` | None | A PEM file with the certificate of the service, and those between it and the root. Needed, with `--tls-key`, unless one of the options for plain HTTP is there. A second time for a [second certificate](@/docs/tls.md#two-certificates) |
| `--tls-key` | None | A PEM file with the private key of the certificate. With two, in the same order |
| `--allow-classical-tls` | Off | Let TLS clients in that have no ML-KEM, and TLS 1.2. It warns at each start |
| `--metrics` | Off | Serves [numbers](@/docs/monitoring.md) at `/metrics` on this loopback address |
| `--anchor` | Where it was at `init` | The anchor file |
| `--min-free-disk` | `256` | Register nothing while less space than this is free on the disk of the log, in MiB |
| `--plain-http` | Off | Listen without TLS on a loopback address, for a [proxy](@/docs/tls.md#behind-a-proxy) on this machine |
| `--insecure-plain-http-on-network` | Off | Listen without TLS on any address: everybody on the way can read and change everything |
| `--requests-per-minute` | `12000` | Requests that one address can send, or `none`. `NETWORK=NUMBER` is for the addresses of a network. Can be repeated. See [limits](@/docs/limits.md) |
| `--entries-per-minute` | `6000` | New entries that one issuer can make, or `none`. `ISSUER=NUMBER` is for one issuer. Can be repeated |
| `--connections-per-address` | A quarter of all | Connections that one address can have at a time, or `none` |
| `--trusted-proxy` | None | The address of a [proxy](@/docs/limits.md#behind-a-proxy), or a network in which only proxies are. Can be repeated |
| `--max-connections` | `4096` | The most connections at a time. More clients wait |
| `--max-waiting` | `4096` | The most requests at a time that use the log or wait for it. More get the status 503 |
| `--check-all` | Off | Compare every entry before the start, and not only the newest 65,536. Without it the older ones follow while the service runs |
| `--confirm-clock` | Off | Take the clock of this machine for right, after you have looked at it. Needed once if the service was off for more than 31 days: see [the clock](@/docs/monitoring.md#the-clock) |
| `--allow-wrong-times` | Off | Register although the newest entry is more than an hour ahead of the clock. New entries get its wrong time: see [the clock](@/docs/monitoring.md#the-clock) |
| `--witness-ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a witness is asked |
| `--allow-classical-tls-to-witnesses` | Off | Ask witnesses without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-witnesses` | Off | Send something only to witnesses that have a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-witnesses` | Off | Ask witnesses that have an `http` URL with a loopback address too |
| `--witness-monitoring` | The address in the policy | A URL of a witness in the policy, and the one where it shows the checkpoints that it signed. Can be repeated |
| `--witness-interval` | `10` | The shortest time between two checkpoints to one witness, in seconds |
| `--quorum-warning` | `600` | Warn if too few witnesses signed for this long while the log grew, in seconds |

The [first start](@/docs/getting-started.md#4-start-the-service), a [service for others](@/docs/systemd.md) and
the one [behind a proxy](@/docs/tls.md#behind-a-proxy) have pages of their own.

## scitt-server verify

Checks every entry of a log, its tree and its checkpoints: with `--data` your own log,
without a network and also while the service runs. With `--from` the
[log of somebody else](@/docs/copies.md#check-a-log-without-keeping-it).

| Option | Default | Meaning |
|---|---|---|
| `--data` | This or `--from` is needed | The directory of the log |
| `--from` | This or `--data` is needed | The address of a service, a directory that `export` wrote, or one that `follow` keeps |
| `--checkpoint-key` | The key in the log itself | The file `checkpoint-public-keys.txt`, which you got from the operator another way. Without it the result shows only that the log agrees with itself |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls-to-log` | Off | Ask a log without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-log` | Off | Send something only to a log that has a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-log` | Off | Ask a log with an `http` URL too, on a loopback address only |
| `--checkpoint` | None | A file with a checkpoint that you kept. The log must continue it. Can be repeated |

```sh
scitt-server verify --data ./log | head -n 2
```

```text
ok: https://localhost:8443, 3 entries
checkpoints: <number>, all signed by the log
```

## scitt-server backup

Copies the log to a new directory while the service runs, without the private
keys.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--out` | Required | The directory of the copy. It must be empty or not exist. With `--keep` it is the directory for all copies, and each gets a name by its time |
| `--keep` | None | Check the new copy, and then delete those with the fewest entries, so that this many are there. From version 0.5 on |

```sh
scitt-server backup --data ./log --out ./second-copy
```

```text
copied to ./second-copy; the private keys are not in the copy
```

`--keep` deletes [only what it made](@/docs/backup.md#keep-the-last-copies).

## scitt-server follow

Keeps a [copy](@/docs/copies.md) of a log, and checks every entry on the way.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the copy. The first run makes it |
| `--from` | Required | The address of a service, a directory that `export` wrote, or one that `follow` keeps |
| `--checkpoint-key` | The key in the log itself | The file `checkpoint-public-keys.txt`, which you got from the operator another way. Without it the result shows only that the log agrees with itself |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls-to-log` | Off | Ask a log without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-log` | Off | Send something only to a log that has a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-log` | Off | Ask a log with an `http` URL too, on a loopback address only |
| `--watch-issuer` | None | Print a line of JSON for each new entry of this issuer. Can be repeated |
| `--watch-subject` | None | The same for a subject. With `*` at its end it stands for all that begin so. Can be repeated |

## scitt-server search

Looks in a copy, without a network. Prints one line of JSON for each entry that fits all
options.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the copy |
| `--issuer` | All | Entries of this issuer |
| `--subject` | All | Entries about this subject. With `*` at its end it stands for all that begin so |
| `--file` | All | Entries about this file. Only its digest is compared |
| `--digest` | All | Entries about what has this digest, in place of the file, such as `sha-256:HEX` |
| `--entry` | All | The entry with this identifier |

## scitt-server export

Writes a log or a copy as files that any web server can serve. A second run writes only
what is new.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log or of the copy |
| `--out` | Required | The directory of the export: a new one, or one with an older export of the same log |

## scitt-server restore

Gives a log its [lost entries](@/docs/restore.md) back. The service
must be stopped.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log, with its keys |
| `--from` | Required | The address of a service, a directory that `export` wrote, or one that `follow` keeps |
| `--checkpoint-key` | The key in the log itself | The file `checkpoint-public-keys.txt`, which you got from the operator another way. Without it the result shows only that the log agrees with itself |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls-to-log` | Off | Ask a log without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-log` | Off | Send something only to a log that has a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-log` | Off | Ask a log with an `http` URL too, on a loopback address only |
| `--url` | None | The address at which clients reach the service, if the database is gone and has to be made again |
| `--anchor` | Where it was at `init`, or beside the directory | The anchor file |
| `--checkpoint` | None | A file with a checkpoint that you kept or got from somebody else. The log must have its entries. Can be repeated |

## scitt-server policy next

Prints the policy in force as JSON, with the number of the next one, to be edited.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--issuer` | None | Adds an issuer: a name and a file with its public key for ML-DSA. One that is there gets a further key |
| `--classical-issuer` | None | The same for an issuer that [cannot use ML-DSA yet](@/docs/policy.md#an-issuer-without-ml-dsa) |
| `--issuer-root` | None | An issuer by certificate: a name and a file with the [certificate](@/docs/issuer-certificates.md) that its own has to lead to. Can be repeated |
| `--classical-issuer-root` | None | The same with a classical root, and with classical keys of the issuer |
| `--subject-prefix` | None: every subject | How the [subjects of an issuer](@/docs/policy.md#limit-an-issuer) have to begin: its name and the start. Can be repeated, and one of them is enough |
| `--remove-issuer` | None | Takes an issuer out, with all its keys |
| `--witnesses` | Those of the policy in force | A file with the [witnesses](@/docs/witnesses.md) of the log. `quorum none` alone in it takes all out |
| `--receipt-after-quorum` | As in the policy in force | `true` or `false`: whether receipts [wait for the witnesses](@/docs/witnesses.md#let-receipts-wait) |

## scitt-server policy sign

Signs the JSON of a policy, and shows what it says. It needs neither the log nor a
network.

| Option | Default | Meaning |
|---|---|---|
| `--key` | This or `--signer-command` is needed | The file with the operator's private key |
| `--signer-command` | None | Get the signature from this program: for a [key in a device](@/docs/signers.md) |
| `--public-key` | None | The public key of `--signer-command`. Every signature is checked with it |
| `--signer-timeout` | `60` | The longest time for `--signer-command`, in seconds |
| `--out` | Required | Where to write the signed statement. An existing file is not written over |

## scitt-server policy apply

Logs a signed policy. The service must be stopped.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |
| `--witness-ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a witness is asked |
| `--allow-classical-tls-to-witnesses` | Off | Ask witnesses without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-witnesses` | Off | Send something only to witnesses that have a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-witnesses` | Off | Ask witnesses that have an `http` URL with a loopback address too |
| `--witness-monitoring` | The address in the policy | A URL of a witness in the policy, and the one where it shows the checkpoints that it signed. Can be repeated |
| `--allow-wrong-times` | Off | Log the change although the newest entry is more than an hour ahead of the clock: see [the clock](@/docs/monitoring.md#the-clock) |

## scitt-server policy operator-keys

Prints the public keys of the operators in PEM. The service can run meanwhile.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |

## scitt-server keys make

Makes a private key, and beside it a file with the public one, with `.pub` added to its
name. [Change the keys](@/docs/change-keys.md) uses this and the next three commands.

| Option | Default | Meaning |
|---|---|---|
| `--algorithm` | `ml-dsa-65` | `ml-dsa-65` or `ml-dsa-87` for receipts and for an operator, `es256` for receipts, `ed25519` for checkpoints |
| `--out` | Required | Where to write the private key. In the directory of the log its name begins with `receipt-key` or `checkpoint-key` and ends with `.pem` |

## scitt-server keys next

Prints the keys in force as JSON, with the number of the next statement, to be edited.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--add` | None | A file with a new public key for ML-DSA. It signs the receipts from then on |
| `--classical-receipt-key` | None | The same for a classical key. It signs only for clients that ask for its algorithm |
| `--retire` | None | The thumbprint of a key that signs no more. Its receipts stay good |
| `--withdraw` | None | The thumbprint of a key that was stolen or may have been, since when in seconds since 1970, and why. This cannot be taken back |
| `--classical-checkpoint-key` | None | A file with a public Ed25519 key that signs checkpoints too, in place of the one that the log has |
| `--no-classical-checkpoint-key` | Off | Sign checkpoints with ML-DSA-44 only |

## scitt-server keys sign

Signs the JSON of the keys, and shows what it says. It needs neither the log nor a
network.

| Option | Default | Meaning |
|---|---|---|
| `--key` | This or `--signer-command` is needed | The file with the operator's private key |
| `--signer-command` | None | Get the signature from this program: for a [key in a device](@/docs/signers.md) |
| `--public-key` | None | The public key of `--signer-command`. Every signature is checked with it |
| `--signer-timeout` | `60` | The longest time for `--signer-command`, in seconds |
| `--out` | Required | Where to write the signed statement. An existing file is not written over |

## scitt-server keys apply

Logs the signed keys. The service must be stopped, and signs with them from its next
start on. Nothing is written if a private key is missing.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |
| `--witness-ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a witness is asked |
| `--allow-classical-tls-to-witnesses` | Off | Ask witnesses without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-witnesses` | Off | Send something only to witnesses that have a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-witnesses` | Off | Ask witnesses that have an `http` URL with a loopback address too |
| `--witness-monitoring` | The address in the policy | A URL of a witness in the policy, and the one where it shows the checkpoints that it signed. Can be repeated |
| `--allow-wrong-times` | Off | Log the change although the newest entry is more than an hour ahead of the clock: see [the clock](@/docs/monitoring.md#the-clock) |

## scitt-server override next

Prints the JSON for the state that the log has now, and why nothing confirms it.
The service must be stopped. See [backup](@/docs/backup.md#if-the-anchor-file-is-lost).

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |
| `--witness-ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a witness is asked |
| `--allow-classical-tls-to-witnesses` | Off | Ask witnesses without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-witnesses` | Off | Send something only to witnesses that have a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-witnesses` | Off | Ask witnesses that have an `http` URL with a loopback address too |
| `--witness-monitoring` | The address in the policy | A URL of a witness in the policy, and the one where it shows the checkpoints that it signed. Can be repeated |

## scitt-server override sign

| Option | Default | Meaning |
|---|---|---|
| `--key` | This or `--signer-command` is needed | The file with the operator's private key |
| `--signer-command` | None | Get the signature from this program: for a [key in a device](@/docs/signers.md) |
| `--public-key` | None | The public key of `--signer-command`. Every signature is checked with it |
| `--signer-timeout` | `60` | The longest time for `--signer-command`, in seconds |
| `--out` | Required | Where to write the signed statement |

## scitt-server override apply

Logs a signed override, and starts a new anchor file. The service must be stopped.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |
| `--witness-ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a witness is asked |
| `--allow-classical-tls-to-witnesses` | Off | Ask witnesses without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-witnesses` | Off | Send something only to witnesses that have a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-witnesses` | Off | Ask witnesses that have an `http` URL with a loopback address too |
| `--witness-monitoring` | The address in the policy | A URL of a witness in the policy, and the one where it shows the checkpoints that it signed. Can be repeated |
| `--allow-wrong-times` | Off | Log the change although the newest entry is more than an hour ahead of the clock: see [the clock](@/docs/monitoring.md#the-clock) |

## scitt-server witness init

Makes a new [witness](@/docs/witness.md): its keys, and an empty state.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the witness. It must be empty or not exist |
| `--name` | Required | Its name for ever, such as `witness.example/w1`: a domain name of yours, without `https://` |
| `--classical-witness-key` | Off | Sign with Ed25519 too, for logs and users that do not know ML-DSA-44 |

## scitt-server witness serve

Runs the witness, until it gets SIGINT or SIGTERM.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the witness |
| `--logs` | Required | A file with the logs that it knows, at most 32 lines of [tlog-policy](https://c2sp.org/tlog-policy): `log`, the key line of the log, and its URL |
| `--listen` | `127.0.0.1:8443` | The address and port to listen on |
| `--tls-cert` | None | As for `serve` |
| `--tls-key` | None | As for `serve` |
| `--allow-classical-tls` | Off | As for `serve` |
| `--metrics` | Off | Serves numbers at `/metrics` on this loopback address |
| `--plain-http` | Off | As for `serve` |
| `--insecure-plain-http-on-network` | Off | As for `serve` |
| `--connections-per-address` | A quarter of all | Connections that one address can have at a time, or `none` |
| `--trusted-proxy` | None | The address of a [proxy](@/docs/limits.md#behind-a-proxy), or a network in which only proxies are. Can be repeated |
| `--max-connections` | `4096` | The most connections at a time. More clients wait |
| `--max-waiting` | `4096` | The most requests at a time that use the log or wait for it. More get the status 503 |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a log is asked |
| `--allow-classical-tls-to-logs` | Off | Ask logs without ML-KEM too, and over TLS 1.2 |
| `--require-post-quantum-certificate-of-logs` | Off | Send something only to logs that have a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http-to-logs` | Off | Ask logs with an `http` URL too, on a loopback address only |
| `--confirm-clock` | Off | Take the clock of this machine for right, after you have looked at it. Needed once if a log was silent for more than 366 days |

## scitt-server witness evidence

Prints what the witness keeps of logs that showed two versions of themselves, and the
checkpoints that came with a wrong proof. The witness can run meanwhile.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the witness |
| `--log` | All | Only that of the log with this name |

## scitt-server cert create

Makes certificates for [TLS](@/docs/tls.md), for a first try or a private network. Only a
client that has `ca.pem` trusts them.

| Option | Default | Meaning |
|---|---|---|
| `--name` | Required | The name or the IP address in the URL of the service. Can be repeated |
| `--dir` | Required | The directory for `ml-dsa-cert.pem`, `ml-dsa-key.pem`, `cert.pem`, `key.pem` and `ca.pem`. No file in it is written over |
| `--days` | `90` | For how many days they are good, at most 397 |
| `--algorithm` | `both` | `ml-dsa-65`, `es256`, or one of each. A client that does not know ML-DSA in TLS cannot connect to a service that has only that one |

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. For `verify`: the log is good |
| 1 | An error; the message says which |
| 2 | The command line is wrong |
| 3 | A checkpoint, or for `restore` the anchor file, shows that entries are lost. For `follow`: the log shows an older state than the copy |
| 4 | A checkpoint shows a fork: the log has two versions |
| 5 | Only `follow`: there are entries that `--watch-issuer` or `--watch-subject` names |

## Limits

| What | Limit |
|---|---|
| Connections at a time | `--max-connections`; others wait |
| Requests that use the log at a time | `--max-waiting`; others get 503 |
| Requests, new entries and connections of one client | [Limits and proxies](@/docs/limits.md) |
| Time for the head of a request, and then for its body | 10 seconds each |
| Time after which a connection takes no more requests | 30 seconds |
| Statements in one commit | 4,096, or 32 MiB |
| Size of a policy | 4 MiB, which is about 1,500 issuers with ML-DSA-65 keys |
| Processes that write to one log | 1 |
