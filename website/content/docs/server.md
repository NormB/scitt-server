+++
title = "Server commands and options"
description = "Every command and option of scitt-server, with its default, its exit status and its limits."
weight = 41

[extra]
group = "reference"
+++

There is no configuration file. What concerns one machine is an option; what
decides who may register is the [policy](@/docs/policy.md) in the log. A test
compares the tables with `scitt-server <command> --help`.

## scitt-server init

Makes a new log: database, keys, and a policy that names the issuers.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log. It must be empty or not exist |
| `--url` | Required | The address at which clients reach the service |
| `--name` | The URL | The name of the log in its receipts, a URI, for ever |
| `--anchor` | Beside the directory of the log, with `.anchor` added to its name | Where to keep the [anchor file](@/docs/backup.md#the-anchor-file), best on another disk |
| `--algorithm` | `ml-dsa-65` | The algorithm that signs the receipts and the statements of the operator: `ml-dsa-65` or `ml-dsa-87` |
| `--operator-key` | None | A file with the public key of one more [operator](@/docs/keys.md#several-operators), for ML-DSA in PEM. Can be repeated |
| `--classical-receipt-key` | Off | Make a receipt key for ES256 too. It signs only for clients that ask for it |
| `--classical-checkpoint-key` | Off | Sign checkpoints with Ed25519 too, for readers that do not know ML-DSA-44 |
| `--allow-removal` | Off | Announce that statements may be [removed](@/docs/policy.md#removal) one day. Without it that is never possible, and this version cannot do it yet |
| `--issuer` | One issuer at least | Who may register: a name and a file with its public key for ML-DSA in PEM. Can be repeated |
| `--classical-issuer` | None | The same for an issuer that [cannot use ML-DSA yet](@/docs/policy.md#an-issuer-without-ml-dsa) |

## scitt-server serve

Runs the service, until it gets SIGINT or SIGTERM. A SIGHUP reads the TLS files
again.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--listen` | `127.0.0.1:8080` | The address and port to listen on |
| `--tls-cert` | None | A PEM file with the certificate of the service, and those between it and the root. Needs `--tls-key` |
| `--tls-key` | None | A PEM file with the private key of the certificate |
| `--allow-classical-tls` | Off | Let TLS clients in that have no ML-KEM, and TLS 1.2. It warns at each start |
| `--metrics` | Off | Serves [numbers](@/docs/monitoring.md) at `/metrics` on this loopback address |
| `--anchor` | Where it was at `init` | The anchor file |
| `--min-free-disk` | `256` | Register nothing while less space than this is free on the disk of the log, in MiB |
| `--insecure-plain-http-on-network` | Off | Listen on an address that is not loopback although nothing is encrypted |

## scitt-server verify

Checks every entry of a log, its tree and its checkpoints, without a network. The
service can run meanwhile.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--checkpoint` | None | A file with a checkpoint that you kept. The log must continue it. Can be repeated |

## scitt-server backup

Copies the log to a new directory while the service runs, without the private
keys.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--out` | Required | The directory of the copy. It must be empty or not exist |

## scitt-server policy next

Prints the policy in force as JSON, with the number of the next one, to be edited.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--issuer` | None | Adds an issuer: a name and a file with its public key for ML-DSA. One that is there gets a further key |
| `--classical-issuer` | None | The same for an issuer that [cannot use ML-DSA yet](@/docs/policy.md#an-issuer-without-ml-dsa) |
| `--remove-issuer` | None | Takes an issuer out, with all its keys |

## scitt-server policy sign

Signs the JSON of a policy, and shows what it says. It needs neither the log nor a
network.

| Option | Default | Meaning |
|---|---|---|
| `--key` | Required | The file with the operator's private key |
| `--out` | Required | Where to write the signed statement. An existing file is not written over |

## scitt-server policy apply

Logs a signed policy. The service must be stopped.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |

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
| `--key` | Required | The file with the operator's private key |
| `--out` | Required | Where to write the signed statement. An existing file is not written over |

## scitt-server keys apply

Logs the signed keys. The service must be stopped, and signs with them from its next
start on. Nothing is written if a private key is missing.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |

## scitt-server override next

Prints the JSON for the state that the log has now, and why nothing confirms it.
The service must be stopped. See [backup](@/docs/backup.md#if-the-anchor-file-is-lost).

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |

## scitt-server override sign

| Option | Default | Meaning |
|---|---|---|
| `--key` | Required | The file with the operator's private key |
| `--out` | Required | Where to write the signed statement |

## scitt-server override apply

Logs a signed override, and starts a new anchor file. The service must be stopped.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the log |
| `--anchor` | Where it was at `init` | The anchor file |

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
| `--listen` | `127.0.0.1:8080` | The address and port to listen on |
| `--tls-cert` | None | As for `serve` |
| `--tls-key` | None | As for `serve` |
| `--allow-classical-tls` | Off | As for `serve` |
| `--metrics` | Off | Serves numbers at `/metrics` on this loopback address |
| `--insecure-plain-http-on-network` | Off | As for `serve` |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file when a log is asked |
| `--allow-classical-tls-to-logs` | Off | Ask logs without ML-KEM too, and over TLS 1.2 |
| `--confirm-clock` | Off | Take the clock of this machine for right, after you have looked at it. Needed once if a log was silent for more than 366 days |

## scitt-server witness evidence

Prints what the witness keeps of logs that showed two versions of themselves, and the
checkpoints that came with a wrong proof. The witness can run meanwhile.

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory of the witness |
| `--log` | All | Only that of the log with this name |

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. For `verify`: the log is good |
| 1 | An error; the message says which |
| 2 | The command line is wrong |
| 3 | A checkpoint shows that entries are lost |
| 4 | A checkpoint shows a fork: the log has two versions |

## Limits

| What | Limit |
|---|---|
| Connections at a time | 256; others wait |
| Requests that use the log at a time | 128; others get 503 |
| Time for the head of a request, and then for its body | 10 seconds each |
| Time after which a connection takes no more requests | 30 seconds |
| Statements in one commit | 1,000 |
| Processes that write to one log | 1 |
