+++
title = "Client"
description = "Every command, option and exit status of scitt-client, and what it does on the network."
weight = 42

[extra]
group = "reference"
+++

`scitt-client` signs statements about files, registers them and checks receipts.
It works with any service that follows
[SCRAPI](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11), not
only with scitt-server. A test compares the tables with
`scitt-client <command> --help`.

Every command prints one JSON object with `result`, which is `ok` or `error`. An
error also has `error`, a word for programs, and `message`, a sentence. No command
writes over a file.

## scitt-client keygen

Makes a key pair: the private key in the file, for its owner only and not
encrypted, and the public key beside it with `.pub` added.

| Option | Default | Meaning |
|---|---|---|
| `--algorithm` | Required | `ml-dsa-65`, which is [post-quantum](@/docs/post-quantum.md), or `es256` |
| `--out` | Required | The file for the private key |

## scitt-client sign

Signs a statement about a file. Only its digest is in the statement, and nothing
is sent.

| Option | Default | Meaning |
|---|---|---|
| `--key` | Required | The private key |
| `--issuer` | Required | Who makes the statement, for example a URL of yours. Public for ever |
| `--subject` | Required | What it is about, for example `urn:example:release:2.1`. Public for ever |
| `--hash` | `sha-256` | `sha-256`, `sha-384` or `sha-512` |
| `--content-type` | None | The media type of the file |
| `--out` | Required | The file for the statement |

## scitt-client fetch-keys

Fetches the public keys of a service, for a first look. **They are not checked**:
compare the thumbprint with one that you got another way.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service: `https`, or `http://127.0.0.1:PORT` for one on this machine |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--out` | Required | The file for the keys |

```sh
scitt-client fetch-keys --url http://127.0.0.1:8080 --out fetched.pem | jq .checked
```

```text
false
```

## scitt-client register

Registers a statement, checks the receipt, and only then saves it.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--service-key` | Required | The public key of the service, or several in one file |
| `--service-name` | None | Require that the receipt names this service |
| `--timeout` | `60` | The longest time for all requests together, in seconds |
| `--resume` | None | Send nothing, and fetch the receipt from the location that an earlier run printed |
| `--algorithm` | None | With `--resume`: ask for a receipt under this algorithm, of a service that has several keys |
| `--out` | Required | The file for the receipt |

## scitt-client verify

Checks a statement, and its file and receipt if they are given, without a network.
It prints what is proven and what is not.

| Option | Default | Meaning |
|---|---|---|
| `--statement` | Required | The statement |
| `--issuer-key` | Required | The public key of the issuer |
| `--file` | None | The file that the statement is about |
| `--receipt` | None | The receipt. Needs `--service-key` |
| `--service-key` | None | The public key of the service, or several in one file |
| `--service-name` | None | Require that the receipt names this service |

## scitt-client inspect

Shows what is in a statement, a receipt or a public key, and checks nothing. It has
no options.

```sh
scitt-client inspect release.statement | jq -c '[.issuer, .subject, .algorithm]'
```

```text
["https://issuer.example","urn:example:release:2.1",-49]
```

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. For `register` and `verify`: everything that was asked for is proven |
| 1 | A file could not be read or written, or is there already |
| 2 | The command line is wrong. There is no JSON then |
| 3 | An input is malformed or breaks a rule |
| 4 | A check failed: signature, receipt or file |
| 5 | The service refused the statement |
| 6 | The service accepted the statement, and no receipt came in time. `location` is for `--resume` |
| 7 | Not registered: no connection, or the service is too busy |
| 8 | Unknown whether it is registered: the answer was lost |
| 9 | The service does not keep to the protocol |
| 10 | No receipt under the algorithm of `--algorithm`. This says nothing about whether the statement is registered |

**After 8** a service such as scitt-server, which names an entry by the hash of
the statement, can be asked with `--resume /entries/<entry>`. `entry` is in the
output. Or send the statement again: the same one never gets a second entry there.

## On the network

- `https` with TLS 1.3 or 1.2, and X25519MLKEM768 first. `http` is for an address
  such as `127.0.0.1` only, not for a name.
- No redirect is followed, and no proxy is used: the variables such as
  `HTTPS_PROXY` are ignored.
- At most 4 requests send the statement, and 16 ask for the receipt.
- An answer is read up to 65,537 bytes.

## Not in this version

Certificates in statements, access tokens, checkpoints and witnesses, receipts
inside a statement, encrypted private keys and keys in hardware.
