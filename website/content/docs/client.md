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

Post-quantum algorithms are the default: ML-KEM for the connection, ML-DSA for the
key and the receipt. What is weaker is an option that says so.

## scitt-client keygen

Makes a key pair: the private key in the file, for its owner only and not
encrypted, and the public key beside it with `.pub` added.

| Option | Default | Meaning |
|---|---|---|
| `--algorithm` | `ml-dsa-65` | `ml-dsa-65` or `ml-dsa-87`, which are [post-quantum](@/docs/post-quantum.md), or `es256`, with a warning |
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

Fetches the public keys of a service, for a first look, and its signed statement about
them. **They are not checked**: compare the thumbprint with one that you got another
way.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service: `https`, or `http://127.0.0.1:PORT` for one on this machine |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--out` | Required | The file for the keys, without those that were withdrawn. The signed statement goes into a second file, with `.keys-statement` added to the name |
| `--known-statement` | None | A statement about the keys that you have from before. An older one, or one that contradicts it, is refused |

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/cert.pem --out fetched.pem | jq .checked
```

```text
false
```

A service can withdraw a key that was stolen. So fetch the statement again from time to
time, and give it to `verify`:
[change the keys](@/docs/change-keys.md#what-users-of-the-service-do) shows it.

## scitt-client register

Registers a statement, checks the receipt, and only then saves it.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--service-key` | Required | The public key of the service, or several in one file |
| `--service-name` | None | Require that the receipt names this service |
| `--keys-statement` | None | The signed statement of the service about its keys, which `fetch-keys` saves. A receipt under a key that it calls withdrawn proves nothing |
| `--operator-key` | None | The public key of the operator, to check who signed that statement. Without it, `active` and `retired` are only the word of the service |
| `--known-statement` | None | A statement about the keys that you have from before. An older one, or one that contradicts it, is refused |
| `--timeout` | `60` | The longest time for all requests together, in seconds |
| `--resume` | None | Send nothing, and fetch the receipt from the location that an earlier run printed |
| `--algorithm` | None | With `--resume`: ask for a receipt under this algorithm, of a service that has several keys |
| `--allow-classical-receipt` | Off | Take a receipt that is not signed with ML-DSA. Without it, nothing is sent unless `--service-key` has a key for ML-DSA |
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
| `--keys-statement` | None | The signed statement of the service about its keys, which `fetch-keys` saves. A receipt under a key that it calls withdrawn proves nothing |
| `--operator-key` | None | The public key of the operator, to check who signed that statement. Without it, `active` and `retired` are only the word of the service |
| `--known-statement` | None | A statement about the keys that you have from before. An older one, or one that contradicts it, is refused |
| `--require-post-quantum` | Off | End with status 11 if a signature is not ML-DSA |

## scitt-client inspect

Shows what is in a statement, a receipt or a public key, and checks nothing. It has
no options.

```sh
scitt-client inspect release.statement | jq -c '[.issuer, .subject, .algorithm]'
```

```text
["https://issuer.example","urn:example:release:2.1","ML-DSA-65"]
```

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. For `register` and `verify`: everything that was asked for is proven |
| 1 | A file could not be read or written, or is there already |
| 2 | The command line is wrong. There is no JSON then |
| 3 | An input is malformed or breaks a rule |
| 4 | A check failed: signature, receipt, file or the statement about the keys |
| 5 | The service refused the statement, or a receipt for it |
| 6 | The service accepted the statement, and no receipt came in time. `location` is for `--resume` |
| 7 | Nothing was registered now: no connection, none with ML-KEM, or the service is too busy |
| 8 | Unknown whether it is registered: the answer was lost, or `--resume` got none |
| 9 | The service does not keep to the protocol |
| 10 | No receipt under the algorithm of `--algorithm`. This says nothing about whether the statement is registered |
| 11 | Everything verifies, and a signature is not post-quantum. Only with `--require-post-quantum` |
| 12 | The statement **is** registered, and only a classical receipt came. It is checked and saved |
| 13 | Every signature verifies, and the receipt rests on a withdrawn key alone. That proves no registration, though there may be an entry |

**After 8** a service such as scitt-server, which names an entry by the hash of
the statement, can be asked with `--resume /entries/<entry>`. `entry` is in the
output. Or send the statement again: the same one never gets a second entry there.

## On the network

- `https` with TLS 1.3 and ML-KEM. A service without it is refused, and nothing is
  sent. `http` is for an address such as `127.0.0.1` only, not for a name.
- No redirect is followed, and no proxy is used: the variables such as
  `HTTPS_PROXY` are ignored.
- At most 4 requests send the statement, and 16 ask for the receipt.
- An answer is read up to 65,537 bytes, a set of keys and the statement about them up to
  4,194,305.

## Not in this version

Certificates in statements, access tokens, checkpoints and witnesses, receipts
inside a statement, encrypted private keys and keys in hardware.
