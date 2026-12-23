+++
title = "One file with its receipts"
description = "Hand out a statement that carries its receipts, ask for the receipts of several services, and sign a digest such as that of a container image."
weight = 35

[extra]
group = "how-to"
+++

A receipt is a file of its own. For whoever checks later, one file is easier.

This page goes on from [your first statement](@/docs/first-statement.md), with its files
`release.statement` and `release.receipt`.

## Put both into one file

```sh
scitt-client attach --statement release.statement --receipt release.receipt \
  --out release.scitt | jq .result
scitt-client verify --statement release.scitt --issuer-key issuer.pem.pub \
  --service-key log/receipt-public-key.pem | jq -c '[.receipts[] | .result]'
```

```text
"ok"
["registered"]
```

Hand out `release.scitt`. The keys of the issuer and of the service have to reach the reader
another way.

## What each receipt shows

In the output of `verify`, `receipts` has one object for each, with a `result`:

| `result` | Meaning |
|---|---|
| `registered` | A service that you trust registered the statement |
| `classical` | It verifies, and does not count: its signature is not post-quantum |
| `withdrawn-key` | It verifies, but under a [withdrawn key](@/docs/change-keys.md#if-a-receipt-key-was-stolen) alone |
| `no-key` | You gave no key of this service, so it was not checked |
| `unsupported` | It has a kind of tree that this version cannot check |
| `unreadable` | It is no receipt that this version can read |
| `invalid` | It is wrong. If you gave a service key, the exit status is 4, also beside a good receipt |

## Ask for several services

A statement can be registered with several services, also with a
[scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger). Give the keys of each in a
file, and say how many you want:

<!-- docs-test: skip it needs two services -->
```sh
scitt-client attach --statement release.statement --receipt first.receipt \
  --receipt second.receipt --out release.scitt
scitt-client verify --statement release.scitt --issuer-key issuer.pem.pub \
  --service-key first.pem --service-key second.pem --require-receipts 2
```

Two receipts of one service count once. **Whether two services belong to one operator, no
program can tell.**

## Sign a digest

A container image is not a file. `--digest` takes the digest that your build printed, or the
one of the reference that you run:

```sh
digest=sha256:$(sha256sum release.tar.gz | cut -d ' ' -f 1)
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject registry.example/app --digest "$digest" --out image.statement >/dev/null
scitt-client verify --statement image.statement --issuer-key issuer.pem.pub \
  --digest "$digest" | jq .result
```

```text
"ok"
```

`verify --digest` compares two digests and reads no file. Take the digest from the thing
itself, and not from whoever gave you the statement.

The [recipes](https://github.com/NormB/scitt-server/blob/main/crates/scitt-client/RECIPES.md)
have the commands for container images, SBOMs, VEX documents, in-toto statements and
signatures of cosign.

## Statements that others made

- `--allow-classical-signatures` lets ECDSA, Ed25519 and RSA count.
- `--allow-nonconforming` checks the signature of a statement that breaks a rule of RFC 9943,
  and names the rule.
