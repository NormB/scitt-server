+++
title = "One file with its receipts"
description = "Hand out a statement that carries its receipts, ask for the receipts of several services, and sign a digest such as that of a container image."
weight = 38

[extra]
group = "how-to"
+++

Who checks your file later needs the statement and its [receipt](@/docs/glossary.md#receipt). Put both
into one file, and there is one thing less to lose. This page also shows how to sign a
[digest](@/docs/glossary.md#digest) if what you publish is not a file, such as a container image.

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

For many files at once, [sign their checksums](@/docs/release.md). Publish `release.scitt` beside your file. The keys of the issuer and of the service have to reach the
reader [another way](@/docs/keys.md#give-these-away).

## Sign a digest

A container image is not a file, and your build prints its digest. Give it to `--digest`, in place of a
file. Here `sha256sum` makes one that you can try:

```sh
digest=sha256:$(sha256sum release.txt | cut -d ' ' -f 1)
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject registry.example/app --digest "$digest" --out image.statement >/dev/null
scitt-client verify --statement image.statement --issuer-key issuer.pem.pub \
  --digest "$digest" | jq .result
```

```text
"ok"
```

For an image that you pushed, the digest is the part after `@` in its reference, such as
`registry.example/app@sha256:...`.

`verify --digest` compares two digests and reads no file. Take the digest from the thing
itself, and not from whoever gave you the statement.

The [recipes](https://github.com/NormB/scitt-server/blob/main/crates/scitt-client/RECIPES.md)
have the commands for container images, SBOMs, VEX documents, in-toto statements and
signatures of cosign.

## Ask for several services

If one service is not enough for you, register the statement with two, and demand both receipts. The
second can also be a [scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger):

<!-- docs-test: skip it needs two services -->
```sh
scitt-client attach --statement release.statement --receipt first.receipt \
  --receipt second.receipt --out release.scitt
scitt-client verify --statement release.scitt --issuer-key issuer.pem.pub \
  --service-key first.pem --service-key second.pem --require-receipts 2
```

`first.pem` and `second.pem` have the keys of one service each. Two receipts of one service count once.
**Whether two services belong to one operator, no program can tell.**

## What each receipt shows

In the output of `verify`, `receipts` has one object for each, with a `result`:

| `result` | Meaning |
|---|---|
| `registered` | A service that you trust registered the statement |
| `classical` | It verifies, and does not count: its signature is not [post-quantum](@/docs/glossary.md#post-quantum) |
| `withdrawn-key` | It verifies, but under a [withdrawn key](@/docs/change-keys.md#if-a-receipt-key-was-stolen) alone |
| `no-key` | You gave no key of this service, so it was not checked |
| `unsupported` | It has a kind of tree that this version cannot check |
| `unreadable` | It is no receipt that this version can read |
| `invalid` | It is wrong. If you gave a service key, the exit status is 4, also beside a good receipt |

## Statements that others made

- `--allow-classical-signatures` lets ECDSA, Ed25519 and RSA count.
- `--allow-nonconforming` checks the signature of a statement that breaks a rule of RFC 9943,
  and names the rule.

## If it does not work

- `not-registered`: there is no receipt, or none of a service whose key you gave. The table above says
  what happened to each.
- `is not the digest in this statement`: the image was built or pushed again since. Compare the digest
  with the one that you signed.
- Everything else: [when something goes wrong](@/docs/errors.md#status-4).

## Next

- [Give out the keys](@/docs/keys.md#give-these-away) that your readers need.
- [Every option of `verify`](@/docs/client.md#scitt-client-verify).
