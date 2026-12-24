+++
title = "Register your first statement"
description = "Sign a statement about a file, register it, check its receipt offline, and see a changed file refused."
weight = 13

[extra]
group = "start"
+++

This page goes on from [getting started](@/docs/getting-started.md): the service
runs, and `issuer.pem` is the key of an issuer that its policy admits.

## Sign a statement about a file

```sh
echo "the content of version 2.1" > release.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:2.1 --out release.statement release.txt
```

```text
{
  "algorithm": "ML-DSA-65",
  "algorithm_number": -49,
  "command": "sign",
  "digest": {
    "algorithm": "sha-256",
    "hex": "<digest>"
  },
  "entry": "<entry>",
  …
```

Nothing was sent yet. The file stays where it is; only its digest is in the
statement.

**Issuer, subject and digest are public for ever** once they are registered. The
digest of something that can be guessed, such as a name or a number, tells it to
whoever tries. Sign a file that also holds 128 random bits then.

## Register it

```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out release.receipt release.statement
```

```text
…
  "location": "https://localhost:8443/entries/<entry>",
…
  "result": "ok",
…
```

The client saves the receipt only after it was checked against the key of the
service. That key has to reach you another way than through the service. Here you
run it yourself, so you take it from its directory.

## Check it, without a network

```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --file release.txt --receipt release.receipt \
  --service-key log/receipt-public-key.pem | jq -c '[.proven[].what], [.not_proven[].what]'
```

```text
["issuer-signature","file","registered"]
["issuer-identity","truth","service-identity","time","position","one-log","newest","key-state"]
```

The second line is as important as the first: it says what a receipt does not
show. Without `jq` each word comes with a sentence.

## A changed file is refused

<!-- docs-test: exit 4 -->
```sh
echo "one more line" >> release.txt
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --file release.txt
```

```text
…
  "error": "file-digest",
…
  "message": "release.txt is not the file of this statement",
…
```

The exit status is 4. [Client](@/docs/client.md#exit-status) lists them all.

## Check the whole log

This too needs no network, and the service can run meanwhile:

```sh
scitt-server verify --data ./log
```

```text
ok: https://localhost:8443, 3 entries
checkpoints: 2, all signed by the log
signatures: post-quantum, every statement is signed with ML-DSA (FIPS 204)
root: <root>
…
```

## Where to go next

- [One file with its receipts](@/docs/receipts.md): hand out a statement that others can
  check, also for a container image.
- [Post-quantum](@/docs/post-quantum.md): what the algorithms here protect.
- [Policy and issuers](@/docs/policy.md): let somebody else register.
- [Run it under systemd](@/docs/systemd.md) or [in a container](@/docs/container.md), with
  [TLS](@/docs/tls.md).
- [Threat model and limits](@/docs/threat-model.md), before you rely on anything.
