+++
title = "Policy and issuers"
description = "Who may register: what the policy says, how the operator changes it in three steps, and how to admit post-quantum statements only."
weight = 22

[extra]
group = "how-to"
+++

The policy says who may register what. It is entry 0 of the log, signed by the
operator, and each change is a further entry. So everybody can see which rules
held when a statement was registered, and `scitt-server verify` judges each entry
by the policy before it.

This page goes on from [your first statement](@/docs/first-statement.md): the
service runs, and `operator-key.pem` is outside the directory of the log.

## Who is refused

A new issuer signs a statement:

```sh
scitt-client keygen --algorithm ml-dsa-65 --out new.pem >/dev/null
scitt-client sign --key new.pem --issuer https://new.example \
  --subject urn:example:build:7 --out new.statement release.txt >/dev/null
```

The policy does not know it, so the service refuses:

<!-- docs-test: exit 5 -->
```sh
scitt-client register --url http://127.0.0.1:8080 \
  --service-key log/receipt-public-key.pem --out new.receipt new.statement
```

```text
…
  "error": "refused",
…
```

## Admit a new issuer

**1. On the server**, print the policy in force with the new issuer in it:

```sh
scitt-server policy next --data ./log \
  --issuer https://new.example new.pem.pub > policy.json
```

**2. Where the operator key is**, sign it. The command shows what it signs:

```sh
scitt-server policy sign --key operator-key.pem --out policy.cose policy.json
```

```text
policy 2 of http://127.0.0.1:8080
  operator keys: <thumbprint>
  issuer "https://issuer.example": <thumbprint>
  issuer "https://new.example": <thumbprint>
…
signed: policy.cose
```

**3. On the server**, stop the service with Ctrl-C, and apply the change:

<!-- docs-test: stop -->
```sh
scitt-server policy apply --data ./log policy.cose
```

```text
in the log as entry 3, and in force from the next one on
```

Start the service again, and the new issuer can register:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log
```

```sh
scitt-client register --url http://127.0.0.1:8080 \
  --service-key log/receipt-public-key.pem --out new.receipt new.statement | jq .result
```

```text
"ok"
```

## Remove an issuer

`--remove-issuer` takes one out with all its keys. Its entries stay in the log.

```sh
scitt-server policy next --data ./log \
  --remove-issuer https://new.example > without.json
```

Then sign and apply it as above.

## Admit post-quantum statements only

The policy lists the algorithms that a statement may be signed with, by their
COSE numbers. `-49` is ML-DSA-65 and `-50` ML-DSA-87:

```sh
scitt-server policy next --data ./log | jq '.algorithms = [-49, -50]' > pq.json
scitt-server policy sign --key operator-key.pem --out pq.cose pq.json | grep algorithms
```

```text
  statement algorithms: [-49, -50]
  hash algorithms: [-16, -43, -44]
```

Apply it as in step 3. A statement with another algorithm is then refused as
`algorithm`.

## What a policy can say

| Member | Default | Meaning |
|---|---|---|
| `issuers` | From `init --issuer` | One row for each issuer: `iss`, its `keys`, and `sub_prefixes`, with which a subject must start if there are any |
| `algorithms` | -7, -9, -35, -51, -19, -37, -49, -50 | Signatures of statements |
| `hash_algorithms` | -16, -43, -44 | SHA-256, SHA-384 and SHA-512 |
| `limits` | 49,152 bytes; 512; 256; 4 | Length of a statement, characters of issuer and of subject, certificates |
| `operator_keys` | The one of `init` | Who may sign the next change |
| `runs_until` | None | How long the operator means to run the log. It is a statement, and the program does not act on it |
| `name`, `origin` | From `init` | The identity of the log. They cannot change |

These members are there for later versions, and this one refuses any other value
than the default: `extra_headers`, `witnesses`, `receipt_after_quorum`,
`removal`, `order`, and `roots` of an issuer.

## Rules that no policy changes

- Only the hash of content is registered, never content.
- Protected headers with free text are refused, and so is every unprotected
  header but receipts, which are dropped.
- An issuer cannot have the name of the log.
