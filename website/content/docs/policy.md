+++
title = "Policy and issuers"
description = "Who may register: what the policy says, how the operator changes it in three steps, and how to admit an issuer that has no ML-DSA yet."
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
scitt-client keygen --out new.pem >/dev/null
scitt-client sign --key new.pem --issuer https://new.example \
  --subject urn:example:build:7 --out new.statement release.txt >/dev/null
```

The policy does not know it, so the service refuses:

<!-- docs-test: exit 5 -->
```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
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
policy 2 of https://localhost:8443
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
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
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

## An issuer without ML-DSA

Every issuer signs with ML-DSA, and a statement with another algorithm is refused as
`algorithm`. For an issuer that cannot do it yet, the operator makes an exception by
name:

```sh
scitt-client keygen --algorithm es256 --out old.pem >/dev/null
scitt-server policy next --data ./log \
  --classical-issuer https://old.example old.pem.pub > old.json
scitt-server policy sign --key operator-key.pem --out old.cose old.json | grep CLASSICAL
```

```text
    CLASSICAL: may also sign without ML-DSA: Es256, Esp256
```

Apply it as in step 3. The policy is in the log, so everybody sees the exception.
Each start names the issuer, and `scitt-server verify` says how many such entries it
has. `init` takes `--classical-issuer` too.

## An issuer with a certificate

The policy can name a certificate authority in place of a key, so that an issuer can renew
its key without a change of the policy: [allow a certificate authority](@/docs/issuer-certificates.md).

## Witnesses

`policy next --witnesses FILE` names the witnesses that sign the checkpoints of the log:
[ask witnesses](@/docs/witnesses.md).

## Removal

This version cannot remove a statement. If a law or a court could one day ask for it,
decide before you make the log:

```sh
scitt-server init --data ./other --url https://other.example --allow-removal \
  --issuer https://issuer.example issuer.pem.pub >/dev/null
scitt-server policy next --data ./other | jq .removal
```

```text
true
```

- The first policy then announces it to everybody who registers something. The option
  only keeps the way open: the command that removes comes with a later version.
- **A log made without it can never remove a statement**, with any version. A later policy
  that turns `removal` on is refused, by the service and by `verify`.
- To turn it off for good, change it to `false` in the JSON, then sign and apply that.

## What a policy can say

| Member | Default | Meaning |
|---|---|---|
| `issuers` | From `init --issuer` | One row for each issuer: `iss`, its `keys`, its `algorithms`, and `sub_prefixes`, with which a subject must start if there are any |
| `algorithms` of an issuer | -49, -50 | What it may sign with, by COSE number: ML-DSA-65 and ML-DSA-87. `--classical-issuer` adds those of its key |
| `hash_algorithms` | -16, -43, -44 | SHA-256, SHA-384 and SHA-512 |
| `limits` | 49,152 bytes; 512; 256; 4 | Length of a statement, characters of issuer and of subject, certificates |
| `roots`, `purposes` and `name_in_certificate` of an issuer | None | [Certificates](@/docs/issuer-certificates.md) in place of keys |
| `witnesses` | None | Who signs the [checkpoints](@/docs/witnesses.md) of the log, and how many have to |
| `operator_keys` | The one of `init` | Who may sign the next change |
| `runs_until` | None | How long the operator means to run the log. A day such as `"2036-12-31"`, or `null`; any other text is refused. The program does not act on it |
| `removal` | `false` | Whether statements may be [removed](#removal) one day. `true` only with `init --allow-removal` |
| `entry_rule`, `receipt_profile` | One value each | How to check a receipt of this log: how an entry is made from a statement, and the tree. They cannot change |
| `name`, `origin` | From `init` | The identity of the log. They cannot change |

These members are there for later versions, and this one refuses any other value
than the default: `extra_headers`, `receipt_after_quorum` and `order`.

## Rules that no policy changes

- Only the hash of content is registered, never content.
- Protected headers with free text are refused, and so is every unprotected
  header but receipts, which are dropped.
- An issuer cannot have the name of the log.
