+++
title = "Keys"
description = "Which keys a service has, what a thief of each could do, and what has to reach those who check."
weight = 41

[extra]
group = "concepts"
+++

A service signs what it says, so it has private keys, and those who check need the public ones.
This page says which file is which, what to give away, and what to do when a key is stolen.
`scitt-server init` made all of them.

The commands go on from [your first statement](@/docs/first-statement.md): the service runs.

```sh
ls log/*.pem log/*.txt
```

```text
log/checkpoint-key.pem
log/checkpoint-public-keys.txt
log/operator-public-key.pem
log/receipt-key.pem
log/receipt-public-key.pem
```

## Give these away

| File | Who needs it | For what |
|---|---|---|
| `receipt-public-key.pem` | Everybody who checks a [receipt](@/docs/glossary.md#receipt) | `scitt-client`, as `--service-key` |
| `checkpoint-public-keys.txt` | Who keeps a [copy](@/docs/copies.md) of the log, and its [witnesses](@/docs/witnesses.md) | To check the state of the whole log |
| `operator-public-key.pem` | Who wants to know [which keys were withdrawn](@/docs/change-keys.md#what-users-of-the-service-do) | To check who signed the list of the keys |

**Give them by another way than the service itself**, for example on your web site
or in the package of a program. A key that is fetched from the service that signs
with it proves nothing: whoever could forge a receipt could also have sent the
key.

The [thumbprint](@/docs/glossary.md#thumbprint) of a key is short enough to compare. `init` and
`serve` print the one of the receipt key. A user compares it with the key that the service sends:

```sh
given=$(scitt-client inspect log/receipt-public-key.pem | jq -r '.keys[0].thumbprint')
sent=$(scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem \
  --out sent.pem | jq -r '.keys[0].thumbprint')
[ "$given" = "$sent" ] && echo "the same key"
```

```text
the same key
```

If they differ, do not use the key that was sent, and ask the operator. `fetch-keys` also prints
warnings, because it checks nothing by itself.

## Never give these away

| Key | File | It signs | Where it belongs |
|---|---|---|---|
| Receipt key | `receipt-key.pem`. With `--classical-receipt-key` also `receipt-key-es256.pem` | Receipts | On the server |
| Checkpoint key | `checkpoint-key.pem`, and `checkpoint-key-ed25519.pem` in a log made with `--classical-checkpoint-key` | [Checkpoints](@/docs/glossary.md#checkpoint) | On the server |
| Operator key | `operator-key.pem` | The [policy](@/docs/glossary.md#policy), the list of the keys, and each change of them | **Not on the server** |
| TLS key | Where you put it | The connection | On the server, or on the proxy |

These files are not encrypted. They have the mode 0600, and a program refuses one that others than
its owner can use. No key is ever printed. [Save them once](@/docs/backup.md#save-the-keys-once):
they are in no backup of the log.

The operator key and the keys of issuers can also be in a KMS, an HSM or a smart card:
[keep a key in a device](@/docs/signers.md).

## If a key is stolen

| Stolen | The thief can | The thief cannot |
|---|---|---|
| Receipt key | Sign receipts for statements that were never logged | Change the log |
| Checkpoint key | Sign a second version of the log. [Witnesses](@/docs/witnesses.md) that are honest do not sign it | Change the one that you serve |
| Operator key | Admit any issuer, once it is applied on the server | Do it unseen: it is in the log |
| TLS key | Pose as the service on the network | Forge receipts |
| Key of an issuer | Register in its name | Change what is registered |

| Stolen | What to do |
|---|---|
| Receipt key | [Withdraw it](@/docs/change-keys.md#if-a-receipt-key-was-stolen), and name a new one |
| Checkpoint key for ML-DSA-44 | It never changes, because others know the log by it. End the log, and start a new one |
| Checkpoint key for Ed25519 | Replace or drop it with [`keys next`](@/docs/server.md#scitt-server-keys-next). Whoever knows the log by that key alone sees another log then |
| Operator key | With another operator's key, take it out of `operator_keys` of the [policy](@/docs/policy.md). Do it at once |
| Key of an issuer | [Change the policy](@/docs/policy.md) |

## Several operators

`init --operator-key` takes the public key of one more operator, and can be repeated.
Each operator can sign the next policy and the next keys alone. **With one key only,
nobody can change them any more if it is lost**, and `init` warns. In a large service, give
each operator a key of their own.

## The list of the keys is in the log

Entry 1 of a log says which keys sign its receipts and its checkpoints, signed by the
operator. A [change](@/docs/change-keys.md) is a further entry. Each receipt key is

| State | It signs | Its receipts |
|---|---|---|
| `active` | Receipts | Are good |
| `retired` | Nothing more | Stay good |
| `withdrawn`, since a time and for a reason | Nothing more | Prove nothing by themselves. This cannot be taken back |

Every receipt key stays in the list and is served for ever. `GET /keys` answers with the
statement in force.

## Algorithms

| Key | Default | With an option of `init` |
|---|---|---|
| Receipt | ML-DSA-65 | ML-DSA-87, with `--algorithm ml-dsa-87`. ES256 beside it, with `--classical-receipt-key` |
| Operator | ML-DSA-65 | ML-DSA-87, with the same option |
| Checkpoint | ML-DSA-44 | Ed25519 beside it, with `--classical-checkpoint-key` |

ML-DSA-44 is the only ML-DSA in the checkpoint format of C2SP. Whoever trusts the
Ed25519 or the ES256 key trusts a classical signature: they are for readers that know
nothing else. The ES256 key signs only if a client asks for it, with
`GET /entries/{id}?alg=-7`. [Post-quantum](@/docs/post-quantum.md) has the reasons.

## If it does not work

- `issuer.pem can be used by others (mode 644)`: run `chmod 600` on the private key, and think
  about who may have read it.
- [`the text is not one PEM block of a public key`](@/docs/errors.md#not-a-public-key): you gave a
  private key in place of the public one.

## Next

- [Backup and restore](@/docs/backup.md): save the keys once.
- [Change the keys](@/docs/change-keys.md): replace one, or withdraw a stolen one.
