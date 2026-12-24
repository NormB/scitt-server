+++
title = "Keys"
description = "Which keys a service has, what a thief of each could do, and what has to reach those who check."
weight = 41

[extra]
group = "concepts"
+++

`scitt-server init` makes every key of a service. Each has one job.

| Key | File in the directory of the log | Signs | Where it belongs |
|---|---|---|---|
| Receipt key | `receipt-key.pem`. With `--classical-receipt-key` also `receipt-key-es256.pem` | Receipts | On the server |
| Checkpoint key | `checkpoint-key.pem`, and `checkpoint-key-ed25519.pem` in a log made with `--classical-checkpoint-key` | Checkpoints | On the server |
| Operator key | `operator-key.pem` | The policy, the list of the keys, and each change of them | **Not on the server** |
| TLS key | Where you put it | The TLS handshake | On the server, or on the proxy |

The operator key and the keys of issuers can also be in a KMS, an HSM or a smart card:
[keep a key in a device](@/docs/signers.md). The others are PKCS #8 in PEM, not encrypted,
with the mode 0600. A program
refuses one that others than its owner can use. No key is ever printed.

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

## What others need

| Who | Needs | File |
|---|---|---|
| Who checks receipts | The public receipt keys | `receipt-public-key.pem`, and for ES256 `receipt-public-key-classical.pem` |
| Who follows the log, and its witnesses | The public checkpoint keys | `checkpoint-public-keys.txt` |
| Who checks which receipt keys are withdrawn | The public operator keys | `operator-public-key.pem` |

**Give them by another way than the service itself**, for example on your web site
or in the package of a program. A key that is fetched from the service that signs
with it proves nothing: whoever could forge a receipt could also have sent the
key. `init` and `serve` print the thumbprint of the receipt key, which is short
enough to compare, and `scitt-client fetch-keys` prints it for the key that it
got.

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

## Several operators

`init --operator-key` takes the public key of one more operator, and can be repeated.
Each operator can sign the next policy and the next keys alone. **With one key only,
nobody can change them any more if it is lost**, and `init` warns. In a large service, give
each operator a key of their own.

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
