+++
title = "Keys"
description = "Which keys a service has, what a thief of each could do, and what has to reach those who check."
weight = 31

[extra]
group = "concepts"
+++

`scitt-server init` makes every key of a service. Each has one job.

| Key | File in the directory of the log | Signs | Where it belongs |
|---|---|---|---|
| Receipt key | `receipt-key.pem` | Receipts | On the server |
| Checkpoint key | `checkpoint-key.pem`, and `checkpoint-key-ed25519.pem` in a log made with `--classical-checkpoint-key` | Checkpoints | On the server |
| Operator key | `operator-key.pem` | The policy and each change of it | **Not on the server** |
| TLS key | Where you put it | The TLS handshake | On the server, or on the proxy |

Private keys are PKCS #8 in PEM, not encrypted, with the mode 0600. A program
refuses one that others than its owner can use. No key is ever printed.

## Algorithms

| Key | Default | With an option of `init` |
|---|---|---|
| Receipt | ML-DSA-65 | ML-DSA-87, with `--algorithm ml-dsa-87` |
| Operator | ML-DSA-65 | ML-DSA-87, with the same option |
| Checkpoint | ML-DSA-44 | Ed25519 beside it, with `--classical-checkpoint-key` |

ML-DSA-44 is the only ML-DSA in the checkpoint format of C2SP. Whoever trusts the
Ed25519 key trusts a classical signature: it is for readers that know nothing
else. [Post-quantum](@/docs/post-quantum.md) has the reasons.

## What others need

| Who | Needs | File |
|---|---|---|
| Who checks receipts | The public receipt key | `receipt-public-key.pem` |
| Who follows the log | The public checkpoint keys | `checkpoint-public-keys.txt` |

**Give them by another way than the service itself**, for example on your web site
or in the package of a program. A key that is fetched from the service that signs
with it proves nothing: whoever could forge a receipt could also have sent the
key. `init` and `serve` print the thumbprint of the receipt key, which is short
enough to compare, and `scitt-client fetch-keys` prints it for the key that it
got.

## If a key is stolen

| Stolen | The thief can | The thief cannot |
|---|---|---|
| Receipt key | Sign receipts for statements that were never logged | Change the log |
| Checkpoint key | Sign a second version of the log | Change the one that you serve |
| Operator key | Admit any issuer, once it is applied on the server | Do it unseen: it is in the log |
| TLS key | Pose as the service on the network | Forge receipts |
| Key of an issuer | Register in its name | Change what is registered |

In this version the receipt and the checkpoint keys of a log cannot be changed. If
one is stolen, the log has to end, and a new one starts. An issuer gets a new key
with a [change of the policy](@/docs/policy.md).
