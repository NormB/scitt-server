+++
title = "Keep a key in a device"
description = "Sign statements, policies and changes of the keys with a key in a KMS, an HSM or a smart card."
weight = 32

[extra]
group = "how-to"
+++

Whoever has the operator key can change who may register, and whoever has the key of an issuer
can speak in its name. Both can stay in a key management service, an HSM or a smart card. The
command then gets each signature from a program of yours, a signer, and never sees the key.

| Command | Whose key |
|---|---|
| `scitt-client sign` | The issuer's |
| `scitt-server policy sign`, `keys sign`, `override sign` | The operator's |

The keys for receipts and checkpoints stay in files: the service signs with them all the time.

## Sign with a signer

<!-- docs-test: skip it needs a device -->
```sh
scitt-client sign --signer-command ./pkcs11.sh --public-key issuer.pub \
  --issuer https://issuer.example --subject urn:example:release:2.1 \
  --out release.statement release.txt
scitt-server policy sign --signer-command ./pkcs11.sh --public-key operator.pub \
  --out policy.cose policy.json
```

The command starts the program without a shell and without arguments, and checks every
signature with `--public-key` before it writes anything. So a wrong key is found at once. It
waits for 60 seconds, or for what `--signer-timeout` says: a person may have to type a PIN.

## Write a signer

1. Read standard input to its end. That is the message, not hashed yet.
2. Sign it. An operator key is always one for ML-DSA.
3. Write the bytes of the signature to standard output, and nothing else.
4. End with status 0.

[Signers](https://github.com/NormB/scitt-server/blob/main/docs/signers/README.md) has the
details for each algorithm, and four examples:

| Example | What was run |
|---|---|
| OpenSSL, with a key in a file | All of it, in the tests of the project. It protects nothing, and shows the interface |
| PKCS #11 | With SoftHSM, an HSM in software. No hardware was tried |
| AWS KMS, Google Cloud KMS | **Not against the real services**, only with a server in their place |

## Only the device can change the log

`init` makes an operator key in a file. To leave only the one in the device:

1. `scitt-server init --operator-key operator.pub ...`: the log has both.
2. `scitt-server policy next --data ./log > policy.json`. In `operator_keys` delete the first
   key, which is that of the file.
3. Sign it with the device and [apply](@/docs/policy.md#admit-a-new-issuer) it.
4. Delete `operator-key.pem`.

**If the device is lost, nobody can change the policy or the keys any more.** Two devices with
a key each are better than one.
