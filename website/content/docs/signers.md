+++
title = "Keep a key in a device"
description = "Sign statements, policies and changes of the keys with a key in a KMS, an HSM or a smart card."
weight = 34

[extra]
group = "how-to"
+++

A key in a file can be copied. If yours has to stay in a key management service (KMS), an HSM or a
smart card, `scitt-client` and `scitt-server` can get each signature from there. They start a program of
yours, a signer, and never see the key.

| Command | Whose key |
|---|---|
| `scitt-client sign`, `scitt-client mcp` | The [issuer's](@/docs/glossary.md#issuer) |
| `scitt-server policy sign`, `keys sign`, `override sign` | The [operator's](@/docs/glossary.md#operator-key) |

The keys for receipts and checkpoints stay in files, because the service signs with them all the time.

## See how it works

This signer needs no device. It signs with OpenSSL and a key in a file, so it protects nothing, and shows
what a signer has to do. You need [`scitt-client`](@/docs/install.md) and OpenSSL 3.5 or later:

```sh
cat > signer.sh <<'END'
#!/bin/sh
set -eu
message=$(mktemp)
trap 'rm -f "$message"' EXIT
cat > "$message"
openssl pkeyutl -sign -rawin -inkey "$SIGNER_KEY" -in "$message"
END
chmod +x signer.sh
```

Make a key as a device would, and take its public half:

```sh
openssl genpkey -algorithm ml-dsa-65 -out device.pem
openssl pkey -in device.pem -pubout -out device.pub
```

Sign with it. `--signer-command` and `--public-key` take the place of `--key`:

```sh
echo "the content of version 2.1" > release.txt
SIGNER_KEY=device.pem scitt-client sign --signer-command ./signer.sh --public-key device.pub \
  --issuer https://issuer.example --subject urn:example:release:2.1 \
  --out release.statement release.txt | jq .result
scitt-client verify --statement release.statement --issuer-key device.pub \
  --file release.txt | jq .result
```

```text
"ok"
"ok"
```

The command checks every signature with `--public-key` before it writes anything. So a wrong key is
found at once:

<!-- docs-test: stderr; exit 4 -->
```sh
openssl genpkey -algorithm ml-dsa-65 -out other.pem
SIGNER_KEY=other.pem scitt-client sign --signer-command ./signer.sh --public-key device.pub \
  --issuer https://issuer.example --subject urn:example:release:2.2 \
  --out other.statement release.txt
```

```text
scitt-client sign: signature: the signature does not verify. <more text>
```

## Use your device

The project has a script for each of these. Its settings are in the environment:

| Script | What was run |
|---|---|
| [pkcs11.sh](https://github.com/NormB/scitt-server/blob/main/docs/signers/pkcs11.sh), for an HSM or a smart card | With SoftHSM, an HSM in software. No hardware was tried |
| [aws-kms.sh](https://github.com/NormB/scitt-server/blob/main/docs/signers/aws-kms.sh), [google-cloud-kms.sh](https://github.com/NormB/scitt-server/blob/main/docs/signers/google-cloud-kms.sh) | **Not against the real services**, only with a server in their place |

For the operator key it is the same:

<!-- docs-test: skip it needs a device -->
```sh
scitt-server policy sign --signer-command ./pkcs11.sh --public-key operator.pub \
  --out policy.cose policy.json
```

## Write your own

1. Read standard input to its end. That is the message, not hashed yet.
2. Sign it. An operator key is always one for ML-DSA.
3. Write the bytes of the signature to standard output, and nothing else.
4. End with status 0. What you write to standard error is shown to the user.

The command starts the program without a shell and without arguments. It waits for 60 seconds, or for
what `--signer-timeout` says: a person may have to type a PIN.
[Signers](https://github.com/NormB/scitt-server/blob/main/docs/signers/README.md) has the details for each
algorithm.

## Only the device can change the log

`init` makes an operator key in a file. To leave only the one in the device:

1. `scitt-server init --operator-key operator.pub ...`: the log has both.
2. `scitt-server policy next --data ./log > policy.json`. In `operator_keys` delete the first
   key, which is that of the file.
3. Sign it with the device and [apply](@/docs/policy.md#admit-a-new-issuer) it.
4. Delete `operator-key.pem`.

**If the device is lost, nobody can change the policy or the keys any more.** Two devices with
a key each are better than one.

## If it does not work

- `the signer command ... gave no signature: exit status: ...`: your program failed. Run it by hand:
  `echo test | ./signer.sh | wc -c` has to print the length of a signature, 3309 for ML-DSA-65.
- `the signature does not verify`: `--public-key` is of another key, or the program hashed the message
  or added a line feed or base64.
- It takes too long: raise `--signer-timeout`.

## Next

- [Which keys there are](@/docs/keys.md), and what a thief of each could do.
- [Let an issuer in](@/docs/policy.md), with the public key of the device.
