# Signers: keys in a KMS, an HSM or a smart card

A command that signs can get the signature from another program, a signer. The
private key then stays where it is, and neither `scitt-client` nor `scitt-server`
sees it.

```text
scitt-client sign --signer-command ./pkcs11.sh --public-key issuer.pub \
  --issuer https://you.example --subject urn:example:1 --out statement.cose FILE
scitt-server policy sign --signer-command ./pkcs11.sh --public-key operator.pub \
  --out policy.cose policy.json
```

`keys sign` and `override sign` take the same options. The rules are in the
[specification](../spec.md), sections 3.8 and 20.2.

## What a signer has to do

1. Read standard input to its end. That is the message.
2. Sign it as the table says.
3. Write the bytes of the signature to standard output, and nothing else: no base64,
   no line feed.
4. End with 0. Any other status means that there is no signature. What it writes to
   standard error is shown to the user, so say there what is wrong.

| Key | How to sign the message | Signature |
|---|---|---|
| ML-DSA-65 | ML-DSA of [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): **pure**, with an **empty context**. Not HashML-DSA | 3309 bytes |
| ML-DSA-87 | The same | 4627 bytes |
| P-256 (ES256) | ECDSA over the SHA-256 of the message | r and s, 32 bytes each, or DER |
| P-384 (ES384) | ECDSA over the SHA-384 of the message | r and s, 48 bytes each, or DER |
| Ed25519 | Ed25519 of [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) over the message. Not Ed25519ph | 64 bytes |

The message is **not hashed yet**. A device that signs a hash needs the hash of this
message. ML-DSA is post-quantum (FIPS 204), and the others are not. An operator key
is always one for ML-DSA.

**A device that takes only short messages.** A statement about a file has a few
hundred bytes. A policy has some thousands, because each ML-DSA key in it is long.
For ML-DSA such a device takes the message representative of FIPS 204, called
"external µ", of 64 bytes. The signature is the same as over the message:

```text
SHAKE256(SHAKE256(raw public key, 64 bytes) || 00 00 || message, 64 bytes)
```

## What the command does

- It starts the program directly, without a shell and without arguments. Put the
  name of the key into the program, or into a variable of the environment. The
  environment and the terminal are those of the command, so a program can ask for a
  PIN.
- It checks the signature with the key of `--public-key`, and writes nothing if it does
  not verify. A signer that uses the wrong key or hashes the message once too often
  is found at once.
- It ends the program after 60 seconds, or what `--signer-timeout` says.
  - **Without a terminal,** as in a service or in CI, everything that the program
    started is ended with it, unless it went into another process group.
  - **At a terminal** only the program itself is ended. A group of its own, which this
    needs, would keep it from asking for a PIN: the system stops a process that reads
    from the terminal in another group. What the program started can then go on, and
    holds standard error open, so whoever collects that waits for it. Use `exec` for
    the last command where you can.

**Get the public key from the device in a way you trust,** and compare it with the
administrator of the device. The check says that the signature belongs to this key,
not that the key is in a device.

## Examples

Each is a script of a few lines with its settings in the environment.

| Script | What was run |
|---|---|
| [openssl.sh](openssl.sh) | **Run**, and in the tests of the project: ML-DSA-65, ML-DSA-87, P-256 and Ed25519. The key is in a file, so it shows the interface and protects nothing |
| [pkcs11.sh](pkcs11.sh) | **Run** on 23 December 2026 with [SoftHSM](https://github.com/softhsm/SoftHSMv2) (revision `69f1351`, built with ML-DSA) and OpenSC 0.27.1: a statement and a policy with ML-DSA-65, a statement with P-256. SoftHSM is an HSM in software. No hardware was tried |
| [aws-kms.sh](aws-kms.sh) | **Not run against AWS KMS.** The AWS CLI 2.38.0 ran with a server on the same machine in its place, which signed with OpenSSL |
| [google-cloud-kms.sh](google-cloud-kms.sh) | **Not run against Google Cloud KMS.** The Google Cloud CLI 596.0.1 ran with such a server |

The ML-DSA key in SoftHSM was made with OpenSSL and brought in with
`softhsm2-util --import`: `pkcs11-tool` 0.27.1 could not make one there.

With an ES256 key in AWS KMS, the last command of the script is:

```sh
openssl dgst -sha256 -binary | aws kms sign --key-id "$AWS_KMS_KEY" \
  --message fileb:///dev/stdin --message-type DIGEST \
  --signing-algorithm ECDSA_SHA_256 --query Signature --output text | base64 -d
```

This was not run at all.

## The only operator key of a log

`scitt-server init` makes an operator key in a file. To leave only the one in the
device:

1. `scitt-server init --operator-key operator.pub ...`: the log has both.
2. `scitt-server policy next --data log > policy.json`. In `operator_keys` delete the
   first key, which is that of the file, and keep the second.
3. `scitt-server policy sign --signer-command ... --public-key operator.pub --out
   policy.cose policy.json`, and `scitt-server policy apply --data log policy.cose`.
4. Delete `log/operator-key.pem`.

From then on only the device can change the policy and the keys. **If it is lost,
nobody can.** Two devices with a key each are better than one.

The keys for receipts and checkpoints stay in files in the directory of the log: the
service signs with them all the time.
