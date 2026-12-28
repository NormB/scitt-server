+++
title = "Look inside your first statement"
description = "What a statement and a receipt say, what they prove and what not, and how to fetch a receipt again."
weight = 12

[extra]
group = "start"
+++

You registered a statement and checked it. This page opens the files, so that you know what you
can rely on. It goes on from [get started](@/docs/getting-started.md): the service runs, and you
are in the same directory.

The commands use `jq`, which picks parts out of JSON. On Debian and Ubuntu, `sudo apt-get update && sudo apt-get install jq` installs it.

## The statement

```sh
scitt-client inspect release.statement | jq '{issuer, subject, digest}'
```

```text
{
  "issuer": "https://issuer.example",
  "subject": "urn:example:release:2.1",
  "digest": {
    "algorithm": "sha-256",
    "hex": "2b1c3ed0d0254b9a04724c78e57900831861974f7eadd436329984ed03198078"
  }
}
```

| Part | Meaning |
|---|---|
| [`issuer`](@/docs/glossary.md#issuer) | Who signed |
| [`subject`](@/docs/glossary.md#subject) | What the statement is about: a name that you choose |
| [`digest`](@/docs/glossary.md#digest) | The fingerprint of the file. `sha256sum` prints the same for the same content |

```sh
echo "the content of version 2.1" | sha256sum
```

```text
2b1c3ed0d0254b9a04724c78e57900831861974f7eadd436329984ed03198078  -
```

**All three are public for ever** once the statement is registered. Never put a name, a telephone
number or anything else about a person into them.
[Personal data and the law](@/docs/personal-data.md) says what to do instead.

## The receipt

`verify` says in plain sentences what the statement and the receipt prove:

```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --receipt release.receipt --service-key log/receipt-public-key.pem \
  | jq -r '.proven[].text'
```

```text
The holder of the issuer key that you gave signed this statement.
The holder of the service key that you gave signed a log with this statement in it.
```

The same answer has a second list, which is as important:

```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --receipt release.receipt --service-key log/receipt-public-key.pem \
  | jq -r '.not_proven[].text'
```

```text
That this key belongs to the issuer that the statement names. You say so by giving it.
That what the issuer states is true.
No file was given, so none was compared.
That this key belongs to the service. You say so by giving it.
When the statement was registered. The time is what the clock of the service said.
Where the statement is in the log. The receipt says index 2 of 3 entries, from 0, and that is not signed.
That the service shows everybody the same log. Witnesses could show it.
That there is no newer statement about the same subject.
That the service has not withdrawn this key. No keys statement was given: fetch-keys saves it, and --keys-statement reads it.
```

So a receipt shows **that** something was recorded, and not that it is true. The
[threat model](@/docs/threat-model.md) says whom you have to trust for the rest.

## Where a receiver gets the keys {#keys-for-others}

A check is worth as much as the two public keys. Two of the lines above say it: "You say so by giving it."
Whoever gets the keys together with the file believes the sender of the parcel, and that can be a forger.

So the keys come another way than the file:

- **Your key** comes from you: from your website over HTTPS, or from your project's repository.
- **The key of the service** comes from its operator, in the same way.

If the files are already there, compare their fingerprints with those that the owner of the key publishes, or
reads to you on the telephone:

```sh
sha256sum issuer.pem.pub log/receipt-public-key.pem
```

```text
<digest>  issuer.pem.pub
<digest>  log/receipt-public-key.pem
```

This is needed once for each key, and not for each file.

## Fetch the receipt again

A lost receipt is no loss. The service makes a new one for every entry, at any time. You need the
name of the [entry](@/docs/glossary.md#entry), which is computed from the statement:

```sh
entry=$(scitt-client inspect release.statement | jq -r .entry)
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --resume "/entries/$entry" \
  --out fetched.receipt release.statement | jq .result
```

```text
"ok"
```

`--resume` sends nothing. It only fetches the receipt. To send the same statement a second time
does no harm either: it does not get a second entry.

## The log

The operator can check the whole log, also while the service runs:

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

You registered one statement, and the log has three entries. The first two are its own: the
[policy](@/docs/glossary.md#policy), which says who may register, and the list of its keys.

Everybody else can read the log over HTTPS:

```sh
curl -sS --cacert tls/ca.pem https://localhost:8443/ | head -n 1
```

```text
scitt-server: a SCITT transparency service
```

This needs a `curl` with OpenSSL 3.5 or later, as in Debian 13 and Ubuntu 26.04. An older one
ends with [`handshake failure`](@/docs/errors.md#handshake-failure). `scitt-client` does not need
it.

## Put the operator key away

`init` also made the [operator key](@/docs/glossary.md#operator-key). Whoever has it can change
who may register. The service does not need it to run. For a real service it goes to another
machine. Here, move it out of the directory of the log:

```sh
mv log/operator-key.pem operator-key.pem
```

## If it does not work

[When something goes wrong](@/docs/errors.md) has each message, why it comes and what to do.

## Next

- [Let somebody else register](@/docs/policy.md), and see an unknown issuer refused.
- [Put the statement and its receipt into one file](@/docs/receipts.md) for those who check.
- [Run it under systemd](@/docs/systemd.md) or [in a container](@/docs/container.md).
