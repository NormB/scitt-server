+++
title = "Keep it for years"
description = "What to put into the archive with a file, so that somebody can check it in ten years without the service, and one command that says whether it is complete."
weight = 21

[extra]
group = "how-to"
+++

A receipt is for the day on which somebody doubts. That can be in ten years, and the service may be gone
by then. Whoever has the right files can still check, without a network. This page says which.

It goes on from [your first statement](@/docs/first-statement.md): the service runs, and you are in the
same directory.

## What to keep

| What | File here | Without it |
|---|---|---|
| The file itself, unchanged | `release.txt` | There is nothing to check. The log has only its digest |
| The statement and the receipt | `release.statement`, `release.receipt` | Nothing is proven. A service that still runs can give both again |
| The public key of the issuer | `issuer.pem.pub` | Nobody can check who signed |
| The public keys of the service | `service.pem` | Nobody can check the receipt |
| The statement of the service about its keys | `service.pem.keys-statement` | Nobody sees that a key was withdrawn |
| The public key of the operator | `operator-public-key.pem` | Nobody sees who made that statement |
| The program | `scitt-client`, its archive | You have to find or write one: the [formats](@/docs/spec.md) are public |

**Never** put a private key into this archive.

## Put it together

`fetch-keys` gets the keys of the service and the statement about them. The key of the operator comes from the
operator, [another way than the service](@/docs/keys.md#give-these-away):

```sh
mkdir keep
cp release.txt release.statement release.receipt issuer.pem.pub \
  log/operator-public-key.pem keep/
scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem \
  --out keep/service.pem 2>/dev/null | jq .result
```

```text
"ok"
```

## Check that it is complete

Run this in the archive, and best on another machine. It uses no network:

```sh
cd keep
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --file release.txt --receipt release.receipt --service-key service.pem \
  --keys-statement service.pem.keys-statement \
  --operator-key operator-public-key.pem | jq .result
```

```text
"ok"
```

If one of the files is missing or damaged, it is not `"ok"`. Then copy the directory to where you keep your records,
twice and in two places, and add the archive of the program.

## Once a year

1. **Check again,** with the command above. A disk forgets without a word.
2. **Fetch the keys again** while the service runs, into a new file. If a key was withdrawn since then, `verify` says
   so, and you can [get a new receipt](@/docs/first-statement.md#fetch-the-receipt-again) under the new key.
3. **Register it again before a key ends.** If the issuer or the service changes its key, or one of the
   [algorithms](@/docs/cryptography.md) gets weak, sign and register the file again with the new one while the old one
   still counts. That shows the file at the new time only. **To keep the old time, register the old statement too:** put it
   and its receipt into one file with [`attach`](@/docs/client.md#scitt-client-attach), and sign and register that `.scitt`
   file like any other. The new entry then shows that the old receipt was there before its key ended. Keep all of
   them, and note until when each key was good.

## What it shows then

That the holder of the issuer key signed this file, and that the service registered it. The time is what the
clock of the service said. If more depends on it, let [witnesses](@/docs/proofs.md) sign too, and keep the
file of `fetch-proof` and the witness policy as well.

It does not show that your archive is complete: a statement that you lost is not missed by anybody.

**If the record is about people,** you may have to delete it one day. The entry stays then:
[personal data and the law](@/docs/personal-data.md).
