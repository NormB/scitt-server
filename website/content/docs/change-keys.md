+++
title = "Change the keys"
description = "Replace the key that signs the receipts, withdraw one that was stolen, and what the users of the service do then."
weight = 27

[extra]
group = "how-to"
+++

Which keys sign is an entry of the log, signed by the operator, like the
[policy](@/docs/policy.md). [Keys](@/docs/keys.md) says what each key is for.

This page goes on from [monitoring](@/docs/monitoring.md): the service is stopped, and
`operator-key.pem` is outside the directory of the log.

## Replace the receipt key

**1. On the server**, make a new key in the directory of the log:

```sh
scitt-server keys make --out log/receipt-key-2.pem
```

```text
key:     <thumbprint>, post-quantum, ML-DSA (FIPS 204)
private: log/receipt-key-2.pem
public:  log/receipt-key-2.pem.pub
```

Print the keys in force with the new one in them. The old one retires: it signs no more,
and its receipts stay good. `init` and `serve` print its thumbprint, and so does this:

```sh
old=$(scitt-client inspect log/receipt-public-key.pem | jq -r '.keys[0].thumbprint')
scitt-server keys next --data ./log --add log/receipt-key-2.pem.pub \
  --retire "$old" > keys.json
```

**2. Where the operator key is**, sign it. The command shows what it signs:

```sh
scitt-server keys sign --key operator-key.pem --out keys.cose keys.json
```

```text
keys 2 of "https://localhost:8443"
  receipt key <thumbprint>, MlDsa65: active
  receipt key <thumbprint>, MlDsa65: retired, signs no more
…
signed: keys.cose
```

**3. On the server**, with the service stopped, apply it:

```sh
scitt-server keys apply --data ./log keys.cose
```

```text
in the log as entry <number>, and in force from the next one on
…
```

**4. Start the service.** It signs with the new key, also for older entries:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --listen 127.0.0.1:8443 \
  --tls-cert tls/cert.pem --tls-key tls/key.pem
```

**5. Delete the old private key**, and make a [copy](@/docs/backup.md) of the new one:

```sh
rm log/receipt-key.pem
```

## What users of the service do

They fetch the keys again. `fetch-keys` also saves the signed statement about them:

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/cert.pem --out service.pem | jq -c '[.keys_statement_file, (.keys | length)]'
```

```text
["service.pem.keys-statement",2]
```

A receipt from before the change is as good as it was:

```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --receipt release.receipt --service-key service.pem \
  --keys-statement service.pem.keys-statement | jq -r .service.key_state.state
```

```text
retired
```

Here nobody checked who signed the statement, and the client warns about that. With
`--operator-key FILE` it checks. **Give your users the public key of the operator** by
another way than the service. OpenSSL 3.5 or later writes it with
`openssl pkey -in operator-key.pem -pubout`. A key from `scitt-server keys make` has it
beside it from the start, and `init --operator-key` takes that.

## If a receipt key was stolen

The thief can sign receipts for statements that the log does not have. Withdraw the key.
Here one more statement gets a receipt under the key first:

```sh
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:2.3 --out third.statement later.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/cert.pem --service-key service.pem \
  --out third.receipt third.statement >/dev/null
```

Then make another key, and withdraw the stolen one: its thumbprint, since when it is in
doubt, in seconds since 1970, and why. **This cannot be taken back.**

<!-- docs-test: stop -->
```sh
scitt-server keys make --out log/receipt-key-3.pem >/dev/null
stolen=$(scitt-client inspect log/receipt-key-2.pem.pub | jq -r '.keys[0].thumbprint')
scitt-server keys next --data ./log --add log/receipt-key-3.pem.pub \
  --withdraw "$stolen" "$(date +%s)" "a copy was found elsewhere" > withdraw.json
scitt-server keys sign --key operator-key.pem --out withdraw.cose withdraw.json >/dev/null
scitt-server keys apply --data ./log withdraw.cose >/dev/null
rm log/receipt-key-2.pem
```

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --listen 127.0.0.1:8443 \
  --tls-cert tls/cert.pem --tls-key tls/key.pem
```

A user who fetches the statement again learns it. With `--known-statement` an older one,
which would hide the withdrawal, is refused:

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/cert.pem --out service-2.pem \
  --known-statement service.pem.keys-statement | jq '.left_out | length'
```

```text
1
```

A receipt under the withdrawn key proves nothing any more. The exit status is 13:

<!-- docs-test: exit 13 -->
```sh
scitt-client verify --statement third.statement --issuer-key issuer.pem.pub \
  --receipt third.receipt --service-key service-2.pem \
  --keys-statement service-2.pem.keys-statement >/dev/null
```

If the log has the statement, a new receipt settles it:

```sh
entry=$(scitt-client inspect third.statement | jq -r .entry)
scitt-client register --url https://localhost:8443 --ca tls/cert.pem --service-key service-2.pem \
  --resume "/entries/$entry" --out third-2.receipt third.statement | jq .result
```

```text
"ok"
```

SCRAPI's set of keys, `/.well-known/scitt-keys`, has no field for a withdrawal. A client
that reads only that does not learn of it.

## A key for clients that do not know ML-DSA

`init --classical-receipt-key` makes one with the log. Later it takes the same steps, with
`keys make --algorithm es256` and `keys next --classical-receipt-key FILE`. That key signs
only if a client asks for its algorithm, with `GET /entries/{id}?alg=-7`. Whoever trusts it
trusts a classical signature.

## What cannot be changed

- **The checkpoint key for ML-DSA-44**: others know the log by it.
- **A withdrawal**, and the list itself: every receipt key stays in it.
- **Anything, without an operator key.** Name [several
  operators](@/docs/keys.md#several-operators) when you make the log.
