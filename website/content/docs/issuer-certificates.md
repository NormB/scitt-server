+++
title = "Allow a certificate authority"
description = "Name a root in the policy in place of the keys of an issuer, so that the issuer can renew its key by itself."
weight = 24

[extra]
group = "how-to"
+++

Use this if your organisation has a certificate authority, or if you have many issuers. The
[policy](@/docs/policy.md) then names a certificate of the authority in place of the keys of an issuer,
and the issuer can renew its key without you.

For a few issuers, [their keys in the policy](@/docs/policy.md#admit-a-new-issuer) are simpler.

The example makes its own authority. It needs OpenSSL 3.5 or later, which has ML-DSA. In real
use the authority is there already, and gives you its certificate.

## Make an authority and a certificate

```sh
openssl req -x509 -newkey ml-dsa-65 -nodes -days 3650 -subj "/CN=Example root" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
  -keyout root.key -out root.pem 2>/dev/null
scitt-client keygen --out issuer.pem >/dev/null
printf '%s\n' basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature \
  extendedKeyUsage=codeSigning subjectAltName=URI:https://issuer.example > issuer.ext
openssl x509 -new -force_pubkey issuer.pem.pub -CA root.pem -CAkey root.key \
  -set_serial 1 -days 365 -subj "/CN=Example issuer" -extfile issuer.ext -out chain.pem
```

`subjectAltName` has the name of the issuer as a URI. `chain.pem` has the certificate of the
issuer first, then those between it and the root, if there are any.

## Name the root in the policy

```sh
scitt-server cert create --name localhost --dir ./tls >/dev/null
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer-root https://issuer.example root.pem >/dev/null
```

For a log that is there, it is `scitt-server policy next --issuer-root`, then
[sign and apply](@/docs/policy.md#admit-a-new-issuer) as always.

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

## Sign with the certificate

```sh
echo "the content of version 1" > release.txt
scitt-client sign --key issuer.pem --certificates chain.pem \
  --issuer https://issuer.example --subject urn:example:release:1 \
  --out release.statement release.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out release.receipt release.statement | jq .result
```

```text
"ok"
```

**The certificates are in the statement, and public for ever**, with all names in them. Each
with ML-DSA-65 adds about 5.5 KB. Four is the most.

## Check with the root

```sh
scitt-client verify --statement release.statement --issuer-root root.pem \
  --file release.txt --receipt release.receipt \
  --service-key log/receipt-public-key.pem | jq .result
```

```text
"ok"
```

The certificates have to be valid at the time of the registration, which the receipt shows.
So a statement stays good when its certificates expire. Without a receipt the time is now.

## What has to hold {#what-has-to-hold}

If the service refuses the statement, its answer starts with one of these words.

| Rule | If not, the word is |
|---|---|
| The certificates lead to the one in the policy, in order, and each may be used for this | `chain` |
| Each is signed with ML-DSA-65 or ML-DSA-87 | `chain` |
| Key usage, if there is one, allows signatures. Extended key usage, if there is one, has code signing | `chain` |
| No authority below the root has name constraints, and no critical extension is unknown | `chain` |
| All are valid now, also the one in the policy | `certificate-time` |
| The issuer's certificate has its name as a URI | `certificate-name` |

## Before you allow one

- **You trust the authority with the name.** Every authority under the certificate can name
  each issuer that has this certificate in the policy. To keep issuers apart, name a different
  one for each.
- **Revocation is not checked.** If a certificate was stolen, take the root or the issuer out
  of the policy.
- `--classical-issuer-root` takes a root with ECDSA, Ed25519 or RSA. The signed policy says so
  to everybody, and those signatures are not post-quantum.
- Two members of the policy have no option. `purposes` of the issuer asks for another purpose
  than code signing. `"name_in_certificate": false` does not compare the name: everybody with
  a certificate under the root can then speak as this issuer.

## If it does not work

- **Status 5 and `chain`, `certificate-time` or `certificate-name`:** the table
  [above](#what-has-to-hold) says what is wrong. `openssl x509 -in chain.pem -noout -text` shows what is
  in the certificate.
- **`the first certificate in chain.pem is not one for your key`:** the order in the file is wrong, or the
  certificate is for an older key.
- **`openssl` does not know `ml-dsa-65`:** it is older than 3.5. `openssl version` shows it.

## Next

- [Policy and issuers](@/docs/policy.md): how to apply it to a log that is there.
- [Every option of `sign`](@/docs/client.md#scitt-client-sign).
