+++
title = "Getting started"
description = "A key for an issuer, a log whose policy admits it, and the service on your own machine."
weight = 12

[extra]
group = "start"
+++

This page makes a log and starts the service on one machine, with TLS. Work in
an empty directory, and use the same one for the pages after it.

Messages that go to standard error, such as the warning that the log has one operator
key only, are left out here.

## Make a key for an issuer

An issuer is whoever signs statements. This one signs with ML-DSA-65, a
[post-quantum](@/docs/post-quantum.md) algorithm:

```sh
scitt-client keygen --out issuer.pem
```

```text
{
  "command": "keygen",
  "key": {
    "post_quantum": true,
    "thumbprint": "<thumbprint>",
    "type": "ml-dsa-65"
  },
  "private_key": "issuer.pem",
  "public_key": "issuer.pem.pub",
  "result": "ok",
  "warnings": []
}
```

`issuer.pem` is the private key, readable by you only and not encrypted. The
service needs `issuer.pem.pub`.

## Make a certificate

For this first try you make one yourself, for the name `localhost`:

```sh
scitt-server cert create --name localhost --dir ./tls >/dev/null
```

`tls/ml-dsa-cert.pem` and `tls/ml-dsa-key.pem` are for the service, and `tls/ca.pem` is for its
clients. `tls/cert.pem` and `tls/key.pem` are a classical pair, for clients without ML-DSA.

TLS is worth it on one machine too: while the service is down, any local program can
take its port and answer in its place. The certificate and the key exchange
are post-quantum here (ML-DSA, FIPS 204, and ML-KEM, FIPS 203). [TLS](@/docs/tls.md) has
more, also for a service that others reach.

## Make a log

```sh
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub
```

```text
log:         https://localhost:8443
receipt key: <thumbprint>
…
…
```

- The receipts are signed with ML-DSA-65. `--algorithm ml-dsa-87` takes the larger
  one.
- `--issuer` names who may register, and with which key. It can be repeated.
- Decide now whether a statement may ever be [removed](@/docs/policy.md#removal):
  without `--allow-removal` the log can never do it.
- The URL is also the name of the log in its receipts, for ever. `--name` gives
  it another one.

The directory now has:

```sh
ls log
```

```text
checkpoint-key.pem
checkpoint-public-keys.txt
lock
log.sqlite
operator-key.pem
operator-public-key.pem
receipt-key.pem
receipt-public-key.pem
```

Beside it is `log.anchor`, the [anchor file](@/docs/backup.md#the-anchor-file).
[Keys](@/docs/keys.md) says what each key is for.

## Take the operator key away

Whoever has the operator key can change who may register. The service does not
need it. In real use it goes to another machine; here, out of the directory:

```sh
mv log/operator-key.pem operator-key.pem
```

## Start the service

Leave it running, and use a second terminal for what follows:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
log:         https://localhost:8443, 2 entries
receipt key: <thumbprint>
limit:       12000 requests a minute from one address
…
listening on 127.0.0.1:8443, https
```

The two entries are the policy and the keys of the service. The [limits](@/docs/limits.md)
are for each client. If port 8443 is
taken, use another one here and in `init`.

`curl` can ask it if its TLS library has ML-KEM. OpenSSL has it from 3.5 on, as in
Ubuntu 26.04 and Debian 13. With an older one, leave out the steps with `curl`: the
client has its own.

```sh
curl -sS --cacert tls/ca.pem https://localhost:8443/ | head -n 1
```

```text
scitt-server: a SCITT transparency service
```

Next: [register your first statement](@/docs/first-statement.md).
