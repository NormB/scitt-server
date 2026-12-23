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

For this first try it is one that signs itself, for the name `localhost`:

```sh
mkdir -m 700 tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -addext basicConstraints=critical,CA:FALSE \
  -keyout tls/key.pem -out tls/cert.pem 2>/dev/null
chmod 600 tls/key.pem
```

TLS is worth it on one machine too: while the service is down, any local program can
take its port and answer in its place. The certificate is a classical one. The key
exchange is post-quantum all the same (ML-KEM, FIPS 203). [TLS](@/docs/tls.md) has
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
Start the service with: scitt-server serve --data ./log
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
scitt-server serve --data ./log --listen 127.0.0.1:8443 \
  --tls-cert tls/cert.pem --tls-key tls/key.pem
```

```text
log:         https://localhost:8443, 2 entries
receipt key: <thumbprint>
listening on 127.0.0.1:8443, https
```

The two entries are the policy and the keys of the service. If port 8443 is
taken, use another one here and in `init`.

`curl` can ask it if its TLS library has ML-KEM. OpenSSL has it from 3.5 on, as in
Ubuntu 26.04 and Debian 13. With an older one, leave out the steps with `curl`: the
client has its own.

```sh
curl -sS --cacert tls/cert.pem https://localhost:8443/ | head -n 1
```

```text
scitt-server: a SCITT transparency service
```

Next: [register your first statement](@/docs/first-statement.md).
