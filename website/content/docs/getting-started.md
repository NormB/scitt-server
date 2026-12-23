+++
title = "Getting started"
description = "A key for an issuer, a log whose policy admits it, and the service on your own machine."
weight = 12

[extra]
group = "start"
+++

This page makes a log and starts the service on one machine, without TLS. Work in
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

## Make a log

```sh
scitt-server init --data ./log --url http://127.0.0.1:8080 \
  --issuer https://issuer.example issuer.pem.pub
```

```text
log:         http://127.0.0.1:8080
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
scitt-server serve --data ./log
```

```text
log:         http://127.0.0.1:8080, 2 entries
receipt key: <thumbprint>
listening on 127.0.0.1:8080, http
```

The two entries are the policy and the keys of the service. If port 8080 is
taken, add `--listen 127.0.0.1:PORT`, and use that port in `init` too.

```sh
curl -s http://127.0.0.1:8080/ | head -n 1
```

```text
scitt-server: a SCITT transparency service
```

Next: [register your first statement](@/docs/first-statement.md).
