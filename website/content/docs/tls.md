+++
title = "TLS"
description = "Give the service a certificate, renew it without a stop, or put a proxy in front of it."
weight = 24

[extra]
group = "how-to"
+++

The service speaks HTTPS, so it needs a certificate and the private key that belongs to it. It
does not start without them, on your own machine too: while it is down, any local program could
take its port and answer in its place.

| You want to | Take |
|---|---|
| Try it on one machine | [A certificate that you make yourself](#a-certificate-of-your-own) |
| Serve a private network | The same, with the name of the host. Each client needs your `ca.pem` |
| Serve everybody | [One from a public authority](#a-certificate-from-a-public-authority), such as Let's Encrypt |
| Use the web server that you have | [Put the service behind it](#behind-a-proxy) |

The commands of this page need an empty directory and [both programs](@/docs/install.md).

## A certificate of your own

```sh
scitt-server cert create --name localhost --dir ./tls >/dev/null
```

| File | For |
|---|---|
| `tls/ml-dsa-cert.pem`, `tls/ml-dsa-key.pem` | The service: [post-quantum](@/docs/glossary.md#post-quantum), with ML-DSA-65 |
| `tls/cert.pem`, `tls/key.pem` | The service: [classical](@/docs/glossary.md#classical), with ECDSA, for clients that do not know ML-DSA in TLS |
| `tls/ca.pem` | The clients, as `--ca`. Only a client that has it trusts the certificates |

They are good for 90 days, or for what `--days` says. For a private network, name the host:
`--name log.internal --name 192.0.2.10`.

Make a log and start the service with the first pair:

```sh
scitt-client keygen --out issuer.pem >/dev/null
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub >/dev/null
```

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
…
listening on 127.0.0.1:8443, https
```

In a second terminal, ask it for its keys:

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem \
  --out first.pem | jq .result
```

```text
"ok"
```

The client connected and trusts the certificate. The warnings that it prints are about the keys and
not about TLS.

For others to reach it, `--listen 0.0.0.0:443` takes the place of the default `127.0.0.1:8443`.

## A certificate from a public authority

Every client trusts it, and nobody needs `--ca`. [Let's Encrypt](https://letsencrypt.org/) gives
one for free, with the program `certbot`. The name has to be in the DNS, and port 80 of this machine
has to be free and reachable:

<!-- docs-test: skip it needs a name in the DNS -->
```sh
sudo certbot certonly --standalone -d log.example.com
```

`certbot` renews it by itself, long before it ends. After each renewal the service has to get the new
files. For the service of [the page about systemd](@/docs/systemd.md), save this as
`/etc/letsencrypt/renewal-hooks/deploy/scitt-server`, and make it executable with `chmod +x`:

<!-- docs-test: skip it needs a name in the DNS -->
```sh
#!/bin/sh
set -e
install -m 0644 "$RENEWED_LINEAGE/fullchain.pem" /etc/scitt-server/cert.pem
install -m 0400 -o scitt -g scitt "$RENEWED_LINEAGE/privkey.pem" /etc/scitt-server/tls-key.pem
systemctl reload scitt-server
```

`certbot` runs it with `RENEWED_LINEAGE` set to the directory of the new files. For the first
certificate, run it once by hand:

<!-- docs-test: skip it needs a name in the DNS -->
```sh
sudo RENEWED_LINEAGE=/etc/letsencrypt/live/log.example.com \
  /etc/letsencrypt/renewal-hooks/deploy/scitt-server
```

`fullchain.pem` has the certificate of the service first, then those between it and the root. The
service wants them in this order.

## Renew it

The service reads the files again when it gets the signal SIGHUP. No connection is lost. A public
authority needs only the script above. With a certificate of your own, make new ones in a new
directory, and give the clients the new `ca.pem` before:

```sh
scitt-server cert create --name localhost --dir ./tls-new >/dev/null
cat tls-new/ca.pem >> tls/ca.pem
cp tls-new/*cert.pem tls-new/*key.pem tls/
```

```sh
pkill -HUP -x scitt-server
sleep 1
scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem \
  --out second.pem | jq .result
```

```text
"ok"
```

If the new files are wrong, the service goes on with the ones it has and says so
on standard error. From 14 days before the end it warns at each start, at each SIGHUP and once a
day. `scitt_tls_certificate_end_timestamp_seconds` in the [metrics](@/docs/monitoring.md) is the end.

## Older clients

A client has to know [ML-KEM](@/docs/glossary.md#ml-kem). `scitt-client` does. `curl` does if it uses
OpenSSL 3.5 or later, as in Debian 13. An older one ends with
[`handshake failure`](@/docs/errors.md#handshake-failure), and the service says why on standard
error.

`serve --allow-classical-tls` lets older clients in. Their traffic can be recorded now and read
later with a quantum computer, so the service warns at each start.
[Post-quantum](@/docs/post-quantum.md) has the reasons.

## Two certificates

This is for you if you want clients to check an ML-DSA certificate, and still serve those that
cannot. Give both, in any order:

<!-- docs-test: stop; background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem \
  --tls-cert tls/cert.pem --tls-key tls/key.pem
```

```text
listening on 127.0.0.1:8443, https
```

A client that offers ML-DSA, such as `scitt-client` or `curl` with OpenSSL 3.5, gets that
certificate, and any other the classical one.

**To add one with ML-DSA to a running service, tell the clients first.** Those that offer
ML-DSA get it at once, whatever they trust:

1. Add its authority to the file of `--ca` of each client.
2. Add the second `--tls-cert` and `--tls-key`, and start the service again.
3. Watch `scitt_tls_handshakes_total{result="ended-by-client-unknown-ca"}`. It counts clients
   that do not trust what they got.

**Two certificates alone keep nobody out.** Whoever can break ECDSA can still take the place of
the service, because the clients trust the classical one too. A client that demands ML-DSA is
safe from that, and sends nothing to a service without it:

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem \
  --require-post-quantum-certificate --out demanded.pem | jq .result
```

```text
"ok"
```

`--require-post-quantum-certificate` is off by default: as far as we know, no public authority
issues such certificates. ML-DSA in TLS has no RFC yet, only
[draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/).

## Behind a proxy

A web server that has the certificate already can stand in front of the service. It then speaks TLS
with the clients, and plain HTTP with the service:

| The proxy is | Start the service with |
|---|---|
| On the same machine | `--plain-http --listen 127.0.0.1:8080 --trusted-proxy 127.0.0.1` |
| On another machine, with TLS to the service | `--tls-cert`, `--tls-key` and `--trusted-proxy ADDRESS` |
| On another machine, without TLS | `--insecure-plain-http-on-network` and `--trusted-proxy ADDRESS`. **Everybody on the way can then read and change everything** |

For nginx on the same machine:

<!-- docs-test: skip it needs nginx with OpenSSL 3.5 -->
```nginx
server {
  listen 443 ssl;
  server_name log.example.com;
  ssl_certificate /etc/letsencrypt/live/log.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/log.example.com/privkey.pem;
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768;
  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Forwarded-For $remote_addr;
  }
}
```

- `ssl_ecdh_curve X25519MLKEM768` demands ML-KEM of the clients. The service cannot see whether the
  proxy does that, and says so at each start.
- `X-Forwarded-For` says who the client is. Without it, all clients share one limit:
  [limits and proxies](@/docs/limits.md).
- `--url` of `init` is the address that clients use, `https://log.example.com` here, and not that of
  the service behind the proxy.

## What the service speaks

| What | Choice |
|---|---|
| Version | TLS 1.3, and HTTP/1.1 in it |
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. On OpenSSL only the first |
| Ciphers | AES-256-GCM, AES-128-GCM |
| With `--allow-classical-tls` | Also secp256r1 and secp384r1, and TLS 1.2 with ECDHE and AES-GCM |
| Certificate | In PEM: the one of the service first, then those between it and the root. One, or [two](#two-certificates) |
| Private key | In PEM, readable by its owner only |

## If it does not work

- [`invalid peer certificate: UnknownIssuer`](@/docs/errors.md#unknown-issuer): the client does not
  trust the authority. Add `--ca`, or renew the file of it.
- `invalid peer certificate: certificate not valid for name`: the name in `--url` is not in the
  certificate. Make one with each name that clients use.
- `keys may not be consistent: KeyMismatch`: `--tls-cert` and `--tls-key` are not of one pair.
- [`handshake failure`](@/docs/errors.md#handshake-failure): the client is too old.
- [`there is no certificate for TLS`](@/docs/errors.md#no-certificate).

## Next

- [Run it under systemd](@/docs/systemd.md): the whole service, with a timer for the backup.
- [Limits and proxies](@/docs/limits.md), if a proxy is in front.
