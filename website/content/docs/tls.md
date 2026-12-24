+++
title = "TLS"
description = "Give the service a certificate, renew it without a stop, or put a proxy in front of it."
weight = 24

[extra]
group = "how-to"
+++

The service does not start without a certificate, on this machine too: while it is down,
any local program could take its port and answer in its place. It speaks TLS 1.3, and
HTTP/1.1 in it.

| What | Choice |
|---|---|
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. On OpenSSL only the first |
| Ciphers | AES-256-GCM, AES-128-GCM |
| With `--allow-classical-tls` | Also secp256r1 and secp384r1, and TLS 1.2 with ECDHE and AES-GCM |
| Certificate | From you, in PEM: the one of the service first, then those between it and the root. One, or [two](#two-certificates) |
| Private key | In PEM, readable by its owner only |

**A client without ML-KEM cannot connect**, for example `curl` on OpenSSL before
3.5. The service says so on standard error.
[Post-quantum](@/docs/post-quantum.md) has the reason, and how to let older clients
in.

## Get a certificate

For others to connect, take one from a public authority, for example
[Let's Encrypt](https://letsencrypt.org/). To try it, make one yourself:

```sh
scitt-server cert create --name localhost --dir ./tls >/dev/null
```

| File | For |
|---|---|
| `tls/ml-dsa-cert.pem`, `tls/ml-dsa-key.pem` | The service: post-quantum, with ML-DSA-65 (FIPS 204) |
| `tls/cert.pem`, `tls/key.pem` | The service: classical, with ECDSA, for clients that do not know ML-DSA in TLS |
| `tls/ca.pem` | The clients, with `--ca`. Only a client that has it trusts the certificates |

They are good for 90 days, or for what `--days` says. For a private network, name the host:
`--name log.internal --name 192.0.2.10`.

## Start with it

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

For a real service it is `--listen 0.0.0.0:443`, or `[::]:443`. Ask it, with your
own authority:

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem \
  --out first.pem | jq .result
```

```text
"ok"
```

With a certificate of a public authority `--ca` is not needed.

## Two certificates

`scitt-client` and `curl` with OpenSSL 3.5 can check a certificate with ML-DSA. For clients
that cannot, give the classical one too, in any order:

<!-- docs-test: stop; background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem \
  --tls-cert tls/cert.pem --tls-key tls/key.pem
```

A client that offers ML-DSA gets that certificate, and any other the classical one.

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

## Renew it

Write the new files over the old ones and send the process a SIGHUP. With `cert create`, make
the new ones in a new directory, and give the clients the new `ca.pem` before:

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

## Behind a proxy

| The proxy is | Start the service with |
|---|---|
| On the same machine | `--plain-http --listen 127.0.0.1:8080 --trusted-proxy 127.0.0.1` |
| On another machine, with TLS to the service | `--tls-cert`, `--tls-key` and `--trusted-proxy ADDRESS` |
| On another machine, without TLS | `--insecure-plain-http-on-network` and `--trusted-proxy ADDRESS`. **Everybody on the way can then read and change everything** |

- `--url` of `init` is the address that clients use, not that of the service behind the
  proxy.
- The connection of the client ends at the proxy, so the proxy has to require ML-KEM. The
  service cannot see whether it does, and says so at each start.
- The proxy has to say who its clients are, or they all share one limit:
  [limits and proxies](@/docs/limits.md).
