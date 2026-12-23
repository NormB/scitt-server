+++
title = "TLS"
description = "Give the service a certificate, renew it without a stop, or put a proxy in front of it."
weight = 23

[extra]
group = "how-to"
+++

Without a certificate the service listens on this machine only. With one it speaks
TLS 1.3, and HTTP/1.1 in it.

| What | Choice |
|---|---|
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. On OpenSSL only the first |
| Ciphers | AES-256-GCM, AES-128-GCM |
| With `--allow-classical-tls` | Also secp256r1 and secp384r1, and TLS 1.2 with ECDHE and AES-GCM |
| Certificate | From you, in PEM: the one of the service first, then those between it and the root |
| Private key | In PEM, readable by its owner only |

**A client without ML-KEM cannot connect**, for example `curl` on OpenSSL before
3.5. The service says so on standard error.
[Post-quantum](@/docs/post-quantum.md) has the reason, and how to let older clients
in.

## Get a certificate

For others to connect, take one from a public authority, for example
[Let's Encrypt](https://letsencrypt.org/). To try it, make one yourself:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -addext basicConstraints=critical,CA:FALSE \
  -keyout tls-key.pem -out cert.pem 2>/dev/null
chmod 600 tls-key.pem
```

## Start with it

```sh
scitt-client keygen --out issuer.pem >/dev/null
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub >/dev/null
```

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --listen 127.0.0.1:8443 \
  --tls-cert cert.pem --tls-key tls-key.pem
```

```text
…
listening on 127.0.0.1:8443, https
```

For a real service it is `--listen 0.0.0.0:443`, or `[::]:443`. Ask it, with your
own certificate as the authority:

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca cert.pem \
  --out first.pem | jq .result
```

```text
"ok"
```

With a certificate of a public authority `--ca` is not needed.

## Renew it

Write the new files over the old ones and send the process a SIGHUP:

```sh
pkill -HUP -x scitt-server
sleep 1
scitt-client fetch-keys --url https://localhost:8443 --ca cert.pem \
  --out second.pem | jq .result
```

```text
"ok"
```

If the new files are wrong, the service goes on with the ones it has and says so
on standard error.

## Behind a proxy

- On the same machine: let the service listen on `127.0.0.1` without a certificate, and
  the proxy speak TLS. Nothing else is needed. While the service is down, any local
  program can take its port and answer in its place.
- On another machine or in another container: `--insecure-plain-http-on-network`
  lets the service listen there. Everybody on the way can then read and change
  everything, and it says so at each start.
- `--url` of `init` is the address that clients use, not that of the service
  behind the proxy.
- The connection of the client ends at the proxy, so the proxy has to require
  ML-KEM. The service cannot see whether it does, and says so at each start.
