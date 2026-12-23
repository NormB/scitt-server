+++
title = "TLS"
description = "Give the service a certificate, renew it without a stop, or put a proxy in front of it."
weight = 23

[extra]
group = "how-to"
+++

Without a certificate the service listens on this machine only. With one it speaks
TLS 1.3 and 1.2, and HTTP/1.1 in it.

| What | Choice |
|---|---|
| Key exchange | X25519MLKEM768 first, then SecP256r1MLKEM768 (not on OpenSSL), secp256r1, secp384r1 |
| TLS 1.3 | AES-256-GCM, AES-128-GCM |
| TLS 1.2 | ECDHE with AES-GCM |
| Certificate | From you, in PEM: the one of the service first, then those between it and the root |
| Private key | In PEM, readable by its owner only |

[Post-quantum](@/docs/post-quantum.md) says what the first group protects, and
what changes with 0.1.0-alpha.3.

## Get a certificate

For others to connect, take one from a public authority, for example
[Let's Encrypt](https://letsencrypt.org/). To try it, make one yourself:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=log.example.com -addext subjectAltName=DNS:log.example.com \
  -addext basicConstraints=critical,CA:FALSE \
  -keyout tls-key.pem -out cert.pem 2>/dev/null
chmod 600 tls-key.pem
```

## Start with it

```sh
scitt-client keygen --algorithm ml-dsa-65 --out issuer.pem >/dev/null
scitt-server init --algorithm ml-dsa-65 --data ./log --url https://log.example.com:8443 \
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
curl -s --cacert cert.pem --resolve log.example.com:8443:127.0.0.1 \
  -o /dev/null -w '%{http_code}\n' https://log.example.com:8443/
```

```text
200
```

`scitt-client` takes the same file with `--ca cert.pem`. With a certificate of a
public authority neither needs it.

## Renew it

Write the new files over the old ones and send the process a SIGHUP:

```sh
pkill -HUP -x scitt-server
sleep 1
curl -s --cacert cert.pem --resolve log.example.com:8443:127.0.0.1 \
  -o /dev/null -w '%{http_code}\n' https://log.example.com:8443/
```

```text
200
```

If the new files are wrong, the service goes on with the ones it has and says so
on standard error.

## Behind a proxy

- On the same machine: let the service listen on `127.0.0.1` and the proxy speak
  TLS. Nothing else is needed.
- On another machine or in another container: `--insecure-plain-http-on-network`
  lets the service listen there. Everybody on the way can then read and change
  everything, and it says so at each start.
- `--url` of `init` is the address that clients use, not that of the service
  behind the proxy.
- The connection of the client ends at the proxy, so the proxy decides whether it
  is post-quantum.
