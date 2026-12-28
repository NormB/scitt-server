+++
title = "Run it in a container"
description = "The same service with Docker: try it on your machine, then with Compose, a backup and a certificate for others."
weight = 27

[extra]
group = "how-to"
+++

If you run your services with Docker, take the image `ghcr.io/normb/scitt-server`. It is for amd64
and arm64, and has the service only. To sign and check you also need `scitt-client`, which
[install](@/docs/install.md) puts on your machine.

[Get started](@/docs/getting-started.md) explains what each part does. This page is shorter. Work in
a new, empty directory.

## 1. Make a log

Everything that the service keeps is in one directory, here `data`. The commands run in the
container and as your own user, so the files belong to you:

```sh
mkdir data
scitt-client keygen --out data/issuer.pem >/dev/null
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" \
  ghcr.io/normb/scitt-server:0.2.2 cert create --name localhost --dir tls >/dev/null
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" \
  ghcr.io/normb/scitt-server:0.2.2 init --data log --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub
```

```text
log:         https://localhost:8443
receipt key: <thumbprint>
…
```

There is no tag `latest`: always name a version.

Take the two private keys that the service does not need out of its reach:

```sh
mv data/log/operator-key.pem data/issuer.pem .
```

## 2. Run it

```sh
docker run -d --name scitt-log --restart on-failure:5 --stop-timeout 30 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" \
  -p 127.0.0.1:8443:8443 ghcr.io/normb/scitt-server:0.2.2 \
  serve --data log --listen 0.0.0.0:8443 --metrics 127.0.0.1:9090 \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
<container id>
```

`--listen 0.0.0.0:8443` is the address inside the container. `-p 127.0.0.1:8443:8443` makes it
reachable from this machine only.

```sh
sleep 3
docker logs scitt-log 2>&1 | grep listening
docker exec scitt-log scitt-health && echo healthy
```

```text
listening on 0.0.0.0:8443, https
healthy
```

The health check asks for the metrics. Without `--metrics 127.0.0.1:9090` the container is
unhealthy.

## 3. Register a file

```sh
echo "the content of version 2.1" > release.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:2.1 --out release.statement release.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca data/tls/ca.pem \
  --service-key data/log/receipt-public-key.pem \
  --out release.receipt release.statement | jq .result
```

```text
"ok"
```

## Back it up

The service can run meanwhile:

```sh
docker exec scitt-log scitt-server backup --data log --out backup
```

```text
copied to backup; the private keys are not in the copy
```

Move `data/backup` to another machine, and take a new directory each time. Save the private keys in
`data/log` once: [backup and restore](@/docs/backup.md#save-the-keys-once) says which.

## With Compose

Save this as `compose.yaml` beside `data`:

<!-- docs-test: file compose.yaml -->
```yaml
services:
  scitt:
    image: ghcr.io/normb/scitt-server:0.2.2
    command: >-
      serve --data log --listen 0.0.0.0:8443 --metrics 127.0.0.1:9090
      --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
    user: "${SCITT_USER:?}"
    volumes:
      - ./data:/var/lib/scitt-server
    ports:
      - "127.0.0.1:8443:8443"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: on-failure:5
    stop_grace_period: 30s
```

The file `.env` says as which user it runs. Stop the first container, because one log has one
service:

```sh
echo "SCITT_USER=$(id -u):$(id -g)" > .env
docker rm --force scitt-log
docker compose --progress quiet up --detach --wait
docker compose logs --no-log-prefix 2>&1 | grep listening
```

```text
scitt-log
listening on 0.0.0.0:8443, https
```

Stop it with `docker compose down`. The directory `data` stays.

## For others

1. **A name:** make a new log with `--url https://log.example.com`. The address of a log can never be
   changed.
2. **A certificate:** put `cert.pem` and `key.pem` of a [public
   authority](@/docs/tls.md#a-certificate-from-a-public-authority) into `data/tls`, and name them in
   `--tls-cert` and `--tls-key`. The key has to belong to the user of the container, with the mode
   0600. After a renewal: `docker kill --signal HUP scitt-log`.
3. **The port:** `-p 443:8443`.
4. **The [anchor file](@/docs/backup.md#the-anchor-file) on another disk:** give it a volume
   at `/var/lib/scitt-anchor`, and `init` the option `--anchor /var/lib/scitt-anchor/log.anchor`.

## What to know

- **Never run two containers on one log.** The second one does not start.
- **The addresses of clients.** Rootless Docker hides them, so all clients share one
  [limit](@/docs/limits.md). Seen from a container, a proxy on the same machine is not
  loopback: name its address with `--trusted-proxy`.
- Behind a proxy without TLS to the container, take `--insecure-plain-http-on-network` in place
  of the two options for TLS: a container has to listen on an address that is not loopback.
  Publish the port on this machine only then: `-p 127.0.0.1:8080:8443`.
- A named volume works too, without `--user`. The program then runs as the user 65532.
- The image has no shell. `docker exec` can run `scitt-server` and `scitt-health`, and nothing else.
- Kubernetes ignores the health check of an image. Give it `/usr/local/bin/scitt-health` as an
  `exec` probe.

## Check where the image came from

<!-- docs-test: skip it needs an account at GitHub -->
```sh
gh attestation verify oci://ghcr.io/normb/scitt-server:0.2.2 --repo NormB/scitt-server \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```

## If it does not work

`docker logs scitt-log` has the reason in its last line.

- `Permission denied` or `unable to open database file`: `data` belongs to another user. Give the
  same `--user` to `init` and to `serve`.
- `another process uses this directory`: a container on this log runs already. `docker ps` shows it.
- `port is already allocated`: another container or program has port 8443. Take another number on the
  left side of `-p`, and give `--url https://localhost:9443` to `init` too.
- Everything else: [when something goes wrong](@/docs/errors.md).

## Next

- [Look inside your first statement](@/docs/first-statement.md): what a receipt proves.
- [TLS](@/docs/tls.md): a certificate that every client trusts.
- [Let somebody else register](@/docs/policy.md).
