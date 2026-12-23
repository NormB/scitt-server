+++
title = "Run it in a container"
description = "The image for amd64 and arm64, with a volume for the log, TLS and a health check."
weight = 27

[extra]
group = "how-to"
+++

The image is `ghcr.io/normb/scitt-server`, for amd64 and arm64. It has the program, a health
check and the certificates of public authorities, and no shell. There is no tag `latest`:
choose a version.

## Make a log

You need `issuer.pem.pub` of an [issuer](@/docs/getting-started.md), and a directory `tls` with
`cert.pem` and `key.pem` from a public authority. To try it, `scitt-server cert create` makes
them.

<!-- docs-test: skip the workflow Programs of the project tests the image -->
```sh
IMAGE=ghcr.io/normb/scitt-server:0.2.0
mkdir data
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" \
  -v "$PWD/issuer.pem.pub:/issuer.pub:ro" "$IMAGE" \
  init --data log --url https://log.example.com --issuer https://issuer.example /issuer.pub
mv data/log/operator-key.pem .
```

Then take `operator-key.pem` off this machine.

## Run it

<!-- docs-test: skip the workflow Programs of the project tests the image -->
```sh
docker run -d --name scitt-log --restart on-failure:5 --stop-timeout 30 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" -v "$PWD/tls:/tls:ro" \
  -p 443:8443 "$IMAGE" \
  serve --data log --listen 0.0.0.0:8443 --tls-cert /tls/cert.pem --tls-key /tls/key.pem \
  --metrics 127.0.0.1:9090
```

The health check asks for the metrics, so the container is unhealthy without
`--metrics 127.0.0.1:9090`.

## What to know

- **The anchor file belongs on another disk.** Give it a volume of its own at
  `/var/lib/scitt-anchor`, and `init` the option
  `--anchor /var/lib/scitt-anchor/log.anchor`. [Backup](@/docs/backup.md) has the reason.
- **Never run two containers on one log.** The second one does not start.
- **`tls/key.pem` has to belong to the user of the container**, with the mode 0600. Without
  `--user` that is `chown 65532 tls/key.pem`.
- **The addresses of clients.** Rootless Docker hides them, so all clients share one
  [limit](@/docs/limits.md). Seen from a container, a proxy on the same machine is not
  loopback: name its address with `--trusted-proxy`.
- After a renewal of the certificate: `docker kill --signal HUP scitt-log`.
- Behind a proxy without TLS to the container, take `--insecure-plain-http-on-network` in place
  of the two options for TLS: a container has to listen on an address that is not loopback.
  Publish the port on this machine only then: `-p 127.0.0.1:8080:8443`.
- A named volume works too, without `--user`. The program then runs as the user 65532.
- Kubernetes ignores the health check of an image. Give it `/usr/local/bin/scitt-health` as an
  `exec` probe.

## Back it up

<!-- docs-test: skip it needs the image -->
```sh
docker exec scitt-log scitt-server backup --data log --out backup
```

Copy `data/backup` to another machine, and take a new directory each time. The private keys are
not in it: save `receipt-key*.pem` and `checkpoint-key*.pem` of `data/log` once, and after each
[change of the keys](@/docs/change-keys.md). [Backup](@/docs/backup.md) has the rest.

## Check where the image came from

<!-- docs-test: skip it needs the image -->
```sh
gh attestation verify oci://ghcr.io/normb/scitt-server:0.2.0 --repo NormB/scitt-server \
  --signer-workflow NormB/scitt-server/.github/workflows/release.yml
```
