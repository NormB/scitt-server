+++
title = "Run it under systemd"
description = "A user of its own, a hardened unit, TLS on port 443, and how to check that all of it holds."
weight = 26

[extra]
group = "how-to"
+++

This page sets up a service on a Linux host with systemd. A test runs it from top
to bottom on Ubuntu. It needs `sudo` and
[both programs](@/docs/install.md), and uses the name `log.example.com`: write
your own. Each independent log needs a host name of its own, because clients fetch the
keys at the root of the host.

## A user and its directories

```sh
sudo install -m 0755 "$(command -v scitt-server)" /usr/local/bin/scitt-server
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/scitt-server \
  --shell /usr/sbin/nologin scitt
sudo install -d -m 0700 -o scitt -g scitt /var/lib/scitt-server /srv/scitt-anchor
sudo install -d -m 0755 /etc/scitt-server
```

| Directory | Holds |
|---|---|
| `/var/lib/scitt-server` | The log and the keys that the service signs with |
| `/srv/scitt-anchor` | The [anchor file](@/docs/backup.md#the-anchor-file). In real use this is a mount of **another disk**, outside the backup of the first |
| `/etc/scitt-server` | The certificate and its key |

## A certificate

To try it, make one yourself. For a real service install the files of a public
authority in the same way:

```sh
scitt-server cert create --name log.example.com --dir ./tls >/dev/null
sudo install -m 0644 tls/cert.pem /etc/scitt-server/cert.pem
sudo install -m 0400 -o scitt -g scitt tls/key.pem /etc/scitt-server/tls-key.pem
```

## The log

Every command that works on the log runs as `scitt`, never as root: a file that
root makes there is one that the service cannot open.

```sh
scitt-client keygen --out issuer.pem >/dev/null
sudo install -m 0644 issuer.pem.pub /etc/scitt-server/issuer.pub
sudo -u scitt scitt-server init \
  --data /var/lib/scitt-server/log --anchor /srv/scitt-anchor/log.anchor \
  --url https://log.example.com \
  --issuer https://issuer.example /etc/scitt-server/issuer.pub
```

```text
log:         https://log.example.com
…
```

Take the operator key off this machine. Here it goes to your own directory first:

```sh
sudo install -m 0600 -o "$(id -un)" /var/lib/scitt-server/log/operator-key.pem operator-key.pem
sudo rm /var/lib/scitt-server/log/operator-key.pem
sudo install -m 0644 /var/lib/scitt-server/log/receipt-public-key.pem service.pem
```

## The unit

The archive of each [release](@/docs/install.md#take-the-program) has this unit as
`systemd/scitt-server.service`. Save it as `/etc/systemd/system/scitt-server.service`:

<!-- docs-test: file /etc/systemd/system/scitt-server.service -->
```ini
[Unit]
Description=scitt-server, a SCITT transparency service
Documentation=https://scitt-server.com/docs/
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/var/lib/scitt-server
# The disk of the anchor file is mounted first if it can be. Without it the service
# gives receipts and registers nothing.
After=srv-scitt\x2danchor.mount
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
# It has started when it answers. The first start after 0.1.0, from a backup or after
# `restore` checks the whole log before, however long that takes.
Type=notify
TimeoutStartSec=infinity
User=scitt
Group=scitt
ExecStart=/usr/local/bin/scitt-server serve --data /var/lib/scitt-server/log \
  --listen 0.0.0.0:443 --metrics 127.0.0.1:9090 \
  --tls-cert /etc/scitt-server/cert.pem --tls-key /etc/scitt-server/tls-key.pem
ExecReload=/bin/kill -HUP $MAINPID
# After a failed write the service stops, because nobody knows then what is on
# the disk.
Restart=on-failure
RestartSec=5
# Wrong options, lost entries, a fork: another start finds the same.
RestartPreventExitStatus=2 3 4

# What it may write, and nothing else.
ProtectSystem=strict
ReadWritePaths=/var/lib/scitt-server /srv/scitt-anchor
UMask=0077
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes

# Port 443, and no other privilege.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

KeyringMode=private
LimitCORE=0
LockPersonality=yes
MemoryDenyWriteExecute=yes
PrivateIPC=yes
ProcSubset=pid
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=invisible
RemoveIPC=yes
# AF_UNIX tells systemd that the service has started.
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
```

After a failed write the service stops, because nobody knows then what is on the
disk. `Restart=on-failure` starts it again, and each start checks the
newest entries before it answers.

## Start it

```sh
sudo systemctl daemon-reload
sudo systemctl enable --quiet --now scitt-server
sleep 2
systemctl is-active scitt-server
```

```text
active
```

What it said is in the journal:

```sh
sudo journalctl -u scitt-server --no-pager -o cat | grep listening
```

```text
listening on 0.0.0.0:443, https
```

## Check that it is confined

```sh
systemctl show scitt-server -p User -p NoNewPrivileges -p PrivateTmp -p ProtectSystem
```

```text
User=scitt
PrivateTmp=yes
ProtectSystem=strict
NoNewPrivileges=yes
```

systemd rates a unit from 0, confined, to 10, open. This fails if the rating is
over 2.5:

```sh
systemd-analyze security --no-pager --threshold=25 scitt-server | tail -n 1
```

```text
<arrow> Overall exposure level for scitt-server.service: <rating>
```

## Register with it

Without a name in the DNS, tell your machine where the service is:

```sh
echo "127.0.0.1 log.example.com" | sudo tee -a /etc/hosts
```

```text
127.0.0.1 log.example.com
```

```sh
echo "a file" > release.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:1 --out release.statement release.txt >/dev/null
scitt-client register --url https://log.example.com --ca tls/ca.pem \
  --service-key service.pem --out release.receipt release.statement | jq .result
```

```text
"ok"
```

`--ca` is for a certificate that you made yourself.

## Later

| Task | Command |
|---|---|
| Renew the certificate | Install the new files, then `sudo systemctl reload scitt-server` |
| Change the policy | [`policy next`](@/docs/policy.md), then `sudo systemctl stop scitt-server`, `policy apply` as `scitt`, and start |
| Back up | [`backup`](@/docs/backup.md) as `scitt`, to a directory that `scitt` can write |
| Check the log | `sudo -u scitt scitt-server verify --data /var/lib/scitt-server/log` |

```sh
sudo systemctl reload scitt-server
sudo systemctl restart scitt-server
sleep 2
systemctl is-active scitt-server
sudo -u scitt scitt-server verify --data /var/lib/scitt-server/log | head -n 1
```

```text
active
ok: https://log.example.com, 3 entries
```

If `/srv/scitt-anchor` is a mount that is missing at a start, the service finds
no anchor file. It then gives receipts, registers nothing and says so: mount the
disk and restart it.

## A witness

The archive has a unit for a [witness](@/docs/witness.md) too, `systemd/scitt-witness.service`.
It needs a user and a directory of its own, on another machine than the logs that it signs for:

<!-- docs-test: skip it belongs on another machine -->
```sh
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/scitt-witness \
  --shell /usr/sbin/nologin scitt-witness
sudo install -d -m 0700 -o scitt-witness -g scitt-witness /var/lib/scitt-witness
sudo install -d -m 0755 /etc/scitt-witness
sudo -u scitt-witness scitt-server witness init --data /var/lib/scitt-witness/state \
  --name witness.example/w1
```

`/etc/scitt-witness` gets the file `logs`, `cert.pem` and `tls-key.pem`.
