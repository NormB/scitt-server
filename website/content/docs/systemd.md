+++
title = "Run it under systemd"
description = "A service that others can use: a user of its own, TLS on port 443, a start at boot and a backup every night."
weight = 26

[extra]
group = "how-to"
+++

This page makes a service that others can reach and that comes back after a restart of the
machine. Do [get started](@/docs/getting-started.md) first: there you see on your own machine what
each part does.

You need

- a Linux machine with systemd, and `sudo`,
- both programs in `/usr/local/bin`, where [install](@/docs/install.md#take-the-program) puts them,
- a host name for the service. The page uses `log.example.com`: **write your own in every
  command.** A second log needs a second name.

A test runs all commands of this page on Ubuntu, in this order.

## 1. A user and its directories

```sh
/usr/local/bin/scitt-server --version
```

```text
scitt-server 0.2.2
```

If you built it with cargo, copy it there first:
`sudo install ~/.cargo/bin/scitt-server /usr/local/bin/`.

```sh
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/scitt-server \
  --shell /usr/sbin/nologin scitt
sudo install -d -m 0700 -o scitt -g scitt /var/lib/scitt-server /srv/scitt-anchor
sudo install -d -m 0755 /etc/scitt-server
```

The commands print nothing.

| Directory | Holds |
|---|---|
| `/var/lib/scitt-server` | The log, and the keys that the service signs with |
| `/srv/scitt-anchor` | The [anchor file](@/docs/glossary.md#anchor-file), which shows after a restore whether the log is the newest. In real use this is a mount of **another disk** |
| `/etc/scitt-server` | The certificate and its key |

## 2. A certificate

To try it, make one yourself. [TLS](@/docs/tls.md#a-certificate-from-a-public-authority) says how
to get one that every client trusts, and you can change to it later:

```sh
scitt-server cert create --name log.example.com --dir ./tls >/dev/null
sudo install -m 0644 tls/cert.pem /etc/scitt-server/cert.pem
sudo install -m 0400 -o scitt -g scitt tls/key.pem /etc/scitt-server/tls-key.pem
```

## 3. The log

Make a key for the first [issuer](@/docs/glossary.md#issuer), then the log:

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

**The address after `--url` can never be changed.** It is in the answers of the service for ever.

Every command that works on the log runs as `scitt`, never as root: a file that root makes there is
one that the service cannot open.

Now take the [operator key](@/docs/glossary.md#operator-key) off this machine, because whoever has
it can change who may register. Here it goes to your own directory first. `service.pem` is the
public key for those who check receipts:

```sh
sudo install -m 0600 -o "$(id -un)" /var/lib/scitt-server/log/operator-key.pem operator-key.pem
sudo rm /var/lib/scitt-server/log/operator-key.pem
sudo install -m 0644 /var/lib/scitt-server/log/receipt-public-key.pem service.pem
```

## 4. The unit

Save this as `/etc/systemd/system/scitt-server.service`. The archive of each
[release](https://github.com/NormB/scitt-server/releases) has the same file in `systemd/`. If you
used other directories, change them in these lines:

| Line | What it says |
|---|---|
| `ExecStart` | The log, the address, and the two files for TLS |
| `ReadWritePaths` | The only directories that the service can write to |
| `RequiresMountsFor`, `After` | What has to be mounted before the start |

Everything else takes rights away from the service, and fits every machine:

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

## 5. Start it

```sh
sudo systemctl daemon-reload
sudo systemctl enable --quiet --now scitt-server
systemctl is-active scitt-server
```

```text
active
```

What it says is in the journal:

```sh
sudo journalctl -u scitt-server --no-pager -o cat | grep listening
```

```text
listening on 0.0.0.0:443, https
```

## 6. Register with it

If the name is not in the DNS yet, tell your machine where the service is:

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

Leave `--ca` out once you have a certificate of a public authority.

## Back it up every night

A service for the copy, and a timer that starts it. Save this as
`/etc/systemd/system/scitt-backup.service`:

<!-- docs-test: file /etc/systemd/system/scitt-backup.service -->
```ini
[Unit]
Description=Copy of the log of scitt-server

[Service]
Type=oneshot
User=scitt
UMask=0077
ExecStart=/bin/sh -c 'exec /usr/local/bin/scitt-server backup \
  --data /var/lib/scitt-server/log --out /var/lib/scitt-server/backup-$$(date +%%Y%%m%%d-%%H%%M%%S)'
```

And this as `/etc/systemd/system/scitt-backup.timer`:

<!-- docs-test: file /etc/systemd/system/scitt-backup.timer -->
```ini
[Unit]
Description=Copy of the log of scitt-server, every night

[Timer]
OnCalendar=*-*-* 02:30
Persistent=true

[Install]
WantedBy=timers.target
```

Start the timer, and make a first copy now:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --quiet --now scitt-backup.timer
sudo systemctl start scitt-backup.service
sudo sh -c 'ls -d /var/lib/scitt-server/backup-*'
```

```text
/var/lib/scitt-server/backup-<time>
```

Each copy is a whole log on the same disk. Move it to another machine and delete it here. The
private keys are not in it: [save them once](@/docs/backup.md#save-the-keys-once).

## Later

| Task | Command |
|---|---|
| See what it said last | `sudo journalctl -u scitt-server -n 20 --no-pager` |
| Check the whole log | `sudo -u scitt scitt-server verify --data /var/lib/scitt-server/log` |
| Use a new certificate | Install the two files as in step 2, then `sudo systemctl reload scitt-server` |
| Let another issuer in | [`policy next`](@/docs/policy.md#admit-a-new-issuer) as `scitt`, then stop the service, `policy apply` as `scitt`, and start it |
| Take a new version | Make a backup, install the new program in `/usr/local/bin`, `sudo systemctl restart scitt-server` |

```sh
sudo systemctl reload scitt-server
sudo systemctl restart scitt-server
systemctl is-active scitt-server
sudo -u scitt scitt-server verify --data /var/lib/scitt-server/log | head -n 1
```

```text
active
ok: https://log.example.com, 3 entries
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

## If it does not work

`systemctl is-active` prints `failed` or `activating`: the reason is the last line of
`sudo journalctl -u scitt-server -n 20 --no-pager`.

| Last line | What to do |
|---|---|
| `0.0.0.0:443: Address in use` | Another program has the port, often a web server. `sudo ss -ltnp` names it. Stop it, or put the service [behind it](@/docs/tls.md#behind-a-proxy) |
| `tls-key.pem: Permission denied` | The key does not belong to `scitt`: install it as in step 2 |
| `there is no log here` | `--data` in the unit is not the directory of `init` |
| `another process uses this directory` | A second service, or a command that still runs |
| `READ-ONLY: there is no anchor file at ...` | The service runs and registers nothing. The disk of `/srv/scitt-anchor` is not mounted: mount it, then `sudo systemctl restart scitt-server` |

[When something goes wrong](@/docs/errors.md) has the messages of the client.

After a failed write the service stops, because nobody knows then what is on the disk. systemd
starts it again, and each start checks the newest entries before it answers.

## Next

- [TLS](@/docs/tls.md): a certificate that every client trusts, and its renewal.
- [Watch the service](@/docs/monitoring.md): numbers for Prometheus are at `127.0.0.1:9090`.
- [Let somebody else register](@/docs/policy.md).
