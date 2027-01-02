+++
title = "Run it under systemd"
description = "A service that others can use: a user of its own, TLS on port 443, a start at boot and a backup every night."
weight = 27

[extra]
group = "how-to"
+++

This page makes a service that others can reach and that comes back after a restart of the
machine. Do [get started](@/docs/getting-started.md) first: there you see on your own machine what
each part does.

You need

- a Linux machine with systemd, and `sudo`, `curl` and `jq`,
- both programs in `/usr/local/bin`, where [install](@/docs/install.md#take-the-program) puts them,
- a host name for the service. The page uses `log.example.com`: **write your own in every
  command.** A second log needs a second name.

**Make a new, empty directory and run every command of this page in it:**

<!-- docs-test: skip the test has an empty directory -->
```sh
mkdir ~/scitt-service && cd ~/scitt-service
```

Do not use that of "Get started". The files there have the same names, and its `tls/` has a certificate for
`localhost`, which no other machine accepts. The new directory will hold your keys, so keep it.

A test runs the commands of this page on Ubuntu, in this order.

## 1. A user and its directories

```sh
/usr/local/bin/scitt-server --version
```

```text
scitt-server 0.5.0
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
to get one that every client trusts, and you can change to it later. This one is good for 90 days:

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

Warnings can come before that, such as `ONE OPERATOR KEY`: keep a copy of that key, as below.

**The address after `--url` can never be changed.** It is in the answers of the service for ever.

Every command that works on the log runs as `scitt`, never as root: a file that root makes there is
one that the service cannot open.

Now take the [operator key](@/docs/glossary.md#operator-key) out of the log, because whoever has
it can change who may register. It goes to your own directory first. `service.pem` is the
public key for those who check receipts:

```sh
sudo install -m 0600 -o "$(id -un)" /var/lib/scitt-server/log/operator-key.pem operator-key.pem
sudo rm /var/lib/scitt-server/log/operator-key.pem
sudo install -m 0644 /var/lib/scitt-server/log/receipt-public-key.pem service.pem
```

Then copy `operator-key.pem` to another machine or to a USB stick, and delete it here. You need it
again when you let another issuer in.

## 4. The unit

Save this as `/etc/systemd/system/scitt-server.service`, for example with
`sudoedit /etc/systemd/system/scitt-server.service`. The archive that you
[downloaded](@/docs/install.md#take-the-program) has the same file. If you still have it, this is
enough: `sudo install -m 0644 scitt-server-0.5.0-*/systemd/scitt-server.service /etc/systemd/system/`.
If you used other directories, change them in these lines:

| Line | What it says |
|---|---|
| `ExecStart` | The log, the address, and the two files for TLS. If another program has port 443 of one address of this machine, name another address here, such as `127.0.0.1:443` to try it on this machine alone |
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
sudo systemctl enable --now scitt-server
systemctl is-active scitt-server
```

```text
active
```

The first time, a line with `Created symlink` comes before that. If you see `Job for scitt-server.service failed`, the
service did not start, often because a web server has port 443 already. [If it does not
work](#if-it-does-not-work) finds the reason.

What it says is in the journal:

```sh
sudo journalctl -u scitt-server --no-pager -o cat | grep listening | tail -n 1
```

```text
listening on 0.0.0.0:443, https
```

**`active` does not say that it takes statements.** This does:

```sh
curl -s http://127.0.0.1:9090/metrics | grep '^scitt_read_only'
```

```text
scitt_read_only{reason="disk"} 0
scitt_read_only{reason="anchor"} 0
scitt_read_only{reason="clock"} 0
```

Three times 0: it registers. After a 1 it gives receipts only, and the journal has a line with `READ-ONLY`
that says why.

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

## Let others use it

Open port 443 in the firewall of the machine, if it has one. This is for `ufw` on Ubuntu and Debian:

<!-- docs-test: skip it changes the firewall -->
```sh
sudo ufw allow 443/tcp
```

| Give them | Why |
|---|---|
| The address, here `https://log.example.com` | To register, and to fetch receipts |
| `service.pem` | To check the receipts |
| `tls/ca.pem` | For `--ca`, as long as you made the certificate yourself |

They send you their public key, and you [let them in](@/docs/policy.md#admit-a-new-issuer).
**Give nobody** `operator-key.pem`, `issuer.pem` or `tls/key.pem`.

## Save the keys once

Without its keys the log cannot go on, and no backup of the log has them. This puts them into one file
that only you can read:

```sh
(umask 077
sudo sh -c 'cd /var/lib/scitt-server/log && tar -cf - *.pem checkpoint-public-keys.txt' > key-backup.tar)
```

Keep `key-backup.tar` where you keep passwords, not on this machine. The operator key is not in it: you
took that away in step 3. Make it again after each
[change of the keys](@/docs/change-keys.md).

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
ExecStart=/usr/local/bin/scitt-server backup \
  --data /var/lib/scitt-server/log --out /var/lib/scitt-server/backups --keep 7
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
sudo sh -c 'ls -d /var/lib/scitt-server/backups/log-*'
```

```text
/var/lib/scitt-server/backups/log-<time>
```

Each copy is a whole log. [Seven of them](@/docs/backup.md#keep-the-last-copies) stay on this disk, and the
disk needs room for one more. If the disk breaks, all are gone. So copy them to another machine too:

<!-- docs-test: skip it needs a second machine -->
```sh
sudo sh -c 'cd /var/lib/scitt-server && tar -cf - backups' | ssh backup.example 'cat > scitt-backup.tar'
ssh backup.example 'tar -tf scitt-backup.tar' | head
```

## Put a backup back

Do this once now, and you know that it works. It stops the service, moves the log away, and puts the
newest copy and the keys in its place:

```sh
sudo systemctl stop scitt-server
sudo mv /var/lib/scitt-server/log /var/lib/scitt-server/broken
sudo sh -c 'cp -a "$(ls -d /var/lib/scitt-server/backups/log-* | tail -n 1)" /var/lib/scitt-server/log'
sudo tar -C /var/lib/scitt-server/log -xpf key-backup.tar
sudo chown -R scitt:scitt /var/lib/scitt-server/log
sudo systemctl start scitt-server
curl -s http://127.0.0.1:9090/metrics | grep '^scitt_read_only'
```

```text
scitt_read_only{reason="disk"} 0
scitt_read_only{reason="anchor"} 0
scitt_read_only{reason="clock"} 0
```

A 1 for `anchor` means that something was registered after the backup:
[the backup is too old](@/docs/backup.md#if-the-backup-is-too-old). If all is well, delete the old log:
`sudo rm -r /var/lib/scitt-server/broken`.

A copy that comes back from another machine is put in the same place. `chown` is there for it: its files
belong to whoever brought them, and the service cannot open those.

## Later

| Task | Command |
|---|---|
| See whether it registers | `curl -s http://127.0.0.1:9090/metrics \| grep '^scitt_read_only'`: 0 means yes |
| See what it said last | `sudo journalctl -u scitt-server -n 20 --no-pager` |
| Check the whole log | `sudo -u scitt scitt-server verify --data /var/lib/scitt-server/log` |
| Use a new certificate | Install the two files as in step 2, then `sudo systemctl reload scitt-server` |
| Let another issuer in | `policy next` as `scitt` prints the new policy, and you sign it with the operator key. Then stop the service, put it into the log with `policy apply` as `scitt`, and start it. [Admit a new issuer](@/docs/policy.md#admit-a-new-issuer) has the commands |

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

## Take a new version

GitHub tells you of a new one if you choose Watch, Custom, Releases at the
[repository](https://github.com/NormB/scitt-server). Read [upgrade](@/docs/upgrade.md) and
[download it](@/docs/install.md#take-the-program). Then make a backup, install the program and start it:

<!-- docs-test: skip there is no newer version in the test -->
```sh
sudo systemctl start scitt-backup.service
sudo install scitt-server-0.5.0-*/scitt-server /usr/local/bin/
sudo systemctl restart scitt-server
```

To go back, install the older program in the same way. If it says that the log has a newer format,
[put the backup back](#put-a-backup-back) too.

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

## Remove all of it

**This deletes the log and its keys for ever.** Receipts that are out can still be checked, and nobody can
fetch one again.

```sh
sudo systemctl disable --quiet --now scitt-backup.timer scitt-server
sudo rm /etc/systemd/system/scitt-server.service /etc/systemd/system/scitt-backup.service \
  /etc/systemd/system/scitt-backup.timer
sudo systemctl daemon-reload
sudo userdel scitt
sudo rm -r /var/lib/scitt-server /srv/scitt-anchor /etc/scitt-server
sudo sed -i '/ log\.example\.com$/d' /etc/hosts
```

[Install](@/docs/install.md) says how to remove the programs.

## If it does not work

`systemctl is-active` prints `failed` or `activating`, or nothing is registered. The last lines of the
journal are from systemd. This finds the reason:

<!-- docs-test: skip there is no fault in the test -->
```sh
sudo journalctl -u scitt-server -o cat --no-pager | grep -E '^(scitt-server|READ-ONLY):' | tail -n 1
```

**After five failed starts in five minutes systemd refuses more,** also when the cause is gone. The journal
then says `Start request repeated too quickly`. Once you have removed the cause:

<!-- docs-test: skip there is no fault in the test -->
```sh
sudo systemctl reset-failed scitt-server
sudo systemctl start scitt-server
```

| The reason | What to do |
|---|---|
| `0.0.0.0:443: Address in use` | Another program has the port, often a web server. `sudo ss -ltnp` names it. Stop it, or put the service [behind it](@/docs/tls.md#behind-a-proxy) |
| `tls-key.pem: Permission denied` | The key does not belong to `scitt`: install it as in step 2 |
| `there is no log here` | `--data` in the unit is not the directory of `init` |
| `Permission denied ... belongs to`, about the log | The files do not belong to `scitt`, for example after a restore: `sudo chown -R scitt:scitt /var/lib/scitt-server/log` |
| `another process uses this directory` | A second service, or a command that still runs |
| `READ-ONLY: there is no anchor file at ...` | The service runs and registers nothing. The disk of `/srv/scitt-anchor` is not mounted: mount it, then `sudo systemctl restart scitt-server` |
| `READ-ONLY: ... entries are lost` | The service runs with an older copy and registers nothing: [the backup is too old](@/docs/backup.md#if-the-backup-is-too-old) |
| `READ-ONLY: the disk of ...` | The disk is almost full. Make room, and the service goes on by itself |
| `READ-ONLY: the clock of this machine ...` | The clock is far ahead, or the service was off for long: [the clock](@/docs/monitoring.md#the-clock) |

What a command of this page can say:

| Message | What to do |
|---|---|
| `certificate not valid for name`, from the client | The service has the certificate of another name, most likely that of "Get started". Do step 2 again in a new directory, then `sudo systemctl reload scitt-server` |
| `the anchor file exists already`, from `init` | A log was made here before. If it is not in use, [remove all of it](#remove-all-of-it) and begin again |
| `cannot stat '.../operator-key.pem'` | You did this step already: the key is in your directory |

[When something goes wrong](@/docs/errors.md) has the messages of the client.

After a failed write the service stops, because nobody knows then what is on the disk. systemd
starts it again, and each start checks the newest entries before it answers.

## Next

- [TLS](@/docs/tls.md): a certificate that every client trusts, and its renewal.
- [Watch the service](@/docs/monitoring.md): numbers for Prometheus are at `127.0.0.1:9090`.
- [Let somebody else register](@/docs/policy.md).
