# scitt-server

A tamper-evident log for signed statements, with receipts anyone can check offline.

scitt-server is a transparency service for
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html). Issuers send it signed
statements about the hash of something. It checks them against its policy,
records them, and answers with a receipt. Tamper-evident means that a change or a
removal shows to whoever kept a receipt or a checkpoint. A receipt proves that the
log recorded the statement, not that the statement is true, and its time is the
word of the operator.

It needs no other service: no database server and no queue. [How much it
handles](#how-much-it-handles) has numbers.

**Post-quantum by default.** Algorithms that are meant to resist quantum computers
are required:

| Where | Default |
|---|---|
| Connections | TLS 1.3 with ML-KEM only |
| Receipts | ML-DSA-65, or ML-DSA-87 with `init --algorithm ml-dsa-87` |
| Checkpoints | ML-DSA-44 |
| Issuers | ML-DSA only, unless the signed policy admits a classical algorithm for an issuer |

ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) protects traffic
that is recorded today. ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
protects signatures for the years a log lives. The price: larger statements, and
peers that do not know the algorithms yet.
[Post-quantum](https://scitt-server.com/docs/post-quantum/) says how to serve older
peers.

Every exception but one is an option that says so:

| Option | What it lets in | Where it is seen |
|---|---|---|
| `serve --plain-http`, `witness serve --plain-http` | Requests without TLS on a loopback address, for a proxy on the same machine | A warning at each start |
| `serve --insecure-plain-http-on-network`, and the same for `witness serve` | Requests without TLS on any address | A warning at each start |
| `serve --allow-classical-tls` | TLS clients without ML-KEM that have secp256r1 or secp384r1, and TLS 1.2 | A warning at each start, and the metrics |
| `init` and `policy next` with `--classical-issuer` or `--classical-issuer-root` | One issuer that cannot use ML-DSA yet | The signed policy in the log and each start name it. The metrics count classical entries and name no issuer; `verify` names each issuer that has some |
| `init --classical-checkpoint-key` | A signature with Ed25519 beside that of ML-DSA-44, for readers that know nothing else | A second private key, `checkpoint-key-ed25519.pem`, and a second line in `checkpoint-public-keys.txt` |
| `serve`, `apply` and `override next` with `--allow-classical-tls-to-witnesses` | Witnesses of the log without ML-KEM | A warning at each start |
| The same with `--allow-http-to-witnesses` | Witnesses of the log on the same machine, without TLS | A warning at each start |
| `init` and `policy next` with `--witnesses`, if the quorum needs witnesses with Ed25519 keys | A quorum that is not post-quantum | `policy sign` and each start say so |
| `witness init --classical-witness-key` | A second signature of the witness with Ed25519 | A warning at each start, and a second line in `witness-public-keys.txt` |
| `witness serve --allow-classical-tls-to-logs` | Logs without ML-KEM, when the witness asks them for their checkpoints | A warning at each start |
| `witness serve --allow-http-to-logs` | Logs with an `http` URL on a loopback address | A warning at each start |
| `follow`, `restore` and `verify --from` with `--allow-http-to-log` | A log with an `http` URL on a loopback address | A warning at each call |

The one without an option: the file of logs of a [witness](#witness) can have a log
with an Ed25519 key alone. The witness signs for it, and each start warns and names it.

The option for an Ed25519 checkpoint key is there because the
[witness network](https://witness-network.org/participate) asked logs for a key of
that type on 22 December 2026. Whoever trusts that key trusts a classical signature;
whoever wants post-quantum checkpoints takes only the first line of
`checkpoint-public-keys.txt`. A log can also have an ES256 key for receipts, see
[Keys](#keys). As far as we know no public authority issues certificates with ML-DSA,
so a public service has a classical one; see [Certificates](#certificates). Behind a
proxy it is the proxy that has to require ML-KEM: the service cannot see whether it
does.
[Decision D24](https://github.com/NormB/scitt-server/blob/main/docs/decisions.md#d24-certificates-with-ml-dsa-in-tls)
lists everything that stays classical, and why.

**Plain HTTP is off by default, on this machine too:** while the server is down,
any local program can take its port and answer in its place. A container network
or an SSH tunnel can also make another machine look like this one. Behind a proxy
with TLS on the same machine, `--plain-http` allows it on a loopback address.
The numbers of `--metrics` are the exception: they are plain HTTP on an address of
their own, loopback only, with no statement and no key in them.

## Try it

It needs Linux or another Unix, and a C compiler to build it. The command
`scitt-client`, from the same project, makes keys and statements.

```sh
cargo install --locked --git https://github.com/NormB/scitt-server scitt-server scitt-client

scitt-server try ./first-log
```

That makes a log for you alone, runs it on this machine, and says what to type next. Its
name begins with `urn:scitt-server:try:`, so each of its receipts says that it proves nothing
to others. It never becomes a real one: remove the directory when you are done. Started again
after weeks, it goes on: it takes the clock for right, and makes new certificates each time.

The same by hand, with each step on its own:

```sh
scitt-client keygen --out issuer.pem
scitt-server cert create --name localhost --dir ./tls
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub
scitt-server serve --data ./log \
  --tls-cert ./tls/ml-dsa-cert.pem --tls-key ./tls/ml-dsa-key.pem \
  --tls-cert ./tls/cert.pem --tls-key ./tls/key.pem

# In another terminal, for some file:
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:1 --out statement.cose README.md
scitt-client register --url https://localhost:8443 --ca ./tls/ca.pem \
  --service-key log/receipt-public-key.pem --out receipt.cose statement.cose
```

`cert create` is for a first try and for a private network. A public service needs a
certificate of a public authority. [Certificates](#certificates) says what is in the
files, and how to renew them.

This is the version of this repository. [Getting started](https://scitt-server.com/docs/getting-started/)
goes through the published one step by step.
[Versions](#versions) says which logs open with it.

## Certificates

`cert create` writes two certificates, and `ca.pem` for the clients:

| Files | Algorithm | For |
|---|---|---|
| `ml-dsa-cert.pem`, `ml-dsa-key.pem` | ML-DSA-65 (FIPS 204), post-quantum | Clients that can check it: those of this project, and OpenSSL 3.5 or later |
| `cert.pem`, `key.pem` | ECDSA with P-256, classical | All other clients |

Only a client that has `ca.pem` trusts them. The keys that signed them are not kept, so
nobody can sign another one, not even with `key.pem` and `ml-dsa-key.pem`.
`--algorithm ml-dsa-65` or `--algorithm es256` makes one of the two.

`serve` and `witness serve` take `--tls-cert` and `--tls-key` once or twice. With two,
one is for ML-DSA and one is classical, in any order. A client that offers ML-DSA gets
that one, and any other the classical one, whatever they trust. With one certificate a client that cannot
check it is refused, and the service says why. Each start names the certificates and
their kind. ML-DSA in TLS has no RFC yet: the
numbers are those of
[draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/).

One pair of files can also have both, as `cert create` of
[sipnab](https://github.com/NormB/sipnab) and
[vcon-server](https://github.com/NormB/vcon-server) writes them: each certificate
followed by those that vouch for it, and both keys in the other file. If the file of
certificates has one without a key, or that of keys one without a certificate, the start
says so with `CERTIFICATE WITHOUT A KEY` or `KEY WITHOUT A CERTIFICATE`, and goes on
without it. The first certificate needs its key.

**To add a certificate with ML-DSA to a running service**, take these steps in this
order. Every client that offers ML-DSA gets the new certificate at once, for example
`scitt-client` from 0.2.0 on or `curl` with OpenSSL 3.5. If it does not trust the
authority of that one, it cannot connect any more.

1. Give each client the new authority: add its `ca.pem` to the file of `--ca`. A client
   that uses the authorities of its system needs the new one there, or in `--ca`
   together with the old one.
2. Then add the second `--tls-cert` and `--tls-key`, and start the service again.
3. Look at `scitt_tls_handshakes_total{result="ended-by-client-unknown-ca"}`: it counts
   the clients that did not trust what they got.

Each start and each SIGHUP warn with `TWO AUTHORITIES` if the two certificates are from
different ones.

**A `ca.pem` with both authorities trusts the classical one too.** Somebody who can
break ECDSA can then still take the place of the service. Only a client that demands
ML-DSA keeps that person out:

| Who connects | Option |
|---|---|
| `scitt-client`, `scitt-conformance` | `--require-post-quantum-certificate` |
| `follow`, `restore`, `verify --from` | `--require-post-quantum-certificate-of-log` |
| `witness serve`, to its logs | `--require-post-quantum-certificate-of-logs` |
| `serve`, `apply`, `override next`, to the witnesses | `--require-post-quantum-certificate-of-witnesses` |

With it every signature of the certificates and of the connection has to be one with
ML-DSA, and nothing is sent to a server that has none. It is off by default: as far as
we know, no public authority issues such certificates.

The certificates are good for 90 days, or what `--days` says. The service warns from 14
days before the end, at each start, at each SIGHUP and once a day.
`scitt_tls_certificate_end_timestamp_seconds` in the metrics is the end of each, and
`scitt_tls_certificate_chosen_total` says how often each was chosen. To renew:

1. `scitt-server cert create --name localhost --dir ./tls-new`
2. Add the new `ca.pem` to the file of `--ca` of each client:
   `cat ./tls-new/ca.pem >> ./tls/ca.pem`
3. Put the new files in place, and let the service read them with a SIGHUP:
   `cp ./tls-new/*cert.pem ./tls-new/*key.pem ./tls/`

If one of the files is wrong at the SIGHUP, both old certificates stay.

## Without a compiler

From 0.2.0 on, each [release on GitHub](https://github.com/NormB/scitt-server/releases)
has the program for Linux on x86_64 and aarch64, and there is a container image for
both. The program is static: it needs no library of the system, and so runs on any
distribution.

**The archive** also has systemd units, the licenses of everything in the program, and
beside it a list of its crates (SBOM, CycloneDX):

```sh
gh release download scitt-server-v0.5.0 --repo NormB/scitt-server
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf "scitt-server-0.5.0-$(uname -m)-unknown-linux-musl.tar.gz"
sudo install "scitt-server-0.5.0-$(uname -m)-unknown-linux-musl/scitt-server" /usr/local/bin/
```

[Checking a release](https://github.com/NormB/scitt-server/blob/main/RELEASING.md#checking-a-release)
shows which commit and which workflow the files and the image came from.

**The container image** has the program, its health check and the certificates of public
authorities, but no shell. It runs as the user 65532, or as the one that you name. The
directory `tls` has the certificate of the service and its key:

```sh
IMAGE=ghcr.io/normb/scitt-server:0.5.0
mkdir data
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" \
  -v "$PWD/issuer.pem.pub:/issuer.pub:ro" "$IMAGE" \
  init --data log --url https://log.example.com --issuer https://issuer.example /issuer.pub
mv data/log/operator-key.pem .   # and then off this machine

docker run -d --name scitt-log --restart on-failure:5 --stop-timeout 30 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" -v "$PWD/data:/var/lib/scitt-server" -v "$PWD/tls:/tls:ro" \
  -p 443:8443 "$IMAGE" \
  serve --data log --listen 0.0.0.0:8443 --tls-cert /tls/cert.pem --tls-key /tls/key.pem \
  --metrics 127.0.0.1:9090
```

- After a renewal of the certificate: `docker kill --signal HUP scitt-log`.
- Plain HTTP, behind a proxy with TLS or to try it on one machine, needs
  `--insecure-plain-http-on-network` in the place of the two options for TLS, because a
  container has to listen on an address that is not loopback. Publish the port on this
  machine only then: `-p 127.0.0.1:8080:8443`.
- The [limits](#limits-for-clients) for one address need the address of the client. Seen
  from a container, a proxy on the same machine is not loopback: name its address with
  `--trusted-proxy`. Rootless Docker hides the addresses, so all clients share one limit.
- The private key of the certificate has to belong to the user of the container, with the
  mode 0600: without `--user` that is `chown 65532 tls/key.pem`.
- The health check asks for the metrics, so the container is unhealthy without
  `--metrics 127.0.0.1:9090`. Only the same network namespace can read them. Kubernetes
  ignores the health check of an image: give it `/usr/local/bin/scitt-health` as an `exec`
  probe.
- The log is in the volume `/var/lib/scitt-server`. A named volume works too, without
  `--user`. Give the anchor file a volume on another disk, at `/var/lib/scitt-anchor`, and
  `init` the option `--anchor /var/lib/scitt-anchor/log.anchor`.
- Without a volume, the log and its keys are gone with the container.
- There is no tag `latest`: choose a version.

What to back up, to another machine:

| What | How |
|---|---|
| The log | `docker exec scitt-log scitt-server backup --data log --out backups --keep 7`, then copy `data/backups`. It checks the new copy and keeps the last 7 |
| The private keys of the service | Once, and after each change of the keys: `receipt-key*.pem` and `checkpoint-key*.pem` in `data/log`. They are not in the copy that `backup` makes |
| `operator-key.pem` | Once, when `init` has made it |
| The directory `tls` | After each renewal, if you cannot get a new certificate |

Not the anchor file: it shows that a restored log is an older one. Never the state of a
[witness](#witness).

**systemd.** The units
[scitt-server.service](https://github.com/NormB/scitt-server/blob/main/packaging/systemd/scitt-server.service)
and
[scitt-witness.service](https://github.com/NormB/scitt-server/blob/main/packaging/systemd/scitt-witness.service)
let the program write to its own directories only, and open port 443. systemd takes a log
for started when it answers. [A start](#how-much-it-handles) reads the newest entries, and
the first one after 0.1.0, `restore` or `backup` reads all. If the disk of the anchor
file is not mounted, the service gives receipts and registers nothing. The user, the
directories and the certificate that the first one needs are in
[Run it under systemd](https://scitt-server.com/docs/systemd/). For a witness:

```sh
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/scitt-witness \
  --shell /usr/sbin/nologin scitt-witness
sudo install -d -m 0700 -o scitt-witness -g scitt-witness /var/lib/scitt-witness
sudo install -d -m 0755 /etc/scitt-witness   # for logs, cert.pem and tls-key.pem
sudo -u scitt-witness scitt-server witness init --data /var/lib/scitt-witness/state \
  --name witness.example/w1
```

## What it does

| Part | What there is | Documentation |
|---|---|---|
| Interface | The resources of [RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html), and errors as problem details of [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html) | [HTTP interface](https://scitt-server.com/docs/http-api/), and for programs [OpenAPI](https://github.com/NormB/scitt-server/blob/main/contract/openapi.json) |
| Hashes only | A statement with content, or with a header that could hold some, is refused | [Policy and issuers](https://scitt-server.com/docs/policy/) |
| Policy | Who may register is an entry of the log. The operator signs each change with a key that the service does not have | [Policy and issuers](https://scitt-server.com/docs/policy/) |
| Issuers by certificate | The policy can name a root in place of a key | [Certificates of issuers](#certificates-of-issuers) |
| Keys | Which keys sign is an entry of the log too, and is changed in the same way | [Keys](#keys) |
| Log | One writer, and any number of readers beside it. An answer with a receipt is sent only after the entry is on the disk | [Checkpoints and tiles](https://scitt-server.com/docs/checkpoints/) |
| Reading it | A signed checkpoint for each commit, the tree as tiles, and every statement, for everybody | [Checkpoints and tiles](https://scitt-server.com/docs/checkpoints/) |
| Old copies | Each start compares the log with an anchor file on another disk. If that knows a newer state, nothing is registered | [Backup](https://scitt-server.com/docs/backup/) |
| Copies | Others keep a checked copy, see what is logged in their name, and can give lost entries back | [Copies of a log](#copies-of-a-log) |
| Witnesses | Others sign the checkpoints. A reader who checks the signatures of witnesses of his choice can then see that they all saw the same log | [Witnesses of the log](#witnesses-of-the-log) |
| Network | TLS, with a renewal at a SIGHUP | [TLS](https://scitt-server.com/docs/tls/) |
| Witness | Signs the checkpoints of the logs of other operators | [Witness](#witness) |
| Operation | Backup while it runs, `verify` offline or from public data, numbers for Prometheus, a limit for free disk | [Monitoring](https://scitt-server.com/docs/monitoring/) |
| systemd | A hardened unit, tested | [Run it under systemd](https://scitt-server.com/docs/systemd/) |

[Commands and options](https://scitt-server.com/docs/server/) has every option, exit status and limit.

**An older copy must never go on as the log.** It would give places to other
statements, and contradict receipts that are out. Keep the anchor file on another
disk, and out of what you restore.

**Old checkpoints.** Each commit stores a checkpoint of about 3.4 KB, signed with
ML-DSA-44. This version keeps all of them. A later one may delete those that are older
than 30 days and have no cosignature of a witness. Receipts stay good, and the root of
every size can still be computed from the tiles. What is lost is the operator's signature
under that root: whoever may need it one day, to show what the operator signed, has to
keep a copy of the checkpoint.

## How much it handles

Measured on 14 ARM processors at 2.6 GHz with other work on them, with ML-DSA-65
signatures and TLS 1.3 with hybrid keys:

| What | Result |
|---|---|
| Clients that register at the same time | 4,000, and none was refused |
| Registrations in a second, 1,000 clients | 4,256 to 6,362 |
| Receipts read in a second, from a log of one million entries, over HTTP | 6,304 |
| Statements read in a second, from the same log, over HTTP | 35,293 |
| A start with ten million entries, 42 GB | Under 1 second; 5 seconds when nothing of the log is in memory |

[Capacity](https://github.com/NormB/scitt-server/blob/main/docs/capacity.md) has all
measurements, the machine, the commands and what limits each number.

| Option of `serve` | Default | Meaning |
|---|---|---|
| `--max-connections` | 4096 | Connections at a time; more clients wait. The service raises its own limit of open files for them, as far as the system lets it, and says so if that is too low |
| `--max-waiting` | 4096 | Requests that use the log or wait for it. One more gets 503. Registrations have three quarters of these places at most |
| `--check-all` | Off | Compare every entry before the service starts |
| `--confirm-clock` | Off | Take the clock of this machine for right, after you have looked at it |
| `--allow-wrong-times` | Off | Register although the newest entry is more than an hour ahead of the clock. New entries get its wrong time |

**The clock.** The time of an entry never goes back, so one entry with a year that is too
late would give every later one that year too. While the clock is more than 31 days ahead
of the last good time that the log knows, nothing is registered: a new statement gets 503,
and receipts are given as before. The journal has a line with `READ-ONLY` and both times.
If the clock is wrong, put it right, and the service goes on by itself. If it is right,
because the service was switched off for that long, start it once with `--confirm-clock`,
and leave that out afterwards: with it, every start takes the clock for right. If the clock
was more than 31 days behind for a time, the right one needs `--confirm-clock` too.
A log that is quiet while the service runs needs nothing: the file `clock` in its directory
says each hour that the clock was good. The first start after an update from 0.4.0 or older
has no such file. It takes the clock for right once, up to the end of 2036, and says with
`CLOCK TAKEN` which time that is. Look whether it is right. A log whose private key for
checkpoints is not here in the usual form, and a backup, do not say which version kept
them: after 31 quiet days they need `--confirm-clock` at that start. An error of less than 31 days
is not found, nor are several such steps one after the other, so use a time service.

If the newest entry is more than an hour ahead of the clock, nothing is registered either:
the clock is wrong now, or it was when that entry was made. If it is wrong now, put it right,
and the service goes on by itself. If the entry is wrong, no command takes it out. Make a new
log, or start this one each time with `--allow-wrong-times`: every new entry then gets that
time until the clock has passed it, and certificates are checked against it. `policy apply`,
`keys apply` and `override apply` have the option too. Receipts are given in every case.
A clock that was two days ahead while entries were made costs two days without new ones after
it is put right. With the option the file `clock` alone says which times are good. If it is
missing, the first time up to the end of 2036 is taken, and `CLOCK TAKEN` says which.

**A start** compares the newest 65,536 entries, so it takes about as long for a log of any
size. It says how many older entries are left. Those are compared while the service runs:

- The metric `scitt_unchecked_entries` counts down to 0, and
  `scitt_last_complete_check_timestamp_seconds` is the time when everything was compared last. After
  a restart the check goes on where it was. It warns if it has no end after a week or
  three starts.
- If an entry is wrong, the service stops and writes why into `damage.txt` in the directory
  of the log. Then each start compares everything first, until the log is right again.
- No receipt is ever signed over a wrong entry: each proof is checked against the
  published root before.
- The first start after 0.1.0, after `restore` or from a copy that `backup` made compares
  everything before it answers. So does a start after somebody else changed the database.
  0.1.0 did that at each start: it took 8 to 14 seconds for one million entries, and 21
  minutes for ten million that were not all in memory.
- **To move a log,** stop the service and move the whole directory. Move the anchor file
  too, and name its new place with `--anchor` at each start. Do not change the database:
  the service sees that, and does not start if the path of the anchor file, the address of
  the service, the time of the newest entry or the list of restored checkpoints is another
  one. The error says what to do. No command can give a log another address yet.

**Limits today**

- A policy has at most 4 MiB, which is about 1,500 issuers with ML-DSA-65 keys.
- One process serves one log. Start one for each log, behind a proxy that knows the hosts.
- `backup` copies the whole log each time, and with `--keep` it reads all of the copy to
  check it. The disk needs room for one copy more than you keep.

## Keys

A new receipt key takes the place of the old one in five steps. `<thumbprint>` is
that of the old key, which `serve` prints when it starts.

```sh
scitt-server keys make --out log/receipt-key-2.pem
scitt-server keys next --data log --add log/receipt-key-2.pem.pub \
  --retire <thumbprint> > keys.json

# Where the operator key is, without the log and without a network:
scitt-server keys sign --key operator-key.pem --out keys.cose keys.json

# With the service stopped. It signs with the new key from its next start on:
scitt-server keys apply --data log keys.cose
```

Then start the service, and delete the old private key.

- **Receipts.** `GET /entries/{id}` gives a receipt under the new key for older
  entries too, with the same place, time and subject. Receipts under a retired
  key stay good, and its public key is served for ever.
- **A stolen key.** `--withdraw <thumbprint> <seconds since 1970> <reason>` takes
  the place of `--retire`. Each start names the key and the reason. SCRAPI's key
  set has no field for this, so clients have to read `/keys`.
- **Clients that do not know ML-DSA.** `init --classical-receipt-key`, or later
  `keys make --algorithm es256` and `keys next --classical-receipt-key`, adds an
  ES256 key. It signs for `GET /entries/{id}?alg=-7` only: an answer without
  `alg` is always a receipt with ML-DSA. Whoever trusts this key trusts a
  classical signature.
- **Private keys** are found in the directory of the log, in files with names from
  `receipt-key` or `checkpoint-key` to `.pem`. `keys apply` and each start refuse
  to go on if one of an active key is missing, or if others can use one of the
  files.
- **The ML-DSA-44 key for checkpoints never changes**, because others know the log
  by it. An Ed25519 one beside it can be added and dropped with
  `--classical-checkpoint-key` and `--no-classical-checkpoint-key`. Whoever knows
  the log by the Ed25519 key alone, such as a witness, then sees another log. The
  dropped key signs one last checkpoint, that of the change, if its private key
  is still there: delete that only after `keys apply`.
- **Operators.** `init --operator-key` takes the public key of one more operator.
  Any one of them can sign the next policy and the next keys. With a single key
  nobody can change them any more if it is lost.
- **The public keys of the operators** are in `operator-public-key.pem`, which `init`
  writes and each start brings up to date. Give it to those who check receipts:
  `scitt-client verify --operator-key` then checks who signed the statement about the
  keys. `scitt-server policy operator-keys --data log` prints the same. If you take an
  operator out of the policy who had signed the keys in force, sign them again: `keys
  next` without an option prints them.
- **An operator key in a KMS, an HSM or a smart card.** `policy sign`, `keys sign`
  and `override sign` take `--signer-command PROGRAM --public-key PEM` in place of
  `--key`. [Signers](https://github.com/NormB/scitt-server/tree/main/docs/signers)
  has the interface, examples, and how such a key becomes the only one. The keys for
  receipts and checkpoints stay in files.

`/policy` and `/keys` answer with the signed statements in force. After a change
of keys, take new copies of the private keys: they are not in a backup.

## Certificates of issuers

The policy can name a certificate instead of each key: a root, or an issuing one
below it. Whoever has a certificate under it with the name of the issuer can then
register, and can renew the key without a change of the policy.

```sh
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer-root https://issuer.example root.pem

# Or in a log that is there. Then sign and apply it like every policy:
scitt-server policy next --data ./log \
  --issuer-root https://issuer.example root.pem > policy.json
```

The statement carries the certificates (`x5chain`), the issuer's first. What has to
hold, at the time of registration:

| Rule | If not |
|---|---|
| The certificates lead to the one in the policy, in order, and there is no other one with them. Each issuing one may issue certificates, and its path length is kept | `chain` |
| Each is signed with ML-DSA-65 or ML-DSA-87 (FIPS 204) | `chain` |
| Key usage, if there is one, allows signatures. Extended key usage, if there is one, has code signing | `chain` |
| No critical extension is unknown, and no issuing certificate has name constraints: they are not evaluated for `iss` | `chain` |
| All are valid now, also the one in the policy | `certificate-time` |
| The issuer's certificate has `iss` as a URI among its alternative names | `certificate-name` |

- **Every authority under a listed certificate can name any issuer of the rows that
  share it.** To keep issuers apart, name a different issuing certificate for each.
- `--classical-issuer-root` takes a root with ECDSA, Ed25519 or RSA, and lets the
  issuer sign with these. The policy in the log says so, and each such entry is marked.
- Two members of the issuer's row in the JSON of the policy have no option:
  `"purposes": ["1.3.6.1.5.5.7.3.36"]` asks for another extended key usage than code
  signing, and `"name_in_certificate": false` does not compare the name. **Everybody
  with a certificate under that root can then speak as this issuer.**
- In the JSON, `trusted_certificates` has each certificate once, in base64. A row names
  it in `roots` by its SHA-256, so many issuers can share one root.
- A statement stays registered when its certificates expire. `verify` checks them with
  the time of the entry.
- A statement has at most 4 certificates. They are public for ever, with the names in
  them.
- Revocation is not checked.

## Subjects of an issuer

An issuer may use every subject, unless the policy says how its subjects have to
begin. `init` and `policy next` take that by the name of the issuer:

```sh
scitt-server policy next --data ./log \
  --subject-prefix https://issuer.example urn:example: > policy.json
```

Then sign and apply it like every policy. Another subject of this issuer is refused
with status 400 and `subject`. The option can be there several times, and one of the
starts is enough. `policy next` adds to those that are there: to take one away, edit
`sub_prefixes` in the JSON. End a start with a separator, because `urn:example` also
lets `urn:example2:x` in.

## Removal

Nothing can be removed from a log in this version. If a law or a court could one day ask
for the removal of a statement, make the log with `init --allow-removal`. The first policy
then announces it to everybody who registers something, and the proofs of all entries
would stay good, because the tree has only hashes.

- The option only keeps the way open. The command that removes a statement does not exist
  yet.
- **A log made without it can never remove a statement**, with any later version: a policy
  that turns `removal` on later is refused, by the service and by `verify`.
- A later policy can turn it off, and that is for good.

## Limits for clients

`serve` limits what one client can take from the others. Each start prints the limits, and
the metrics show them.

| Option | Default | What counts |
|---|---|---|
| `--requests-per-minute` | 12000 | Every request from one IPv4 address, or from one IPv6 /64 |
| `--entries-per-minute` | 6000 | New entries of one issuer. A forged statement does not count, nor does one that is in the log already |
| `--connections-per-address` | A quarter of all | Connections that one address has open. One more is closed without an answer |

Over a rate the answer is 429, and `Retry-After` says how many seconds to wait. After a
minute of silence a client can use the whole number at once.

One address also has at most a quarter of the memory for answers over 64 KiB, such as
those with 256 statements: 128 MiB of 512. One answer more is 503 with `Retry-After`. This
has no option. A copy of a log asks for 8 such answers at once, which are 96 MiB if each
statement has the 48 KiB that `init` allows, so it does not reach this.

**A large service** sets its own numbers, or `none` for no limit. One network or one issuer
can have another number than the others:

```sh
scitt-server serve --data ./log \
  --requests-per-minute 60000 --requests-per-minute 192.0.2.0/24=none \
  --entries-per-minute https://ci.example=none --connections-per-address none \
  --tls-cert ./tls/cert.pem --tls-key ./tls/key.pem
```

The number for a network is for each address in it. Why the defaults are what they are:

- A registration or a receipt takes about 0.5 ms of a processor core, measured with
  ML-DSA-65 on arm64 at 2.6 GHz. An address that uses its whole rate keeps a tenth of one
  core busy.
- An entry takes 4 to 5 KB on the disk, for ever. An issuer that uses its whole rate adds
  about 40 GB a day.

**Behind a proxy**, give the address of the proxy, as the service sees it, or the network
of a pool of proxies, such as `198.51.100.0/28`:

```sh
scitt-server serve --data ./log --plain-http --trusted-proxy 127.0.0.1
```

A request from it then counts for the last address in `X-Forwarded-For`. The proxy has
to add the address of its client there itself. In nginx:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
```

Name only a network in which no client is: a client there could give any other address
as its own. The connections of the proxies are not limited by address. Without the
option, nothing from this machine is limited by address, because one client of the proxy
could then shut out all others. Clients of a proxy on another machine all share one
limit. The start warns if no proxy is named. The header is ignored if it comes from
anybody else.

What addresses asked for is in a table of 2 MiB, however many addresses there are, and a
restart forgets it. A flood from many addresses is not stopped: that needs help from the
network. An IPv6 /48 or /56 counts as many addresses, because it can be many households.
IPv4 clients that come through NAT64 count as one: give `64:ff9b::/64` a number of its
own. In the metrics, `scitt_rate_limited_total` counts refusals by address and by
issuer, `scitt_connections_refused_total` counts connections,
`scitt_long_answers_refused_total` counts long answers, and
`scitt_rate_forgotten_addresses_total` grows if there are too many addresses to limit
each.

## Copies of a log

Whoever has a copy of a log can check each decision of its operator. All data is public:
these commands need no private key and no account.

```sh
# The operator gives you checkpoint-public-keys.txt another way than through the service.
scitt-server follow --from https://log.example --data ./copy \
  --checkpoint-key checkpoint-public-keys.txt \
  --watch-issuer https://issuer.example --watch-subject 'urn:example:*'
```

`follow` brings the copy to the newest checkpoint and ends. Run it again with a timer: it
asks only for what is new. If it is killed, the next run goes on where it was. For each new
entry that you watch it prints one line of JSON:

```json
{"entry":"cd3c...","issuer":"https://issuer.example","number":812,"subject":"urn:example:7","time":1798000000}
```

| Exit status of `follow` | What it means |
|---|---|
| 0 | All is well |
| 1 | An entry breaks the policy, the data does not fit the checkpoint, or the log cannot be read |
| 3 | The log shows an older state than the copy has: it lost entries, or something on the way keeps old answers |
| 4 | `FORK`: the log signed two different trees. The copy keeps both checkpoints as evidence, and does not go on |
| 5 | There are entries that you watch |

- **An issuer** sees at once what somebody logs in its name with a stolen key.
- **`search`** looks in the copy without a network: `scitt-server search --data ./copy
  --issuer NAME`, `--subject TEXT` (with `*` at its end for all that begin so), `--file FILE`
  or `--digest sha-256:HEX` for what is about a file, `--entry ID`.
  It says how new the copy is. What came later is not in the answer. An issuer together with
  a beginning of a subject looks at each entry of that issuer: that takes a while if there are
  many.
- **`export`** writes a log or a copy as files: `scitt-server export --data ./log --out
  ./export`. The paths are those of the service, so any web server that serves the
  directory serves the log. A second run writes only what is new, and one that was cut off
  goes on where it was. If the policy of the log names witnesses, the export ends with the
  newest checkpoint that enough of them have signed, as the service shows it: newer entries
  are not in it yet, and before the first such checkpoint there is nothing to export. An
  export of a copy ends with the newest checkpoint of the copy. The last file in `statements/` and `checkpoint` change with the log:
  tell caches not to keep them.
- **`verify --from`** checks a whole log without keeping it, from the address of a service,
  an export or a copy. It also says of what time the newest checkpoint is, and whether the
  witnesses of the policy signed it. For more than a million entries it needs 40 bytes of
  disk for each, in the directory of `TMPDIR` or in `/var/tmp`.
- **Without `--checkpoint-key`** the key comes from the log itself. That shows only that the
  log agrees with itself, and the commands say so.
- **The time of an entry is what the operator says.** It is not in the tree. A time that
  goes back, or that is after the checkpoint, is found. The certificates of an issuer
  have to be good at that time. That they have expired since changes nothing.

### Get lost entries back

A log that lost entries refuses to write. If somebody has a copy or an export of it, stop
the service and give the entries back:

```sh
scitt-server restore --data ./log --from ./copy
```

- Each entry is checked, and the end must be a checkpoint that the log signed. `restore`
  signs nothing.
- **It does not let the log go on.** The next start compares it with the anchor file and
  the witnesses, as always. If they know more entries, `restore` ends with status 3, keeps
  what it found, and another copy can have the rest.
- All of it is one step: while it runs, the disk needs room for the new entries twice.
- If the anchor file is lost too, nothing shows that the copy had everything. Ask
  the witnesses, the followers and the users for their newest checkpoint, and give them to
  `restore` with `--checkpoint`. Only then sign an `override`.
- If the policy needs a quorum and the restored checkpoint does not have it yet, the log shows
  no checkpoint at `/tlog/1/checkpoint` until enough witnesses have signed.
- If only the keys are left, `restore --url https://log.example` makes the database again.
  A file `log.sqlite-wal` that is left can have entries of its own: keep it elsewhere first.

## Witnesses of the log

Without witnesses an operator can show different logs to different people. A witness
signs a checkpoint only if it extends the last one that it signed for this log. Name
them in the policy, in the format of [tlog-policy](https://c2sp.org/tlog-policy):

```sh
# witnesses.txt: name, key line and URL of each, and how many have to sign.
#   witness w1 witness.example/w1+13b30043+Bi... https://witness.example
#   witness w2 other.example/w+86fa1b2c+Bk...    https://other.example
#   witness w3 third.example+5520ad91+BqT...     https://third.example
#   group enough 2 w1 w2 w3
#   quorum enough
scitt-server init ... --witnesses witnesses.txt                          # a new log
scitt-server policy next --data log --witnesses witnesses.txt > policy.json  # a log that runs
```

The second one is then signed and applied like every policy. Give each witness the
first line of `checkpoint-public-keys.txt` and the URL of the log, as `log` line of
its file.

While `serve` runs, it sends the newest checkpoint to each witness that has a URL,
checks the signature that comes back, and stores it.

- **Nobody waits for a witness**, unless the policy [says so](#receipts-that-wait-for-witnesses).
  `POST /entries` answers with a receipt at once.
  Later `GET /entries/{id}` gives a receipt for the newest checkpoint that enough
  witnesses have signed.
- `/tlog/1/checkpoint` is the newest checkpoint with enough signatures, and 404 before
  there is one. `/tlog/1/checkpoint/newest` is the newest of all, with the signatures
  so far.
- `/entries/{id}/tlog-proof` is a file that shows, without a network, that the statement
  is in the log at that checkpoint. `scitt-client fetch-proof` gets and checks it. The
  status is 204 with `Retry-After` until the witnesses have signed, and 404 if there is
  no such entry.
- **At a start the witnesses are asked first what they know of the log**, for ten
  seconds at most. Nothing is registered before. A witness that does not answer in that
  time is reported, and asked again.
- **If a witness shows a checkpoint that this log signed and does not have, the log is
  read-only at once.** It is an older copy, or there are two versions of the log. No
  option lets it go on. If the ML-DSA-44 key signed that checkpoint, the anchor file gets
  a line about it, so that each later start is read-only too.
- If the anchor file is lost, the log goes on with a new one if enough witnesses for the
  quorum show that its newest checkpoint is the last that they signed. With `quorum none`
  every witness with a URL has to show that. Until then the log gives receipts and
  registers nothing, and it names the witnesses that are missing. If this is certainly the
  newest state, an operator can sign an `override`.
- Nothing else that a witness answers stops the log. It is reported and tried again.
- `serve` waits up to 10 seconds at its end for work on the disk that still runs. What
  takes longer is cut off as by a kill: nothing that was acknowledged is lost.

| Option | What it does |
|---|---|
| `--witness-ca` | Trusts only the authorities in this PEM file, and not those of the system |
| `--witness-monitoring URL MONITORING_URL` | Asks for the checkpoints that a witness signed at another address than in the policy |
| `--allow-classical-tls-to-witnesses` | Connects without ML-KEM too |
| `--require-post-quantum-certificate-of-witnesses` | Connects only to witnesses that have a [certificate](#certificates) with ML-DSA |
| `--allow-http-to-witnesses` | Connects without TLS too, to witnesses with an `http` URL and a loopback address |
| `serve --witness-interval` | The shortest time between two checkpoints to a witness: 10 seconds |
| `serve --quorum-warning` | When a missing quorum is a warning: after 600 seconds |

The metrics have the size and the time of the last signature of each witness
(`scitt_cosignature_size`, `scitt_cosignature_timestamp_seconds`), its failures
(`scitt_cosignature_failures_total`), and `scitt_quorum_size` and
`scitt_quorum_missing_seconds` for all together.

**What it is worth.** With k of n witnesses needed, 2k - n dishonest ones are enough to
hide a second log: one with 2 of 3, two with 3 of 4, and none at all with half or fewer.
A witness that you run yourself adds nothing, and one that is named twice counts twice:
`policy sign` warns about that. A witness does not check the entries, the policy or the
times. A receipt does not say who has signed: a reader has to check the signatures under
the checkpoints, and to choose which witnesses to believe, because a dishonest log would
name those that suit it.

### Receipts that wait for witnesses

By default a receipt can come before any witness has signed. If the log is then lost and
an older copy goes on, somebody holds a receipt of a state that no witness ever saw. The
policy can exclude that:

```sh
scitt-server init ... --witnesses witnesses.txt --receipt-after-quorum true
scitt-server policy next --data log --receipt-after-quorum true > policy.json
```

The service then gives no receipt before enough witnesses have signed a checkpoint with
the entry. `POST /entries` registers the statement and answers 202 with its `Location`,
and `GET` there answers 204 until the receipt is ready. `Retry-After` says when to ask
again. `scitt-client register` does that by itself, for at most 60 seconds (`--timeout`).
Then it ends with status 6 and the location, for `--resume`.

What it costs:

- **Time.** Checkpoints go out every 10 seconds (`--witness-interval`), so on a busy log a
  receipt takes about that long, and one more request for each statement.
- **Without a quorum no new statement gets a receipt.** Statements are registered all the
  same, and older receipts are still given. Set an alarm on
  `scitt_receipts_waiting_seconds`, the age of the oldest entry that waits: over 60
  seconds something is wrong. Choose a quorum that one lost witness does not break, such
  as 2 of 3.

`scitt_receipts_waiting` is the number of entries that wait. Any number can: they take no
memory and no connections, and one checkpoint serves all of them. A restart changes
nothing. The same statement again is the same entry.

**A new policy takes no receipt back.** If it names other witnesses, only the entries that
the old ones had not covered wait for the new ones. If it lets receipts wait for the first
time, entries from before it do not wait. So a wrong URL in a new policy stops new
receipts only. Until the new witnesses have signed, a receipt can then rest on a
checkpoint that only the earlier ones signed, or none if it is from before the rule.
`/tlog/1/checkpoint` shows the new ones only. Who checks signatures needs the keys of the
earlier ones too, or a fresh receipt later.

What the earlier witnesses covered is in the record that the service keeps of its own
log. If that is missing, for example after `restore`, those entries wait for the next
quorum too.

A program that uses the library without `serve` calls `Service::send_checkpoint` to get
the signatures.

What it does not do: tiles, statements and `/tlog/1/checkpoint/newest` show new entries
before any witness has signed. The service keeps this rule, and a receipt alone does
not prove that it did: whoever holds the receipt key can sign without it.

## Witness

`scitt-server witness` signs the checkpoints of the logs of other operators, by
[tlog-witness](https://c2sp.org/tlog-witness@v1.1.0). It signs one only if that
extends the last one that it signed for the same log. So a log cannot get its
signature on two versions of itself.

```sh
scitt-server witness init --data ./witness --name witness.example/w1

# One line for each log: its key line, which its operator gives you, and its URL.
echo "log $(head -n 1 checkpoint-public-keys.txt) https://log.example/tlog/1" > logs
scitt-server witness serve --data ./witness --logs logs \
  --tls-cert ./tls/cert.pem --tls-key ./tls/key.pem
```

Give `witness/witness-public-keys.txt` to the logs. A log sends its checkpoints to
`POST /add-checkpoint`. Everybody can read the last one signed at
`/<SHA-256 of the name of the log>/checkpoint`. The options for TLS, the address and
the metrics are those of `serve`. The key is one for ML-DSA-44.

One address can have a quarter of all connections, so that nobody can keep the other logs
away alone. `--connections-per-address` and `--trusted-proxy` work as for
[`serve`](#limits-for-clients). A witness has no limit of requests for each address.

**What it is worth**

- A witness that the operator of the log runs adds nothing.
- If two operators witness each other, each log has a quorum of 1 of 1. The other
  operator alone can then help to hide a second log.
- A witness does not judge what is in a log. It does not even see it.

**Never start a witness from a backup or an older copy of its directory.** It has
forgotten what it signed since, and could sign a second version of a log. Make a new
witness instead, with another name.

- At each start the witness asks every log that has a URL for its checkpoint. If that
  carries a newer signature of the witness than the state has, nothing is signed for
  this log any more. This finds only what the log shows: one that wants to hide a
  second version shows nothing. If a log shows its checkpoint without any signature of
  the witness, although it has signed for it, the start warns, and the log is signed for
  all the same.
- **A log that does not answer gets no signature until it does.** The witness reports it
  on standard error and in the metrics, and asks again, first after a second and later
  about once a minute. For a log without a URL each start says that it is not asked, and
  its checkpoints are signed.

**The clock.** Each signature has a time, which never goes back. Checkpoints of a log
are refused with 503 while the clock is behind the last signature for it, or more than
366 days after it. If a log was silent for that long and the clock is right, start once
with `--confirm-clock`. If the clock was wrong and a time that is too late was signed,
wait until it has passed, or make a new witness with another name. Do not edit the
state.

**Evidence.** If a log shows two versions of itself, the witness keeps the first two
checkpoints that prove it for good. `scitt-server witness evidence --data ./witness`
prints them. It also prints the last 16 checkpoints of each log that came with a wrong
proof. These prove nothing: anybody can send a good checkpoint so.

If the state cannot be stored, or if somebody else has changed it, the witness gives no
signature and stops. If it cannot
be read, or if a stored checkpoint does not verify with the keys in the file of logs,
the start is refused. A log that is taken out of the file and put back keeps its state.

## What it does not do yet

- A log from which entries are lost for good can only be read: there is no way yet to
  start a successor.
- **A changed time of registration is not found.** The time is in the signed
  receipt and in the database, but not in the tree. Whoever can write the
  database can change it, and new receipts then have the changed time.
- No statement can be [removed](#removal).
- Whether the certificate of an issuer was revoked is not checked: nobody could
  repeat that decision later. Take the root or the issuer out of the policy.

The [specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md)
says what the finished service will do.

## Versions

- **A log made with 0.1.0 opens in every later version 0.x, or that version has a command
  that converts it.** The same is true for its key files, its anchor file and the state of
  a witness. An older program can refuse a log to which a newer one has written.
- **0.2.0 changes the format of the database.** The first `serve` that finds the log
  confirmed, or the first command that changes it, converts a log of 0.1.0 at once and says
  so. **0.1.0 cannot open it after that.** To keep a way back, run `scitt-server backup`
  before, and never let a backup go on once the log has new entries. Commands that only
  read, such as `verify`, take both formats and change nothing.
- The entry of a statement is the SHA-256 of its bytes with an empty unprotected header.
  How others read RFC 9942 here is still open; a log made with 0.1.0 keeps this rule for
  good. Its signed policy names the rule, as `entry_rule`, and `receipt_profile`.
- How a log is stored is not a promise. This version has it in one SQLite file.
- The library, the options and the exit statuses follow Cargo's rules for 0.x: a change
  that breaks a caller needs the next 0.x version. Text for people can change.

### Before you upgrade to 0.4

Nothing changes for a log. The [copy of a log](#copies-of-a-log) that `follow` keeps gets
another format, so that `search` can find a file: the first `follow` of 0.4 converts it, and
says so once. **0.3.0 cannot read the copy after that.** `search`, `export` and `verify --from`
take both formats and change nothing.

A copy can always be made again: `follow` into another directory reads the log from its
first entry. The checkpoints that a copy has kept are its memory of what the log showed, so
keep the old directory if you want to be able to prove a fork.

### Logs made before 0.1.0

A log made with 0.1.0-alpha.3 opens as it is. Once its keys or its policy were changed,
0.1.0-alpha.3 refuses it. There is one exception: that version took any text for `runs_until` in a
policy, and this one refuses the log if it is not a date such as `2030-12-31`. `init` and
`policy next` never wrote one. A log made with 0.1.0-alpha.2 or before is refused.

No independent audit of the program has been made.

## Cryptography

A build has one cryptographic library, for the signatures and for TLS:
[AWS-LC](https://crates.io/crates/aws-lc-rs) with the default feature `aws-lc`, or
the [OpenSSL](https://openssl-library.org/) of the system, 3.5 or later, with the
feature `openssl` and the default features off. With both or none the build stops.
With OpenSSL, X25519MLKEM768 is the only key exchange with ML-KEM.
[Cryptography](https://scitt-server.com/docs/cryptography/) has the standards and the differences. Using a
library that also exists in a validated form does not make this program validated:
it is not, under FIPS 140-3 or anything else.

## As a library

The parts of the program can be used in another program, or in a test: see the
documentation on docs.rs.

## Standing

Independent open-source software, not a product of the IETF. Report a security
problem as
[SECURITY.md](https://github.com/NormB/scitt-server/blob/main/SECURITY.md) says.

[AI_POLICY.md](https://github.com/NormB/scitt-server/blob/main/AI_POLICY.md) says how
AI coding agents take part in the work.

Minimum Rust version: 1.99. License: MIT or Apache-2.0, at your choice.
