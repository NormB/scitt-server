# scitt-server

> **Experimental. Do not rely on it.** Nobody independent has reviewed this
> program, its interface and the format of its log will change without a way to
> convert, and its users have to trust the operator.

A small transparency service for
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html). Issuers send it signed
statements about the hash of something. It checks them against its policy,
records them in a log that can only grow, and answers with a receipt that
anybody can check offline.

It is one program with one SQLite file.

## Try it

It needs Linux or another Unix, and a C compiler to build it. The command
`scitt-client`, from the same project, makes keys and statements.

```sh
cargo install --locked scitt-server@0.1.0-alpha.2 scitt-client@0.1.0-alpha.2

scitt-client keygen --algorithm es256 --out issuer.pem
scitt-server init --data ./log --url http://127.0.0.1:8080 \
  --issuer https://issuer.example issuer.pem.pub
scitt-server serve --data ./log

# In another terminal, for some file:
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:1 --out statement.cose README.md
scitt-client register --url http://127.0.0.1:8080 \
  --service-key log/receipt-public-key.pem --out receipt.cose statement.cose
```

`init` makes the directory with

| File | What it is |
|---|---|
| `log.sqlite` | The whole log |
| `receipt-key.pem` | The private key that signs receipts. `serve` refuses to start if others can read it |
| `receipt-public-key.pem` | Its public key, for everybody who checks receipts |
| `checkpoint-key.pem` | The private key that signs checkpoints, Ed25519. With `--algorithm ml-dsa-65` there is a second one, `checkpoint-key-ml-dsa-44.pem` |
| `checkpoint-public-keys.txt` | Their public keys, for everybody who follows the log |
| `operator-key.pem` | The private key that signed the policy. The service does not need it: move it to another machine |

and beside it `log.anchor`, the anchor file, which gets a line for each
checkpoint. It belongs on another disk: see [Backup](#backup).

`init` also prints the thumbprint of the receipt key. Give the public key or the
thumbprint to those who check receipts, by another way than this service. A key
that is fetched from the service that signs with it proves nothing by itself.

`--algorithm ml-dsa-65` makes a service whose receipts are meant to resist
quantum computers. Few verifiers know them yet.

`scitt-server verify --data ./log` checks the whole log without a network: every
statement, every signature, the policy's decision for each, the tree, and every
checkpoint. The service can run meanwhile. With `--checkpoint FILE` it also
checks that the log continues a checkpoint that you kept or that somebody else
gave you. That finds a second version of the log (exit code 4) and lost entries
(exit code 3).

## On a network

Without further options the service listens on this machine only. For others to
reach it, give it a certificate:

```sh
scitt-server serve --data ./log --listen 0.0.0.0:443 \
  --tls-cert fullchain.pem --tls-key tls-key.pem
```

It speaks TLS 1.3 and 1.2, with algorithms of NIST. A client that can gets the
key exchange X25519MLKEM768, which is meant to resist quantum computers. After a
SIGHUP the files are read again; wrong ones change nothing.

Or put a proxy with TLS in front of it. If the proxy is on another machine or in
another container, `--insecure-plain-http-on-network` allows it to listen on an
address that is not loopback. Everybody on the way can then read and change
everything.

## Backup

```sh
scitt-server backup --data ./log --out ./copy
scitt-server verify --data ./copy
```

The copy is the whole log as it was at one moment, and the service can run
meanwhile. The private keys are not in it: keep a copy of them elsewhere.

**An older copy must never go on as the log.** It would give places to other
statements, and contradict receipts that are out. So each start compares the log
with the anchor file, whose place `init --anchor FILE` chooses. If the file knows
a newer or another state, the service gives receipts and registers nothing, and
says why. Keep the anchor file on another disk, and out of what you restore.

**Two copies must never run at the same time** either. A copied directory names
the same anchor file, and one process has that file for itself: the second one
does not start. If somebody else changes the file, the service stops before it
writes anything more.

**What this does not find:** a copy of the log on another machine, or where the
first anchor file is gone, for example because it was moved, that runs with a
copy of the anchor file of its own (`--anchor`). Both then give the same places to different statements.
Only two checkpoints of the same size with different roots show it, and only a
witness, which this version does not have, could notice it by itself.

To move the anchor file, stop the service, move the file and name the new place
with `--anchor` at each start. If there is still a file at the first place, it is
compared too.

If the anchor file itself is lost, the service registers nothing either, because
nothing confirms that the log is the newest. If you are sure that it is, the
operator can say so: `scitt-server override`, with the same three steps as for a
policy, below. The log then has an entry about it. An anchor file that is there
and does not know the log is kept under another name. If it knows a newer state,
there is no override.

## Changing the policy

The policy is in the log, and so is each change of it. The operator signs a
change with a key that the service does not have:

```sh
# On the server. Without options it prints the policy in force, to be edited.
scitt-server policy next --data ./log \
  --issuer https://new.example new.pem.pub > policy.json
# Where the operator key is. It shows what it signs.
scitt-server policy sign --key operator-key.pem --out policy.cose policy.json
# On the server, with the service stopped.
scitt-server policy apply --data ./log policy.cose
```

The new policy decides from the next statement on. What is in the log stays
there, and `verify` judges each entry by the policy before it.

## What it does

- The resources of
  [draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11):
  `POST /entries`, `GET /entries/{id}`, `GET /.well-known/scitt-keys` and one
  key by its identifier. Errors are problem details of
  [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html).
- Hashes only: a statement with content, or with a header that could hold some,
  is refused.
- Only issuers that the policy names, each with its public keys. The policy is
  entry 0 of the log, signed by the operator. Entry 1 names the keys of the
  service.
- `GET /entries/{id}?alg=N` gives a receipt only if it has the COSE algorithm
  `N`. A service has one receipt key so far.
- An answer with a receipt is sent only after the entry is committed and synced
  to the disk. Statements that come at the same time share one commit. If a write
  fails, the service stops.
- The same statement twice gives the same entry.
- Each commit gives a signed checkpoint of the log, in the format of
  [C2SP](https://c2sp.org/tlog-checkpoint). `GET /tlog/1/checkpoint` has the
  newest, and `GET /tlog/1/checkpoint/{size}` the one of a size. A receipt is
  always for the size of a checkpoint, which proves the place that the receipt
  states.
- Everybody can read the whole log: the tree as
  [tiles](https://c2sp.org/tlog-tiles) under `/tlog/1/tile/`, the statements
  with their times 256 at a time under `/tlog/1/statements/`, and one statement
  at `/entries/{id}/statement`.
- With less than 256 MiB of free disk (`--min-free-disk`), or less than 1 MiB on
  the disk of the anchor file, it registers nothing and still gives receipts.
- `--metrics 127.0.0.1:9090` serves numbers for Prometheus: entries, commit
  times, refusals by reason, waiting requests, free disk. No issuer, subject or
  address is in them.
- Every start reads the whole log: each statement is compared with its
  identifier, and the tree is computed again and compared with the tiles and the
  newest checkpoint. The signatures of issuers are for `verify` to check.
- One process at a time can write to a log.

## What it does not do yet

- **No witnesses.** An operator can show different logs to different people.
  Two checkpoints that contradict each other prove it, but nobody compares them
  unless the users do.
- No way to repair a log from which entries are lost, and none to start a
  successor. It can only be read.
- **A changed time of registration is not found.** The time is in the signed
  receipt and in the database, but not in the tree. Whoever can write the
  database can change it, and new receipts then have the changed time.
- No rate limits, only limits on size, time, connections and waiting requests.
- No certificates of issuers (`x5chain`, `x5t`): such statements are refused.
- No way to change the keys of a log.

The [specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md)
says what the finished service will do.

## Cryptography

A build has one cryptographic library, for the signatures and for TLS:

- [AWS-LC](https://crates.io/crates/aws-lc-rs), with the default feature
  `aws-lc`, or
- the [OpenSSL](https://openssl-library.org/) of the system, 3.5 or later, with
  the feature `openssl`:

  ```sh
  cargo install --locked scitt-server@0.1.0-alpha.2 --no-default-features --features openssl
  ```

With both features or none the build stops. The connection to OpenSSL's TLS
algorithms is [rustls-openssl](https://crates.io/crates/rustls-openssl), which
has neither the key exchange SecP256r1MLKEM768 nor certificates with ML-DSA. Using a library that also
exists in a validated form does not make this program validated: it is not,
under FIPS 140-3 or anything else.

## As a library

The parts of the program can be used in another program, or in a test: see the
documentation on docs.rs.

## Standing

Independent open-source software, not a product of the IETF. Report a security
problem as
[SECURITY.md](https://github.com/NormB/scitt-server/blob/main/SECURITY.md) says.

Minimum Rust version: 1.99. License: MIT or Apache-2.0, at your choice.
