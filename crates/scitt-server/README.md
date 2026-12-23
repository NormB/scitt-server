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

Every exception is an option that says so:

| Option | What it lets in | Where it is seen |
|---|---|---|
| `serve --allow-classical-tls` | TLS clients without ML-KEM that have secp256r1 or secp384r1, and TLS 1.2 | A warning at each start, and the metrics |
| `init` and `policy next` with `--classical-issuer` | One issuer that cannot use ML-DSA yet | The signed policy in the log and each start name it. The metrics count classical entries and name no issuer; `verify` names each issuer that has some |
| `init --classical-checkpoint-key` | A signature with Ed25519 beside that of ML-DSA-44, for readers that know nothing else | A second private key, `checkpoint-key-ed25519.pem`, and a second line in `checkpoint-public-keys.txt` |

Whoever trusts the Ed25519 key trusts a classical signature; whoever wants
post-quantum checkpoints takes only the first line of
`checkpoint-public-keys.txt`. A log can also have an ES256 key for receipts, see
[Keys](#keys). The certificate of the service stays a classical
one, because no public authority issues ML-DSA certificates yet. Behind a proxy
it is the proxy that has to require ML-KEM: the service cannot see whether it
does.

## Try it

It needs Linux or another Unix, and a C compiler to build it. The command
`scitt-client`, from the same project, makes keys and statements.

```sh
cargo install --locked scitt-server@0.1.0-alpha.3 scitt-client@0.1.0-alpha.3

scitt-client keygen --out issuer.pem
scitt-server init --data ./log --url http://127.0.0.1:8080 \
  --issuer https://issuer.example issuer.pem.pub
scitt-server serve --data ./log

# In another terminal, for some file:
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:1 --out statement.cose README.md
scitt-client register --url http://127.0.0.1:8080 \
  --service-key log/receipt-public-key.pem --out receipt.cose statement.cose
```

[Getting started](https://scitt-server.com/docs/getting-started/) goes through this step by step.
A log made with 0.1.0-alpha.2 is refused: make a new one.

## What it does

| Part | What there is | Documentation |
|---|---|---|
| Interface | The resources of [draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11), and errors as problem details of [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html) | [HTTP interface](https://scitt-server.com/docs/http-api/) |
| Hashes only | A statement with content, or with a header that could hold some, is refused | [Policy and issuers](https://scitt-server.com/docs/policy/) |
| Policy | Who may register is an entry of the log. The operator signs each change with a key that the service does not have | [Policy and issuers](https://scitt-server.com/docs/policy/) |
| Keys | Which keys sign is an entry of the log too, and is changed in the same way | [Keys](#keys) |
| Log | One SQLite file. An answer with a receipt is sent only after the entry is on the disk | [Checkpoints and tiles](https://scitt-server.com/docs/checkpoints/) |
| Reading it | A signed checkpoint for each commit, the tree as tiles, and every statement, for everybody | [Checkpoints and tiles](https://scitt-server.com/docs/checkpoints/) |
| Old copies | Each start compares the log with an anchor file on another disk. If that knows a newer state, nothing is registered | [Backup](https://scitt-server.com/docs/backup/) |
| Network | TLS, with a renewal at a SIGHUP | [TLS](https://scitt-server.com/docs/tls/) |
| Operation | Backup while it runs, `verify` offline, numbers for Prometheus, a limit for free disk | [Monitoring](https://scitt-server.com/docs/monitoring/) |
| systemd | A hardened unit, tested | [Run it under systemd](https://scitt-server.com/docs/systemd/) |

[Commands and options](https://scitt-server.com/docs/server/) has every option, exit status and limit.

**An older copy must never go on as the log.** It would give places to other
statements, and contradict receipts that are out. Keep the anchor file on another
disk, and out of what you restore.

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

`/policy` and `/keys` answer with the signed statements in force. After a change
of keys, take new copies of the private keys: they are not in a backup.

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

The [specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md)
says what the finished service will do.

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

Minimum Rust version: 1.99. License: MIT or Apache-2.0, at your choice.
