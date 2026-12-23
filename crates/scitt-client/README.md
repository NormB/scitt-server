# scitt-client

A command, and a small library, for users of a
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html) transparency service. It
signs a statement about a file, registers the statement, and checks the
receipt that comes back. The file itself never leaves the machine: only its
digest is in the statement.

> **Experimental.** Options, output and files can change with every version,
> and nobody outside the project has reviewed it. Do not trust anything of
> value to it.

**Post-quantum first.** Algorithms that are meant to resist quantum computers are
there today, and required by default from 0.1.0-alpha.3:

| Where | Today, 0.1.0-alpha.2 | From 0.1.0-alpha.3 |
|---|---|---|
| Keys that `keygen` makes | ML-DSA-65 or ES256, as you say | ML-DSA-65, if you say nothing |
| Connections | X25519MLKEM768 first; a classical exchange with a service that does not have it | TLS 1.3 with ML-KEM only, unless you allow less |
| Receipts | Any algorithm of the service | ML-DSA, unless you allow less |

ML-KEM (FIPS 203) protects traffic that is recorded today, and ML-DSA (FIPS 204)
signatures for years. Many services do not know ML-DSA yet.
[Post-quantum](https://scitt-server.com/docs/post-quantum/) has more.

```sh
cargo install --locked scitt-client@0.1.0-alpha.2
```

The command is for Unix. Building it needs a C compiler, for the cryptographic
library.

## An example

It needs a service and a file, here `release.tar.gz`.

```sh
SERVICE=https://log.example

# Once: a key pair of yours, and the public key of the service.
scitt-client keygen --algorithm ml-dsa-65 --out issuer.pem
scitt-client fetch-keys --url "$SERVICE" --out service.pem

# For each file.
scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject urn:example:release:2.1 --out release.statement release.tar.gz
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out release.receipt release.statement

# Anybody, at any time, without a network.
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --file release.tar.gz --receipt release.receipt --service-key service.pem
```

**`fetch-keys` proves nothing**, and it says so: whoever could forge a receipt
could also have sent the key. Compare the thumbprint that it prints with the
one that the operator of the service gave you another way. After that,
`service.pem` is your fixed point, and `register` saves no receipt that this
key did not sign.

The last command says what is proven and what is not:

```json
{
  "proven": ["issuer-signature", "file", "registered"],
  "not_proven": [
    "issuer-identity", "truth", "service-identity", "time", "position", "one-log", "newest"
  ]
}
```

This is shortened: each word comes with a sentence, and the output also has
the issuer, the subject, the digest and what the receipt says.

## Commands

| Command | What it does |
|---|---|
| `keygen` | Makes a key pair for ML-DSA-65, which is post-quantum, or ES256. The private key is in a file with the mode 0600, not encrypted |
| `sign` | Writes a statement: issuer, subject, time and the digest of the file |
| `fetch-keys` | Fetches the public keys of a service, unchecked |
| `register` | Sends a statement, waits for the receipt, checks it against the key you give, and only then saves it. `--resume` goes on after a wait that was too long |
| `verify` | Checks the issuer's signature, and the file and the receipt if they are given. It needs no network |
| `inspect` | Shows what is in a statement, a receipt or a public key, and checks nothing |

`scitt-client <command> --help` has the options. No command writes over a file.
One that is interrupted can leave an empty file behind.

**The issuer and the subject are public for ever**, once they are registered,
and so is the digest. A digest of something that can be guessed, such as a
name or a number, tells it to whoever tries. Sign a file that also holds 128
random bits then.

## Output and exit status

Every command prints one JSON object on standard output, with `result`: `ok`
or `error`. An error also has `error`, a word, and `message`, a sentence that
goes to standard error too. Characters outside ASCII are written as `\uXXXX`.
No private key is ever printed. A wrong command line gives a text and no JSON.

| Status | Meaning |
|---|---|
| 0 | Done. For `register` and `verify`: everything that was asked for is proven |
| 1 | A file could not be read or written, or is there already |
| 2 | The command line is wrong |
| 3 | An input is malformed or breaks a rule |
| 4 | A check failed: signature, receipt or file |
| 5 | The service refused the statement |
| 6 | The service accepted the statement, and no receipt came in time. `location` is for `--resume` |
| 7 | Not registered: no connection, or the service is too busy |
| 8 | Unknown whether it is registered: the answer was lost |
| 9 | The service does not keep to the protocol |
| 10 | No receipt under the algorithm of `--algorithm`. This says nothing about whether the statement is registered |

A service can have several keys, for example one of ES256 and one of ML-DSA-65.
`--resume <location> --algorithm ml-dsa-65` then fetches the second receipt. The
file of `--service-key` needs both keys; `fetch-keys` writes all of them.

After 8, a service that names its entries by the hash of the statement, as
scitt-server does, can be asked with `--resume /entries/<entry>`. The word
`entry` in the output is that hash.

## On the network

- `https` with TLS 1.2 or 1.3 and algorithms of NIST; the one other, X25519, is
  used only together with ML-KEM. That key exchange, X25519MLKEM768, comes
  first and is meant to resist quantum computers. `http` is for a service on
  the same machine, at an address such as `http://127.0.0.1:8080`.
- The certificate of the service is checked against the authorities of the
  system, or against those in the file of `--ca` only.
- No redirect is followed. An answer is read up to 65,537 bytes, and all
  requests together take 60 seconds at most, or what `--timeout` says.
- One request at a time; at most 4 that send the statement and 16 that ask for
  the receipt.

## Not in this version

Certificates in statements, proxies (the variables such as `HTTPS_PROXY` are
ignored), access tokens, checkpoints and witnesses, receipts inside a
statement, encrypted private keys, keys in hardware, and the older protocol of
scitt-ccf-ledger. The library [`scitt`](https://crates.io/crates/scitt) has
some of these.

## The library

`Client` sends the requests that `scitt::client` asks for, and gives back a
receipt only after it was checked. It blocks the calling thread.

```toml
[dependencies]
scitt-client = { version = "=0.1.0-alpha.2", default-features = false, features = ["aws-lc"] }
```

Without the default feature `cli` the command and its dependencies are left
out.

HTTP comes from [ureq](https://crates.io/crates/ureq): it is small and
blocking, has regular releases and the licenses MIT and Apache-2.0, and takes
the TLS algorithms and authorities that it is given. Of the others,
`reqwest` and `hyper` need an asynchronous runtime, `minreq` is smaller and
does not let its caller choose those two, and `attohttpc` is under the
MPL-2.0. TLS comes from [rustls](https://crates.io/crates/rustls).

## Cryptography

A build has one cryptographic library, for the signatures and for TLS:

- [AWS-LC](https://crates.io/crates/aws-lc-rs), with the default feature
  `aws-lc`, or
- the [OpenSSL](https://openssl-library.org/) of the system, 3.5 or later, with
  the feature `openssl`:

  ```sh
  cargo install --locked scitt-client@0.1.0-alpha.2 \
    --no-default-features --features cli,openssl
  ```

With both features or none the build stops. The connection to OpenSSL's TLS
algorithms is [rustls-openssl](https://crates.io/crates/rustls-openssl). Using
a library that also exists in a validated form does not make this program
validated: it is not, under FIPS 140-3 or anything else.

## Standing

Independent open-source software, not a product of the IETF. The rules that it
follows are in the
[specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md),
section 7.

Minimum Rust version: 1.85. License: MIT or Apache-2.0, at your choice.
