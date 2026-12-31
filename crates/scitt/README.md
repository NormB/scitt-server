# scitt

A library for [SCITT](https://www.rfc-editor.org/rfc/rfc9943.html): records of
signed statements in a log that can only grow. It opens no socket and no file
and needs no asynchronous runtime.

It reads and writes **post-quantum** signatures, ML-DSA
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), for statements, receipts and
checkpoints, beside the classical ones that others use.
[Post-quantum](https://scitt-server.com/docs/post-quantum/) says what that protects.

| Module | What it does |
|---|---|
| `statement` | Writes, reads and checks signed statements and hash envelopes ([RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html)), and computes their log entry |
| `certificate` | Checks the certificates of an issuer ([RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html), [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360.html)) up to one that the caller trusts, with ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) by default. It does not check whether one was revoked |
| `receipt` | Writes, reads and checks receipts ([RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html)) without a network |
| `checkpoint` | Signed checkpoints of a log and the cosignatures of its witnesses, in the [C2SP](https://c2sp.org/) formats |
| `witness` | The decision of a witness on the request of a log ([tlog-witness](https://c2sp.org/tlog-witness@v1.1.0)): it signs a checkpoint only if that extends the last one |
| `policy` | Which logs and witnesses a caller trusts, and how many witnesses are enough |
| `post_quantum` | One answer to whether a statement, its receipt and its checkpoint are all signed with ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) |
| `log_proof` | One file that proves an entry and its position with a cosigned checkpoint |
| `client` | Registers a statement with a service ([RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html)): it says which request to send next, and the caller sends it with an HTTP library of its choice |
| `tree` | The SHA-256 Merkle tree of [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1): roots, inclusion and consistency proofs |
| `tile` | The files in which a log serves its tree |
| `key` | Public keys and the signature algorithms |
| `signer` | What a caller implements for a key in a KMS, an HSM or a smart card: it gets the bytes to sign, and the signature is checked before it is used. With the feature `signer`, which is off by default, also private keys: made, read, written and used |
| `ccf` | Checks the receipts of Microsoft's [scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger), whose tree is another one. Only with the feature `ccf`, which is off by default. A draft without an assigned number defines the format, so a later version can read other receipts |
| `list` | Many files in one statement: makes and reads the list, makes and checks the proof for one file, removes a line. Only with the feature `list`, which is off by default |

Statements, receipts and keys are read in one strict form of CBOR, and
everything from outside within limits. The functions that read are fuzzed.

## A statement

Only the digest of the content is in the statement. The caller signs where its
key is, and the library does not need to see that key; this example uses
`aws-lc-rs` for it. The feature `signer` has keys for callers who have no other
place for them.

```rust
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::statement::{Draft, HashAlgorithm, Statement};

let pair = Ed25519KeyPair::generate()?;
let key = PublicKey::from_raw(KeyType::Ed25519, pair.public_key().as_ref())?;

let hash = HashAlgorithm::Sha256;
let digest = hash.digest(b"the content, which stays here");
let unsigned = Draft::hash_envelope("https://issuer.example", "urn:example:1", hash, &digest)?
    .key(&key)
    .prepare(Algorithm::Ed25519)?;
let signature = pair.sign(&unsigned.to_be_signed());
let bytes = unsigned.finish(signature.as_ref())?;

let statement = Statement::read(&bytes)?;
let verified = statement.verify(&key)?;
assert_eq!(verified.issuer(), "https://issuer.example");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## A receipt

```rust
use scitt::key::PublicKey;
use scitt::receipt::{Receipt, TrustedLog};
use scitt::statement::Statement;

/// Checks that the issuer signed the statement and that the log registered
/// it. Returns the time of registration, by the log's clock.
fn check(
    statement: &[u8],
    receipt: &[u8],
    issuer: &PublicKey,
    log: &TrustedLog,
) -> Result<Option<u64>, scitt::Error> {
    let statement = Statement::read(statement)?;
    let statement = statement.verify(issuer)?;
    let receipt = Receipt::read(receipt)?;
    let registered = receipt.verify_statement(&statement, log)?;
    Ok(registered.receipt().registered_at())
}
```

A valid receipt shows that the holder of the log's key signed a tree with this
statement in it. It does not show that the statement is true, that the log
shows everybody the same tree, or at which position the statement is. A
checkpoint signed by independent witnesses shows the last two. The
documentation of the module `receipt` has the whole list.

## Registering

The module `client` has a whole example. A `Registration` takes in what
happened, an answer or an error or the end of a wait, and gives back what to do
next. It knows the rules: when to try again, how long to wait, what a
`Location` may be, and what an answer means. It opens no connection, so it
works with blocking and with asynchronous code.

## A tree

```rust
use scitt::tree;

let leaves = ["first", "second", "third"].map(|entry| tree::leaf_hash(entry.as_bytes()));
let root = tree::root(3, tree::from_leaves(&leaves))?;

// The log proves that "second" is one of its 3 entries.
let path = tree::inclusion_proof(1, 3, tree::from_leaves(&leaves))?;

// Anyone with the root can check it.
tree::verify_inclusion(&tree::leaf_hash(b"second"), 1, 3, &path, &root)?;
# Ok::<(), tree::TreeError>(())
```

## Algorithms

| COSE name | Number | Key |
|---|---|---|
| ES256, ESP256 | -7, -9 | P-256 |
| ES384, ESP384 | -35, -51 | P-384 |
| Ed25519, `EdDSA` | -19, -8 | Ed25519 |
| ML-DSA-65 | -49 | ML-DSA-65, post-quantum ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) |
| ML-DSA-87 | -50 | ML-DSA-87, post-quantum ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) |
| PS256, RS256 | -37, -257 | RSA from 2048 bits, for statements only. PS256 is the better one |
| PS384, PS512 | -38, -39 | RSA from 2048 bits, only to check statements of others |

Checkpoints are signed with Ed25519 or ML-DSA-44, as C2SP specifies.

The cryptography comes from one library, chosen when building:

- [AWS-LC](https://crates.io/crates/aws-lc-rs), with the default feature
  `aws-lc`. It is built from source and linked into the program.
- [OpenSSL](https://openssl-library.org/) 3.5 or later, with the feature
  `openssl`: the one of the system, as in Debian 13. With an older one the
  program builds, and everything that needs a key gives the error
  `unsupported`.

For OpenSSL, the dependency needs `default-features = false` and
`features = ["openssl"]`, in every crate of the program that depends on
`scitt`: it does not build with both. Both give the same verdicts: the same tests
run on each, with those of [Wycheproof](https://github.com/C2SP/wycheproof).
No type of either library is in the interface of this one.

## Standing

```toml
[dependencies]
scitt = "0.2.0"
```

The interface follows Cargo's rules for 0.x: a change that breaks a caller needs the next 0.x
version.
The feature `ccf` is the exception.

No independent audit has been made. The library is tested against its own vectors
and against those of other projects: see the folder `interop` of the
[repository](https://github.com/NormB/scitt-server).

Independent open-source software, not a product of the IETF.

[AI_POLICY.md](https://github.com/NormB/scitt-server/blob/main/AI_POLICY.md) says how
AI coding agents take part in the work.

Minimum Rust version: 1.85. License: MIT or Apache-2.0, at your choice.
