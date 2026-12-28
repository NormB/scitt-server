+++
title = "Library"
description = "The crates scitt, scitt-client and scitt-server in a program of your own."
weight = 54

[extra]
group = "reference"
+++

Use the crates if your program is in Rust and should check or register statements by itself. For a script or
another language, [the command](@/docs/client.md) with its JSON is simpler.

**Which one?** To check statements and receipts, `scitt` is enough. To register them, add `scitt-client`.

| Crate | For | Network and files |
|---|---|---|
| [`scitt`](https://docs.rs/scitt) | Making and checking statements, receipts, checkpoints and proofs | None: it opens no socket and no file |
| [`scitt-client`](https://docs.rs/scitt-client) | Registering over HTTPS. It blocks the calling thread | HTTPS |
| [`scitt-server`](https://docs.rs/scitt-server) | Running the service inside a program or a test | A directory, and a listener that you give |

They follow Cargo's rules for 0.x: a change that breaks a caller needs the next 0.x
version. The feature `ccf` is an exception, because a draft without an assigned number defines its format.

```toml
[dependencies]
scitt = "0.2.0"
scitt-client = { version = "0.3.0", default-features = false, features = ["aws-lc"] }
```

## Check a receipt

The examples on this page are those of the crates, where the tests compile them.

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

## Register a statement

```rust
use scitt::client::Options;
use scitt::key::PublicKey;
use scitt::receipt::TrustedLog;
use scitt_client::{Client, Settings};

let key = PublicKey::from_pem(&std::fs::read_to_string("service.pem")?)?;
let log = TrustedLog::with_key(key);
let client = Client::new("https://log.example", &Settings::default())?;
let registered = client.register(std::fs::read("statement")?, &log, &Options::default())?;
std::fs::write("receipt", registered.receipt())?;
```

The receipt was checked before you get it. `Settings` has the defaults of the
command: TLS with ML-KEM and an ML-DSA receipt. A program with another HTTP library, or
an asynchronous one, takes the module `client` of `scitt`: it says which request
to send next, and you send it.

## Modules of scitt

| Module | What it does |
|---|---|
| `statement` | Writes, reads and checks signed statements and hash envelopes |
| `receipt` | Writes, reads and checks receipts |
| `checkpoint` | Signed checkpoints and the cosignatures of witnesses |
| `policy` | Which logs and witnesses a caller trusts, and how many are enough |
| `witness` | Whether a witness signs a checkpoint |
| `log_proof` | One file that proves an entry and its position |
| `certificate` | Checks the certificates of an issuer up to one that the caller trusts |
| `post_quantum` | Whether every signature of an entry is ML-DSA |
| `client` | The rules of a registration, without a connection |
| `tree`, `tile` | The Merkle tree, its proofs, and the files that a log serves |
| `key` | Public keys and algorithms |
| `signer` | Private keys, and the trait `Signer` for a key that is somewhere else. Only with the feature `signer` |
| `ccf` | Receipts of Microsoft's scitt-ccf-ledger. Only with the feature `ccf` |

## Features

| Crate | Feature | Default | Effect |
|---|---|---|---|
| All | `aws-lc` | On | Cryptography from AWS-LC |
| All | `openssl` | Off | Cryptography from the OpenSSL of the system. Needs the default features off |
| `scitt` | `signer` | Off | Private keys |
| `scitt` | `ccf` | Off | Receipts of scitt-ccf-ledger |
| `scitt-client` | `cli` | On | The command. Without it the crate is the library alone |
| `scitt-client` | `mcp` | On | The command `mcp`, with [tools for an AI agent](@/docs/agents.md) |

Minimum Rust: 1.85 for `scitt` and `scitt-client`, 1.99 for `scitt-server`.

## Next

- [docs.rs/scitt](https://docs.rs/scitt): every type and function, with examples.
- [Cryptography](@/docs/cryptography.md): AWS-LC or OpenSSL.
