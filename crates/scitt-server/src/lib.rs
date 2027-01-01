// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The parts of the program `scitt-server`, for those who want to run the
//! service inside another program or a test.
//!
//! [`init`] makes a log in a directory, [`Service`] registers statements and
//! gives receipts, [`serve`] offers a service over HTTP, and [`verify`] checks
//! a whole log. [`witness`] signs the checkpoints of other logs. The README of
//! the crate says what this version can do and what it cannot do yet.
//!
//! ```
//! use scitt::key::{Algorithm, KeyType};
//! use scitt::receipt::{Receipt, TrustedLog};
//! use scitt::signer::SigningKey;
//! use scitt::statement::{Draft, HashAlgorithm, Statement};
//! use scitt_server::{Service, Setup};
//!
//! # let parent = std::env::temp_dir().join(format!("scitt-server-doc-{}", std::process::id()));
//! # std::fs::create_dir(&parent)?;
//! # let directory = parent.join("log");
//! let issuer = SigningKey::generate(KeyType::MlDsa65)?;
//! let setup = Setup::new("https://log.example")
//!     .issuer("https://issuer.example", issuer.public_key().clone());
//! scitt_server::init(&directory, &setup)?;
//! let service = Service::open(&directory)?;
//!
//! let hash = HashAlgorithm::Sha256;
//! let digest = hash.digest(b"the content, which stays here");
//! let unsigned = Draft::hash_envelope("https://issuer.example", "urn:example:1", hash, &digest)?
//!     .key(issuer.public_key())
//!     .prepare(Algorithm::MlDsa65)?;
//! let statement = unsigned.sign(&issuer)?;
//! let registered = service.register(&statement)?;
//!
//! let log = TrustedLog::with_key(service.receipt_key().clone()).named("https://log.example");
//! let receipt = Receipt::read(registered.receipt().ok_or("it waits for witnesses")?)?;
//! let statement = Statement::read(&statement)?;
//! receipt.verify_statement(&statement.verify(issuer.public_key())?, &log)?;
//! # std::fs::remove_dir_all(&parent)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#[cfg(not(unix))]
compile_error!("scitt-server needs Unix: it checks who can read a private key");

mod anchor;
mod backup;
mod batch;
#[cfg(test)]
mod capacity;
mod certificate;
mod checkpoint;
mod clock;
mod copies;
mod cosigners;
mod error;
mod files;
mod http;
mod json_error;
mod metrics;
mod outgoing;
mod pem;
mod policy;
mod rates;
mod reader;
mod refused;
mod roots;
mod scan;
mod service;
mod state;
mod store;
mod tiles;
mod tls;
mod verify;
pub mod witness;

pub use backup::{Backups, backup, backup_and_keep};
pub use certificate::{MadeCertificates, make_certificate};
pub use copies::{
    Filter, Followed, Found, PublicLog, Restored, SearchedCopy, Watch, export, follow, name_of,
    restore, search, verify_public,
};
pub use cosigners::WitnessAccess;
pub use error::{Error, ErrorKind, Refusal, RegisterError};
pub use files::{make_key, read_private_key};
#[doc(hidden)]
pub use http::status_of_get;
pub use http::{Options, serve, serve_witness};
pub use policy::{Change, KeyState, ReceiptKey};
pub use rates::{ClientLimits, Network};
pub use service::{
    Applied, DraftKeys, KeyChanges, PolicyChanges, Registered, Service, Setup, Signed, apply,
    apply_with_wrong_times, classical_issuers, init, next_keys, next_policy, operator_keys,
    sign_change,
};
pub use store::EntryProof;
pub use tls::Tls;
pub use verify::{NewestCheckpoint, Verified, verify};

/// How the name of a log to try begins (docs/spec.md, SRV-909). Such a log proves nothing
/// to others, and each of its receipts says so.
pub const TRIAL_NAME: &str = "urn:scitt-server:try:";
