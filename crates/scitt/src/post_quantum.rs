// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Whether everything about an entry is signed with post-quantum signatures:
//! ML-DSA, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
//!
//! This crate reads and checks the classical signatures too, because others
//! make them. A caller who wants none of them asks here, once, for all parts
//! together.
//!
//! ```
//! use scitt::post_quantum::{Part, SignatureCheck};
//! use scitt::receipt::RegisteredStatement;
//!
//! /// Refuses a statement if it or its receipt has a classical signature.
//! fn require_post_quantum(registered: &RegisteredStatement<'_>) -> Result<(), String> {
//!     let check = SignatureCheck::of_registered(registered);
//!     match check.classical() {
//!         [] => Ok(()),
//!         parts => Err(format!("classical signatures: {parts:?}")),
//!     }
//! }
//! ```
//!
//! # What the answer does not say
//!
//! - **It is about signatures only.** Every type taken here is one that exists
//!   after its check, but a checkpoint can be one of another log, or older
//!   than the entry. That it covers the entry is shown by
//!   [`VerifiedReceipt::position`] or by a [`LogProof`](crate::log_proof).
//! - An ML-DSA signature on a checkpoint does not cover its
//!   [extension lines](crate::checkpoint::Checkpoint::extensions).

use std::fmt;

use crate::certificate::CertificatePath;
use crate::checkpoint::{SignatureType, VerifiedCheckpoint};
use crate::key::PublicKey;
use crate::policy::Policy;
use crate::receipt::{RegisteredStatement, VerifiedReceipt};
#[cfg(doc)]
use crate::statement::Statement;
use crate::statement::VerifiedStatement;

/// A part that somebody signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Part {
    /// The statement, signed by its issuer.
    Statement,
    /// The certificates that say whose key signed the statement, each signed by
    /// the next.
    Certificates,
    /// The receipt, signed by the log.
    Receipt,
    /// The checkpoint, signed by the log.
    Checkpoint,
    /// The cosignatures of the checkpoint, by witnesses.
    Witnesses,
}

impl Part {
    /// The word for it, for example `statement`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Statement => "statement",
            Self::Certificates => "certificates",
            Self::Receipt => "receipt",
            Self::Checkpoint => "checkpoint",
            Self::Witnesses => "witnesses",
        }
    }
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which of the parts given have no post-quantum signature.
///
/// It starts with a part, never empty: "everything" is not said about nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct SignatureCheck {
    classical: Vec<Part>,
}

impl SignatureCheck {
    /// A statement alone, with the certificates that it was
    /// [checked with](Statement::verify_with_certificates).
    pub fn of_statement(statement: &VerifiedStatement<'_>) -> Self {
        let path = statement.certificate_path();
        Self { classical: Vec::new() }
            .with(Part::Statement, is_post_quantum(statement.key()))
            .with(Part::Certificates, path.is_none_or(CertificatePath::is_post_quantum))
    }

    /// A receipt alone.
    pub fn of_receipt(receipt: &VerifiedReceipt<'_>) -> Self {
        Self { classical: Vec::new() }.with(Part::Receipt, is_post_quantum(receipt.key()))
    }

    /// A statement and the receipt for it.
    pub fn of_registered(registered: &RegisteredStatement<'_>) -> Self {
        let receipt = is_post_quantum(registered.receipt().key());
        Self::of_statement(registered.statement()).with(Part::Receipt, receipt)
    }

    /// Adds a checkpoint, without its witnesses. One post-quantum signature by
    /// a key of the log is enough: a log can sign with a classical key beside
    /// it.
    pub fn checkpoint(self, checkpoint: &VerifiedCheckpoint) -> Self {
        let mut keys = checkpoint.log_keys().iter();
        let post_quantum = keys.any(|key| key.signature_type().is_post_quantum());
        self.with(Part::Checkpoint, post_quantum)
    }

    /// Adds the witnesses of a checkpoint. Those with a post-quantum signature
    /// have to be enough for the quorum of `policy` without the others. If the
    /// policy asks for no witness, they always are.
    ///
    /// This does not take the place of [`Policy::witnessed`], which also asks
    /// whether the policy knows the log. Give it the checkpoint that
    /// [`checkpoint`](Self::checkpoint) got.
    pub fn witnesses(self, checkpoint: &VerifiedCheckpoint, policy: &Policy) -> Self {
        let enough = policy.has_quorum(checkpoint, SignatureType::is_post_quantum);
        self.with(Part::Witnesses, enough)
    }

    fn with(mut self, part: Part, post_quantum: bool) -> Self {
        if !post_quantum && !self.classical.contains(&part) {
            self.classical.push(part);
        }
        self
    }

    /// The parts without a post-quantum signature, in the order in which they
    /// were given.
    #[must_use]
    pub fn classical(&self) -> &[Part] {
        &self.classical
    }

    /// True if every part has a post-quantum signature.
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.classical.is_empty()
    }
}

const fn is_post_quantum(key: &PublicKey) -> bool {
    key.key_type().is_post_quantum()
}
