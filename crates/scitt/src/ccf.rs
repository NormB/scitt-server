// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Receipts of [scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger),
//! the service of Microsoft: read and checked without a network.
//!
//! Only with the feature `ccf`. The tree is the one of a
//! [draft](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-08).
//! Its number, 2, is requested and not assigned, so a later version of this
//! crate can read other receipts here.
//!
//! What a valid receipt shows, and what it does not, is in the documentation
//! of [`receipt`]. The position of the entry is not in these receipts.
//!
//! ```no_run
//! use scitt::ccf;
//! use scitt::key::PublicKey;
//! use scitt::receipt::TrustedLog;
//! use scitt::statement::Statement;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let statement = Statement::read(&std::fs::read("statement.cose")?)?;
//! let issuer = PublicKey::from_pem(&std::fs::read_to_string("issuer.pem")?)?;
//! let service = PublicKey::from_pem(&std::fs::read_to_string("service.pem")?)?;
//!
//! let receipt = ccf::Receipt::read(&std::fs::read("receipt.cose")?)?;
//! let statement = statement.verify(&issuer)?;
//! let verified = receipt.verify_statement(&statement, &TrustedLog::with_key(service))?;
//! println!("registered at {:?}", verified.registered_at());
//! # Ok(())
//! # }
//! ```

use crate::cbor::{self, Value};
use crate::cose::{Sign1, VDP};
use crate::key::{Algorithm, PublicKey};
use crate::receipt::{self, Claims, TrustedLog};
use crate::statement::VerifiedStatement;
use crate::tree::Hash;
use crate::{Category, Error, crypto};

/// The kind of tree, `CCF_LEDGER_SHA256`.
const CCF_LEDGER_SHA256: i64 = 2;
/// The key of the consistency proofs in `vdp`.
const CONSISTENCY: i64 = -2;
/// The keys of a proof.
const LEAF: i64 = 1;
const PATH: i64 = 2;
/// The longest evidence in a leaf, in bytes.
const MAX_EVIDENCE_LEN: usize = 1024;

const fn proof_error(rule: &'static str) -> Error {
    Error::new(Category::Proof, rule)
}

/// An inclusion proof whose parts have the lengths that they must have.
///
/// This tree hashes leaves and nodes alike. A part of another length could
/// make a node look like a leaf, and so prove an entry that is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Proof {
    transaction: Hash,
    evidence: String,
    entry: Hash,
    /// The neighbours from the leaf up, and whether each is on the left.
    path: Vec<(bool, Hash)>,
}

impl Proof {
    fn read(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(proof) = cbor::read(bytes)? else {
            return Err(proof_error("a proof is not a map"));
        };
        let (Some(Value::Array(leaf)), Some(Value::Array(path)), 2) =
            (proof.get(LEAF), proof.get(PATH), proof.len())
        else {
            return Err(proof_error("a proof is not a leaf and a path"));
        };
        let leaf = match leaf.as_slice() {
            [transaction, Value::Text(evidence), entry]
                if (1..=MAX_EVIDENCE_LEN).contains(&evidence.len()) =>
            {
                hash(transaction).zip(hash(entry)).map(|hashes| (hashes, evidence.clone()))
            }
            _ => None,
        };
        let ((transaction, entry), evidence) =
            leaf.ok_or(proof_error("the leaf is not a hash, a text and a hash"))?;
        let step = |step: &Value| match step {
            Value::Array(step) => match step.as_slice() {
                [Value::Bool(left), neighbour] => Some((*left, hash(neighbour)?)),
                _ => None,
            },
            _ => None,
        };
        let path = path
            .iter()
            .map(step)
            .collect::<Option<_>>()
            .ok_or(proof_error("a part of the path is not a side and a hash of 32 bytes"))?;
        Ok(Self { transaction, evidence, entry, path })
    }

    fn root(&self) -> Hash {
        let evidence = crypto::sha256(&[self.evidence.as_bytes()]);
        let leaf = crypto::sha256(&[&self.transaction, &evidence, &self.entry]);
        self.path.iter().fold(leaf, |node, (left, neighbour)| {
            if *left {
                crypto::sha256(&[neighbour, &node])
            } else {
                crypto::sha256(&[&node, neighbour])
            }
        })
    }
}

fn hash(value: &Value) -> Option<Hash> {
    match value {
        Value::Bytes(hash) => Hash::try_from(hash.as_slice()).ok(),
        _ => None,
    }
}

/// A receipt of scitt-ccf-ledger that is read and **not** checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    cose: Sign1,
    proofs: Vec<Proof>,
    claims: Claims,
}

impl Receipt {
    /// Reads a receipt of at most [`receipt::MAX_LEN`] bytes. No proof and no
    /// signature is checked.
    ///
    /// # Errors
    ///
    /// Those of [`receipt::Receipt::read`]. [`Category::Unsupported`] is for
    /// another kind of tree, and for a receipt with consistency proofs.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let (cose, claims) = receipt::read_signed(bytes, receipt::MAX_LEN, CCF_LEDGER_SHA256)?;
        if let Some(Value::Map(proofs)) = cose.unprotected.get(VDP) {
            if proofs.get(CONSISTENCY).is_some() {
                return Err(Error::new(
                    Category::Unsupported,
                    "a receipt with consistency proofs is not supported",
                ));
            }
        }
        let proofs = receipt::read_proofs(&cose.unprotected, Proof::read)?;
        Ok(Self { cose, proofs, claims })
    }

    /// The `kid` that the receipt states: see
    /// [`receipt::Receipt::stated_key_id`].
    #[must_use]
    pub fn stated_key_id(&self) -> Option<&[u8]> {
        self.cose.key_id()
    }

    /// The name of the log that the receipt states: see
    /// [`receipt::Receipt::stated_log_name`].
    #[must_use]
    pub fn stated_log_name(&self) -> Option<&str> {
        self.claims.issuer.as_deref()
    }

    /// Checks that `log` signed a tree with `entry` in it, for every proof in
    /// the receipt.
    ///
    /// `entry` is [`CoseStatement::entry`](crate::statement::CoseStatement::entry).
    /// [`verify_statement`](Self::verify_statement) takes it from there.
    ///
    /// # Errors
    ///
    /// - [`Category::Issuer`]: the receipt does not name the log.
    /// - [`Category::Proof`]: a proof is for another entry, or two proofs lead
    ///   to different roots.
    /// - [`Category::Unsupported`] or [`Category::Key`]: the algorithm is not
    ///   supported, or the log has no key for it.
    /// - [`Category::Signature`]: the signature does not verify.
    pub fn verify(&self, entry: &Hash, log: &TrustedLog) -> Result<VerifiedReceipt<'_>, Error> {
        log.check_name(self.claims.issuer.as_deref())?;
        if self.proofs.iter().any(|proof| proof.entry != *entry) {
            return Err(proof_error("a proof is for another entry"));
        }
        let mut roots: Vec<Hash> = self.proofs.iter().map(Proof::root).collect();
        roots.dedup();
        let [root] = roots[..] else {
            return Err(proof_error("the proofs lead to different roots"));
        };
        let (key, algorithm, _) = log.signer_of(&self.cose, &[root])?;
        Ok(VerifiedReceipt { receipt: self, entry: *entry, root, key: key.clone(), algorithm })
    }

    /// Checks that `log` registered `statement`, whose issuer's signature is
    /// checked already: [`verify`](Self::verify) for its
    /// [entry](VerifiedStatement::entry).
    ///
    /// # Errors
    ///
    /// Those of [`verify`](Self::verify).
    pub fn verify_statement(
        &self,
        statement: &VerifiedStatement<'_>,
        log: &TrustedLog,
    ) -> Result<VerifiedReceipt<'_>, Error> {
        self.verify(&statement.entry(), log)
    }
}

/// A receipt of scitt-ccf-ledger whose signature and proofs hold for an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct VerifiedReceipt<'a> {
    receipt: &'a Receipt,
    entry: Hash,
    root: Hash,
    key: PublicKey,
    algorithm: Algorithm,
}

impl<'a> VerifiedReceipt<'a> {
    /// The entry for which the receipt was checked.
    #[must_use]
    pub const fn entry(&self) -> &Hash {
        &self.entry
    }

    /// The root of the tree that contains the entry.
    #[must_use]
    pub const fn root(&self) -> &Hash {
        &self.root
    }

    /// The key that verifies the signature.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The algorithm under which the signature verified, as the protected
    /// header states it.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The name of the log (`iss`), if the receipt has one.
    #[must_use]
    pub fn log_name(&self) -> Option<&'a str> {
        self.receipt.claims.issuer.as_deref()
    }

    /// The subject (`sub`) of the receipt, if it has one. scitt-ccf-ledger
    /// writes the same text into all its receipts, not the statement's
    /// subject.
    #[must_use]
    pub fn subject(&self) -> Option<&'a str> {
        self.receipt.claims.subject.as_deref()
    }

    /// The time that the log states (`iat`), in seconds since 1970, if the
    /// receipt has it.
    #[must_use]
    pub const fn registered_at(&self) -> Option<u64> {
        self.receipt.claims.issued_at
    }
}
