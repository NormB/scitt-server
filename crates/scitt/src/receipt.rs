// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Receipts ([RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html)) of logs
//! with the tree of [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html):
//! written, read and checked without a network.
//!
//! # What a valid receipt shows
//!
//! The holder of the log's key signed the root of a tree that contains the
//! entry. The claims in its protected header, such as the time of
//! registration, are the log's word.
//!
//! # What it does not show
//!
//! - That the statement is true, or that its issuer signed it: that is
//!   [`Statement::verify`](crate::statement::Statement::verify), and
//!   [`Receipt::verify_statement`] asks for it.
//! - That the log shows everybody the same tree. A dishonest log can keep two.
//! - That no newer statement about the same subject exists.
//! - When the entry was made, but for the log's own word.
//! - **Where in the log the entry is, and how large the log was.** Neither
//!   number is signed, and one receipt can verify with several
//!   ([erratum 9316](https://www.rfc-editor.org/errata/eid9316)).
//!   [`VerifiedReceipt::position`] proves them with a checkpoint.
//!
//! ```
//! use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
//! use scitt::key::{Algorithm, KeyType, PublicKey};
//! use scitt::receipt::{InclusionProof, LogClaims, Receipt, TrustedLog, UnsignedReceipt};
//! use scitt::tree;
//!
//! // The log: it has two entries, and this is a receipt for the first.
//! let pair = Ed25519KeyPair::generate()?;
//! let key = PublicKey::from_raw(KeyType::Ed25519, pair.public_key().as_ref())?;
//! let entries = [[1; 32], [2; 32]];
//! let proof = InclusionProof::new(0, 2, vec![tree::leaf_hash(&entries[1])]);
//! let claims = LogClaims::new("https://log.example", "urn:example:1", 1_798_000_000);
//! let unsigned = UnsignedReceipt::new(&entries[0], &proof, &claims, &key, Algorithm::Ed25519)?;
//! let bytes = unsigned.finish(pair.sign(&unsigned.to_be_signed()).as_ref())?;
//!
//! // Anybody who trusts the log's key.
//! let log = TrustedLog::with_key(key).named("https://log.example");
//! let receipt = Receipt::read(&bytes)?;
//! let verified = receipt.verify(&entries[0], &log)?;
//! assert_eq!(verified.registered_at(), Some(1_798_000_000));
//! assert!(receipt.verify(&entries[1], &log).is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::cbor::{self, Map, Value};
use crate::checkpoint::VerifiedCheckpoint;
use crate::cose::{self, Sign1, VDP, VDS, header};
use crate::key::{Algorithm, PublicKey};
use crate::signer::{Signer, sign_checked};
use crate::statement::VerifiedStatement;
use crate::tree::{self, Hash};
use crate::{Category, Error};

/// The longest receipt read by default, in bytes.
pub const MAX_LEN: usize = 65_536;

/// The most proofs in a receipt.
pub const MAX_PROOFS: usize = 16;

/// The kind of tree of RFC 9162 with SHA-256.
const RFC9162_SHA256: i64 = 1;
/// The key of the inclusion proofs in `vdp`.
const INCLUSION: i64 = -1;

const ISS: i64 = 1;
const SUB: i64 = 2;
const IAT: i64 = 6;

const fn proof_error(rule: &'static str) -> Error {
    Error::new(Category::Proof, rule)
}

/// An inclusion proof with the position that it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InclusionProof {
    /// The index of the entry, from 0.
    pub leaf_index: u64,
    /// The number of entries in the tree.
    pub tree_size: u64,
    /// The hashes from the leaf's neighbour up to the child of the root.
    pub path: Vec<Hash>,
}

impl InclusionProof {
    /// A proof made with [`tree::inclusion_proof`].
    #[must_use]
    pub const fn new(leaf_index: u64, tree_size: u64, path: Vec<Hash>) -> Self {
        Self { leaf_index, tree_size, path }
    }

    /// The root to which the path leads, and whether it does so for this
    /// index only.
    pub(crate) fn root(&self, entry: &[u8]) -> Result<(Hash, bool), Error> {
        let leaf = tree::leaf_hash(entry);
        Ok(tree::follow(&leaf, self.leaf_index, self.tree_size, &self.path)?)
    }

    fn read(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Array(parts) = cbor::read(bytes)? else {
            return Err(proof_error("a proof is not an array"));
        };
        let [Value::Int(tree_size), Value::Int(leaf_index), Value::Array(path)] = parts.as_slice()
        else {
            return Err(proof_error("a proof is not a size, an index and a path"));
        };
        let number = |number: i64| {
            u64::try_from(number).map_err(|_| proof_error("a size or an index is negative"))
        };
        let path = path.iter().map(|hash| match hash {
            Value::Bytes(hash) => Hash::try_from(hash.as_slice()).ok(),
            _ => None,
        });
        Ok(Self {
            leaf_index: number(*leaf_index)?,
            tree_size: number(*tree_size)?,
            path: path
                .collect::<Option<_>>()
                .ok_or(proof_error("a part of the path is not a hash of 32 bytes"))?,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        let number = |number: u64| {
            i64::try_from(number)
                .map(Value::Int)
                .map_err(|_| proof_error("a tree has at most 2^63 - 1 entries"))
        };
        let path = self.path.iter().map(|hash| Value::Bytes(hash.to_vec())).collect();
        let parts = vec![number(self.tree_size)?, number(self.leaf_index)?, Value::Array(path)];
        Ok(Value::Array(parts).encode())
    }
}

/// What a log says about an entry in the signed part of its receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogClaims<'a> {
    /// The name of the log (`iss`).
    pub log: &'a str,
    /// The subject of the registered statement (`sub`).
    pub subject: &'a str,
    /// The time of registration (`iat`), in seconds since 1970.
    pub registered_at: u64,
}

impl<'a> LogClaims<'a> {
    /// The claims from their parts.
    #[must_use]
    pub const fn new(log: &'a str, subject: &'a str, registered_at: u64) -> Self {
        Self { log, subject, registered_at }
    }
}

/// A receipt that is complete but for its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedReceipt {
    protected: Vec<u8>,
    unprotected: Value,
    root: Hash,
    algorithm: Algorithm,
    /// The thumbprint of the key that has to sign.
    key: Hash,
}

impl UnsignedReceipt {
    /// A receipt for `entry` in a tree of at least two entries. It names
    /// `key`, the log's, by its thumbprint.
    ///
    /// For a log with one entry RFC 9942 has no receipt, because it requires a
    /// path with at least one hash
    /// ([erratum 9386](https://www.rfc-editor.org/errata/eid9386) asks for a
    /// change). A log starts with two entries, or waits for the second.
    ///
    /// # Errors
    ///
    /// [`Category::Proof`] if the proof cannot belong to its tree or the tree
    /// has one entry, [`Category::Claims`] if the log or the subject has no
    /// name, [`Category::Key`] if the key is not one for the algorithm, and
    /// [`Category::Unsupported`] for [`Algorithm::EdDsa`] and RSA.
    pub fn new(
        entry: &[u8],
        proof: &InclusionProof,
        claims: &LogClaims<'_>,
        key: &PublicKey,
        algorithm: Algorithm,
    ) -> Result<Self, Error> {
        algorithm.check_writable()?;
        algorithm.check_for_receipt()?;
        key.check_algorithm(algorithm)?;
        if proof.tree_size == 1 {
            return Err(proof_error("RFC 9942 has no receipt for a log with one entry"));
        }
        let (root, _) = proof.root(entry)?;
        let registered_at = i64::try_from(claims.registered_at).ok();
        let (false, false, Some(iat)) =
            (claims.log.is_empty(), claims.subject.is_empty(), registered_at)
        else {
            return Err(Error::new(Category::Claims, "a receipt names its log, subject and time"));
        };
        let claims = Map::sorted(vec![
            (ISS, Value::Text(claims.log.to_owned())),
            (SUB, Value::Text(claims.subject.to_owned())),
            (IAT, Value::Int(iat)),
        ]);
        let key = key.thumbprint();
        let protected = Map::sorted(vec![
            (cose::ALG, Value::Int(algorithm.number())),
            (cose::KID, Value::Bytes(key.to_vec())),
            (cose::CWT_CLAIMS, Value::Map(claims)),
            (VDS, Value::Int(RFC9162_SHA256)),
        ]);
        let proofs = Value::Array(vec![Value::Bytes(proof.encode()?)]);
        let proofs = Value::Map(Map::sorted(vec![(INCLUSION, proofs)]));
        let unprotected = Value::Map(Map::sorted(vec![(VDP, proofs)]));
        Ok(Self { protected: Value::Map(protected).encode(), unprotected, root, algorithm, key })
    }

    /// The bytes to sign.
    #[must_use]
    pub fn to_be_signed(&self) -> Vec<u8> {
        cose::to_be_signed(&self.protected, &self.root)
    }

    /// The receipt with this signature. The signature is not checked.
    ///
    /// # Errors
    ///
    /// [`Category::Signature`] if the signature has not the length of the
    /// algorithm's. An ECDSA signature must be r and s, not the DER form.
    pub fn finish(&self, signature: &[u8]) -> Result<Vec<u8>, Error> {
        self.algorithm.key_type().check_signature_len(signature)?;
        Ok(cose::encode(&self.protected, &self.unprotected, None, signature))
    }

    /// The receipt, signed with `key`.
    ///
    /// # Errors
    ///
    /// [`Category::Key`] if the key is not the one given to [`new`](Self::new), and
    /// those of
    /// [`SigningKey::sign`](crate::signer::SigningKey::sign).
    #[cfg(feature = "signer")]
    pub fn sign(&self, key: &crate::signer::SigningKey) -> Result<Vec<u8>, Error> {
        crate::signer::check_named(Some(&self.key), key.public_key())?;
        self.finish(&key.sign_as(self.algorithm, &self.to_be_signed())?)
    }

    /// The receipt, signed by `signer`, whose key can be anywhere. The
    /// signature is checked with its public key.
    ///
    /// # Errors
    ///
    /// Those of the signer. From this crate: [`Category::Key`], before the signer
    /// is asked, if its key is not the one given to [`new`](Self::new), and
    /// [`Category::Signature`] if the signature does not verify.
    pub fn sign_with<S: Signer + ?Sized>(&self, signer: &S) -> Result<Vec<u8>, S::Error> {
        let signature =
            sign_checked(signer, Some(&self.key), self.algorithm, &self.to_be_signed())?;
        Ok(self.finish(&signature)?)
    }
}

/// The log that a caller trusts, and how it knows a receipt of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedLog {
    keys: Vec<PublicKey>,
    /// Whether the receipt's `kid` chooses the key.
    by_id: bool,
    name: Option<String>,
}

impl TrustedLog {
    /// A log with one key. It is used whatever `kid` a receipt has.
    #[must_use]
    pub fn with_key(key: PublicKey) -> Self {
        Self { keys: vec![key], by_id: false, name: None }
    }

    /// A log with several keys, older ones for example. A receipt must have a
    /// `kid`, and only keys with that [`id`](PublicKey::id) are tried.
    #[must_use]
    pub const fn with_keys(keys: Vec<PublicKey>) -> Self {
        Self { keys, by_id: true, name: None }
    }

    /// The keys.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// Requires that receipts name this log as their issuer (`iss`).
    #[must_use]
    pub fn named(mut self, name: &str) -> Self {
        self.name = Some(name.to_owned());
        self
    }

    /// Refuses a receipt that names another log, if this one has a name.
    pub(crate) fn check_name(&self, issuer: Option<&str>) -> Result<(), Error> {
        if self.name.is_some() && self.name.as_deref() != issuer {
            return Err(Error::new(Category::Issuer, "the receipt is not from this log"));
        }
        Ok(())
    }

    /// The key that verifies the signature of a receipt over one of `roots`,
    /// the algorithm, and the index of that root.
    pub(crate) fn signer_of(
        &self,
        cose: &Sign1,
        roots: &[Hash],
    ) -> Result<(&PublicKey, Algorithm, usize), Error> {
        let algorithm = cose.algorithm()?;
        algorithm.check_for_receipt()?;
        let id = cose.key_id();
        let chosen = |key: &&PublicKey| !self.by_id || id.is_some_and(|id| key.id() == *id);
        let mut error = Error::new(Category::Key, "the log has no key with this kid");
        for key in self.keys.iter().filter(chosen) {
            if let Err(unfit) = key.check_algorithm(algorithm) {
                // A signature that failed says more than a key that does not fit.
                if error.category() == Category::Key {
                    error = unfit;
                }
                continue;
            }
            for (at, root) in roots.iter().enumerate() {
                match cose.verify(key, root) {
                    Ok(algorithm) => return Ok((key, algorithm, at)),
                    Err(failed) => error = failed,
                }
            }
        }
        Err(error)
    }
}

/// A receipt that is read and **not** checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    cose: Sign1,
    proofs: Vec<InclusionProof>,
    claims: Claims,
}

impl Receipt {
    /// Reads a receipt of at most [`MAX_LEN`] bytes. No proof and no signature
    /// is checked.
    ///
    /// # Errors
    ///
    /// [`Category::Limit`], [`Category::Encoding`], [`Category::Header`],
    /// [`Category::Critical`], [`Category::Claims`], [`Category::Proof`], or
    /// [`Category::Unsupported`] if the log has another kind of tree.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        Self::read_within(bytes, MAX_LEN)
    }

    /// [`read`](Self::read) with another limit, in bytes.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_within(bytes: &[u8], max_len: usize) -> Result<Self, Error> {
        let (cose, claims) = read_signed(bytes, max_len, RFC9162_SHA256)?;
        let proofs = read_proofs(&cose.unprotected, InclusionProof::read)?;
        Ok(Self { cose, proofs, claims })
    }

    /// The number of the signature algorithm that the receipt states. It can be
    /// one that this crate does not have.
    #[must_use]
    pub const fn algorithm_number(&self) -> i64 {
        self.cose.alg
    }

    /// The `kid` that the receipt states. It helps to choose among several
    /// logs, and proves nothing.
    #[must_use]
    pub fn stated_key_id(&self) -> Option<&[u8]> {
        self.cose.key_id()
    }

    /// The name of the log (`iss`) that the receipt states. **Nothing is
    /// checked here**: [`VerifiedReceipt::log_name`] is what a log signed.
    #[must_use]
    pub fn stated_log_name(&self) -> Option<&str> {
        self.claims.issuer.as_deref()
    }

    /// Checks that `log` signed a tree with `entry` in it.
    ///
    /// `entry` is what the log hashes for a statement. For a log that follows
    /// the rule of this crate it is
    /// [`CoseStatement::entry`](crate::statement::CoseStatement::entry), and
    /// [`verify_statement`](Self::verify_statement) takes it from there. This
    /// function is for a log with another rule, or for an entry alone. It says
    /// nothing about the issuer.
    ///
    /// The [module documentation](self) says what this shows and what it does
    /// not.
    ///
    /// # Errors
    ///
    /// - [`Category::Issuer`]: the receipt does not name the log.
    /// - [`Category::Proof`]: a proof cannot belong to the tree it names. That
    ///   counts even if another one is good.
    /// - [`Category::Unsupported`] or [`Category::Key`]: the algorithm is not
    ///   supported, or the log has no key for it.
    /// - [`Category::Signature`]: the signature does not verify for any of the
    ///   roots to which the proofs lead from this entry.
    pub fn verify(&self, entry: &[u8], log: &TrustedLog) -> Result<VerifiedReceipt<'_>, Error> {
        log.check_name(self.claims.issuer.as_deref())?;
        let (roots, one_index): (Vec<Hash>, Vec<bool>) = self
            .proofs
            .iter()
            .map(|proof| proof.root(entry))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .unzip();
        let (key, algorithm, at) = log.signer_of(&self.cose, &roots)?;
        Ok(VerifiedReceipt {
            receipt: self,
            entry: entry.to_vec(),
            proof: &self.proofs[at],
            root: roots[at],
            one_index: one_index[at],
            key: key.clone(),
            algorithm,
        })
    }
}

impl Receipt {
    /// Checks that `log` registered `statement`, whose issuer's signature is
    /// checked already: [`verify`](Self::verify) for its
    /// [entry](VerifiedStatement::entry).
    ///
    /// # Errors
    ///
    /// Those of [`verify`](Self::verify).
    pub fn verify_statement<'a>(
        &'a self,
        statement: &VerifiedStatement<'a>,
        log: &TrustedLog,
    ) -> Result<RegisteredStatement<'a>, Error> {
        let receipt = self.verify(&statement.entry(), log)?;
        Ok(RegisteredStatement { statement: statement.clone(), receipt })
    }
}

/// A statement that its issuer signed and that a log registered.
///
/// What a log does not show is in the [module documentation](self).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct RegisteredStatement<'a> {
    statement: VerifiedStatement<'a>,
    receipt: VerifiedReceipt<'a>,
}

impl<'a> RegisteredStatement<'a> {
    /// The statement.
    #[must_use]
    pub const fn statement(&self) -> &VerifiedStatement<'a> {
        &self.statement
    }

    /// The receipt, checked for this statement.
    #[must_use]
    pub const fn receipt(&self) -> &VerifiedReceipt<'a> {
        &self.receipt
    }

    /// Compares the subject that the log names with that of the statement.
    #[must_use]
    pub fn subject_match(&self) -> SubjectMatch {
        match self.receipt.subject() {
            None => SubjectMatch::Absent,
            Some(subject) if subject == self.statement.subject() => SubjectMatch::Same,
            Some(_) => SubjectMatch::Different,
        }
    }
}

/// How the subject (`sub`) of a receipt compares with that of its statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectMatch {
    /// Both name the same.
    Same,
    /// The log names another subject. RFC 9942 allows it, so the receipt is
    /// valid; the log's reason is for the caller to know.
    Different,
    /// The receipt names no subject.
    Absent,
}

/// A receipt whose signature and inclusion proof hold for an entry.
///
/// Its functions say what the log signed. [`unproven_position`] is the only
/// thing here that it did not sign.
///
/// [`unproven_position`]: Self::unproven_position
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct VerifiedReceipt<'a> {
    receipt: &'a Receipt,
    entry: Vec<u8>,
    proof: &'a InclusionProof,
    root: Hash,
    /// Whether the path holds for this index only.
    one_index: bool,
    key: PublicKey,
    algorithm: Algorithm,
}

impl<'a> VerifiedReceipt<'a> {
    /// The entry for which the receipt was checked.
    #[must_use]
    pub fn entry(&self) -> &[u8] {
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

    /// What the registered statement is about (`sub`), if the receipt says it.
    #[must_use]
    pub fn subject(&self) -> Option<&'a str> {
        self.receipt.claims.subject.as_deref()
    }

    /// When the log says it registered the statement (`iat`), in seconds
    /// since 1970, if the receipt says it.
    #[must_use]
    pub const fn registered_at(&self) -> Option<u64> {
        self.receipt.claims.issued_at
    }

    /// The position of the entry, proven with a checkpoint of the same log.
    ///
    /// A checkpoint is signed with its size. If its root is that of the
    /// receipt, its size is that of the tree, and then the path proves the
    /// index. `None` if the roots differ: the checkpoint is then one of
    /// another moment, which is no fault.
    ///
    /// # Errors
    ///
    /// [`Category::Proof`] if the roots are equal and the receipt states
    /// another size: somebody changed it.
    pub fn position(&self, checkpoint: &VerifiedCheckpoint) -> Result<Option<Position>, Error> {
        let checkpoint = checkpoint.checkpoint();
        if *checkpoint.root() != self.root {
            return Ok(None);
        }
        if checkpoint.size() != self.proof.tree_size {
            return Err(proof_error("the receipt states another tree size than the checkpoint"));
        }
        let leaf_index = self.one_index.then_some(self.proof.leaf_index);
        Ok(Some(Position { tree_size: checkpoint.size(), leaf_index }))
    }

    /// The index and the tree size that the receipt states. **They are not
    /// signed**: anybody can have changed them. [`position`](Self::position)
    /// proves them.
    #[must_use]
    pub const fn unproven_position(&self) -> &'a InclusionProof {
        self.proof
    }
}

/// Where an entry is in a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Position {
    /// The number of entries in the tree.
    pub tree_size: u64,
    /// The index of the entry, from 0. `None` if the path would also hold for
    /// another index, which happens only when the log has equal subtrees.
    pub leaf_index: Option<u64>,
}

/// Reads what the receipts of all kinds of trees have in common, and the kind.
fn read_envelope(bytes: &[u8], max_len: usize) -> Result<(Sign1, i64), Error> {
    let cose = Sign1::read(bytes, max_len, &[cose::ALG, cose::CWT_CLAIMS, VDS])?;
    if cose.payload.is_some() {
        return Err(header("a receipt has its payload attached"));
    }
    match cose.protected.get(VDS) {
        Some(Value::Int(kind)) => {
            let kind = *kind;
            Ok((cose, kind))
        }
        _ => Err(header("the protected header has no integer vds")),
    }
}

/// Reads all but the proofs of a receipt with this `kind` of tree.
pub(crate) fn read_signed(
    bytes: &[u8],
    max_len: usize,
    kind: i64,
) -> Result<(Sign1, Claims), Error> {
    let (cose, found) = read_envelope(bytes, max_len)?;
    if !matches!(cose.protected.get(cose::KID), None | Some(Value::Bytes(_))) {
        return Err(header("kid is not a byte string"));
    }
    if found != kind {
        return Err(Error::new(Category::Unsupported, "the kind of tree is not supported"));
    }
    let claims = Claims::read(&cose.protected)?;
    Ok((cose, claims))
}

/// The number of the algorithm that a receipt states, whatever its tree and
/// its proofs are. Nothing is checked.
pub(crate) fn stated_algorithm(bytes: &[u8]) -> Result<i64, Error> {
    read_envelope(bytes, MAX_LEN).map(|(cose, _)| cose.alg)
}

/// What a log says in the signed part of a receipt, as far as it does.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Claims {
    /// `iss`
    pub(crate) issuer: Option<String>,
    /// `sub`
    pub(crate) subject: Option<String>,
    /// `iat`
    pub(crate) issued_at: Option<u64>,
}

impl Claims {
    fn read(protected: &Map) -> Result<Self, Error> {
        let error = |rule| Error::new(Category::Claims, rule);
        let claims = match protected.get(cose::CWT_CLAIMS) {
            None => return Ok(Self::default()),
            Some(Value::Map(claims)) => claims,
            Some(_) => return Err(error("the CWT claims are not a map")),
        };
        let text = |label| match claims.get(label) {
            None => Ok(None),
            Some(Value::Text(text)) => Ok(Some(text.clone())),
            Some(_) => Err(error("iss or sub is not a text")),
        };
        let issued_at = match claims.get(IAT) {
            None => None,
            Some(Value::Int(seconds)) => {
                Some(u64::try_from(*seconds).map_err(|_| error("iat is before 1970"))?)
            }
            Some(_) => return Err(error("iat is not an integer")),
        };
        Ok(Self { issuer: text(ISS)?, subject: text(SUB)?, issued_at })
    }
}

/// The inclusion proofs of a receipt, each read with `read`.
pub(crate) fn read_proofs<T>(
    unprotected: &Map,
    read: impl Fn(&[u8]) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let Some(Value::Map(proofs)) = unprotected.get(VDP) else {
        return Err(header("the unprotected header has no map of proofs"));
    };
    let proofs = match proofs.get(INCLUSION) {
        Some(Value::Array(found)) if proofs.len() == 1 && !found.is_empty() => found,
        _ => return Err(proof_error("the receipt has not inclusion proofs, and only those")),
    };
    if proofs.len() > MAX_PROOFS {
        return Err(Error::new(Category::Limit, "the receipt has too many proofs"));
    }
    let read = |proof: &Value| match proof {
        Value::Bytes(proof) => read(proof),
        _ => Err(proof_error("a proof is not in a byte string")),
    };
    proofs.iter().map(read).collect()
}
