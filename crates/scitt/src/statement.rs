// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Signed statements ([RFC 9943 section 6](https://www.rfc-editor.org/rfc/rfc9943.html#section-6)):
//! written, read and checked.
//!
//! There are two levels of reading:
//!
//! - [`CoseStatement`] is any `COSE_Sign1` in strict CBOR. That is enough to
//!   check its signature and to compute its log entry.
//! - [`Statement`] also has what RFC 9943 requires: an issuer, a subject and a
//!   way to find the key, and it follows the rules for hash envelopes
//!   ([RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html)).
//!
//! Reading checks no signature. [`Statement::verify`] does, and its result, a
//! [`VerifiedStatement`], is another type.
//!
//! # Writing one
//!
//! A [`Draft`] is turned into the bytes to be signed. The caller signs them
//! where its key is, and gets the statement.
//!
//! ```
//! use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
//! use scitt::key::{Algorithm, KeyType, PublicKey};
//! use scitt::statement::{Draft, HashAlgorithm, Statement};
//!
//! let pair = Ed25519KeyPair::generate()?;
//! let key = PublicKey::from_raw(KeyType::Ed25519, pair.public_key().as_ref())?;
//!
//! let hash = HashAlgorithm::Sha256;
//! let digest = hash.digest(b"the content, which stays here");
//! let unsigned = Draft::hash_envelope("https://issuer.example", "urn:example:1", hash, &digest)?
//!     .key(&key)
//!     .issued_at(1_798_000_000)
//!     .prepare(Algorithm::Ed25519)?;
//! let signature = pair.sign(&unsigned.to_be_signed());
//! let bytes = unsigned.finish(signature.as_ref())?;
//!
//! let statement = Statement::read(&bytes)?;
//! let verified = statement.verify(&key)?;
//! assert_eq!(verified.subject(), "urn:example:1");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

use crate::cbor::{self, Map, Value};
use crate::certificate::{self, CertificatePath, PathRules, TrustAnchor};
use crate::cose::{self, Sign1, header};
use crate::key::{Algorithm, PublicKey};
use crate::signer::{Signer, sign_checked};
use crate::tree::Hash;
use crate::{Category, Error, crypto};

/// The longest statement read by default, in bytes.
pub const MAX_LEN: usize = 65_536;

/// The longest `iss` beside a certificate, in characters: RFC 9943 section 6.
const MAX_URI_CHARS: usize = 8192;

const ISS: i64 = 1;
const SUB: i64 = 2;
const IAT: i64 = cbor::IAT;

/// The headers that `crit` may name.
const UNDERSTOOD: [i64; 10] = [
    cose::ALG,
    cose::CONTENT_TYPE,
    cose::KID,
    cose::CWT_CLAIMS,
    cose::TYP,
    cose::X5CHAIN,
    cose::X5T,
    cose::PAYLOAD_HASH_ALG,
    cose::PREIMAGE_CONTENT_TYPE,
    cose::PAYLOAD_LOCATION,
];

const fn claims(rule: &'static str) -> Error {
    Error::new(Category::Claims, rule)
}

/// The hash algorithm of a hash envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256, -16.
    Sha256,
    /// SHA-384, -43.
    Sha384,
    /// SHA-512, -44.
    Sha512,
}

impl HashAlgorithm {
    /// The number in the header `payload-hash-alg`.
    #[must_use]
    pub const fn number(self) -> i64 {
        match self {
            Self::Sha256 => -16,
            Self::Sha384 => -43,
            Self::Sha512 => -44,
        }
    }

    /// The algorithm with this number, if this crate has it.
    #[must_use]
    pub const fn from_number(number: i64) -> Option<Self> {
        match number {
            -16 => Some(Self::Sha256),
            -43 => Some(Self::Sha384),
            -44 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The length of a digest in bytes: 32, 48 or 64.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The digest of `content`.
    #[must_use]
    pub fn digest(self, content: &[u8]) -> Vec<u8> {
        let mut hasher = self.hasher();
        hasher.update(content);
        hasher.finish()
    }

    /// Makes the digest of content that comes in parts, such as a large file.
    ///
    /// ```
    /// use scitt::statement::HashAlgorithm;
    ///
    /// let mut hasher = HashAlgorithm::Sha256.hasher();
    /// hasher.update(b"two ");
    /// hasher.update(b"parts");
    /// assert_eq!(hasher.finish(), HashAlgorithm::Sha256.digest(b"two parts"));
    /// ```
    #[must_use]
    pub fn hasher(self) -> Hasher {
        Hasher { algorithm: self, state: crypto::Hasher::new(self) }
    }
}

/// A digest that is being made: see [`HashAlgorithm::hasher`].
#[derive(Clone)]
pub struct Hasher {
    algorithm: HashAlgorithm,
    state: crypto::Hasher,
}

impl Hasher {
    /// Adds the next part of the content.
    pub fn update(&mut self, part: &[u8]) {
        self.state.update(part);
    }

    /// The digest of all parts.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        let mut digest = vec![0; self.algorithm.digest_len()];
        self.state.finish(&mut digest);
        digest
    }
}

/// Shows the algorithm, not the content.
impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hasher({:?})", self.algorithm)
    }
}

/// A content type: a media type, or the number of a
/// [CoAP content format](https://www.iana.org/assignments/core-parameters/core-parameters.xhtml#content-formats).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentType {
    /// A media type, for example `application/json`.
    MediaType(String),
    /// The number of a content format.
    Format(u32),
}

impl From<&str> for ContentType {
    fn from(media_type: &str) -> Self {
        Self::MediaType(media_type.to_owned())
    }
}

impl ContentType {
    fn into_value(self) -> Value {
        match self {
            Self::MediaType(text) => Value::Text(text),
            Self::Format(number) => Value::Int(number.into()),
        }
    }
}

/// A statement that is being written.
///
/// It needs a way to find the issuer's key: [`key`](Self::key),
/// [`key_id`](Self::key_id) or [`certificates`](Self::certificates).
#[derive(Debug, Clone)]
pub struct Draft {
    issuer: String,
    subject: String,
    issued_at: Option<i64>,
    /// The headers that are not `alg`, the claims or about certificates.
    headers: Vec<(i64, Value)>,
    certificates: Vec<Vec<u8>>,
    certificate_hash: bool,
    payload: Vec<u8>,
    /// The thumbprint of the key given to [`key`](Self::key).
    named: Option<Hash>,
}

impl Draft {
    fn new(issuer: &str, subject: &str, payload: Vec<u8>) -> Result<Self, Error> {
        if issuer.is_empty() || subject.is_empty() {
            return Err(claims("the issuer or the subject is empty"));
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            issued_at: None,
            headers: Vec::new(),
            certificates: Vec::new(),
            certificate_hash: false,
            payload,
            named: None,
        })
    }

    /// A statement about content of which only the digest is in it, a hash
    /// envelope ([RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html)).
    ///
    /// The digest is logged for ever. If the content can be guessed, or is
    /// about a person, put a random salt of at least 128 bits into it.
    ///
    /// # Errors
    ///
    /// [`Category::Header`] if the digest has another length than `hash`
    /// gives, and [`Category::Claims`] if the issuer or the subject is empty.
    pub fn hash_envelope(
        issuer: &str,
        subject: &str,
        hash: HashAlgorithm,
        digest: &[u8],
    ) -> Result<Self, Error> {
        if digest.len() != hash.digest_len() {
            return Err(header("the digest has not the length of its hash algorithm"));
        }
        let mut draft = Self::new(issuer, subject, digest.to_vec())?;
        draft.set(cose::PAYLOAD_HASH_ALG, Value::Int(hash.number()));
        Ok(draft)
    }

    /// A statement that holds its content itself. **Whoever can read the log
    /// can read the content, for ever.**
    ///
    /// # Errors
    ///
    /// [`Category::Claims`] if the issuer or the subject is empty.
    pub fn with_content(
        issuer: &str,
        subject: &str,
        content_type: impl Into<ContentType>,
        content: Vec<u8>,
    ) -> Result<Self, Error> {
        let mut draft = Self::new(issuer, subject, content)?;
        draft.set(cose::CONTENT_TYPE, content_type.into().into_value());
        Ok(draft)
    }

    fn set(&mut self, label: i64, value: Value) {
        self.headers.retain(|(found, _)| *found != label);
        self.headers.push((label, value));
    }

    /// Names the issuer's key by its thumbprint
    /// ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html)). Signing with
    /// another key is then an error.
    #[must_use]
    pub fn key(self, key: &PublicKey) -> Self {
        let id = key.thumbprint();
        Self { named: Some(id), ..self.key_id(&id) }
    }

    /// Names the issuer's key by a `kid` of the caller's choice. It takes the
    /// place of the one of [`key`](Self::key).
    ///
    /// **Nothing compares it with the key that signs**, because only the caller
    /// knows what it stands for. Name that key: otherwise nobody can check the
    /// statement.
    #[must_use]
    pub fn key_id(mut self, id: &[u8]) -> Self {
        self.set(cose::KID, Value::Bytes(id.to_vec()));
        self.named = None;
        self
    }

    /// Puts the issuer's certificates into the statement (`x5chain`): DER,
    /// the certificate of the signing key first, each one issued by the next.
    /// The issuer must then be a URI.
    ///
    /// The certificates are not looked at.
    #[must_use]
    pub fn certificates(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.certificates = chain;
        self
    }

    /// Adds the SHA-256 of the first certificate (`x5t`).
    #[must_use]
    pub const fn certificate_hash(mut self) -> Self {
        self.certificate_hash = true;
        self
    }

    /// The time at which the statement is made (`iat`), in seconds since
    /// 1970.
    #[must_use]
    pub const fn issued_at(mut self, seconds: i64) -> Self {
        self.issued_at = Some(seconds);
        self
    }

    /// The type of the whole statement (`typ`).
    #[must_use]
    pub fn statement_type(mut self, typ: impl Into<ContentType>) -> Self {
        self.set(cose::TYP, typ.into().into_value());
        self
    }

    /// The content type of the bytes that were hashed. Only a hash envelope
    /// has one.
    #[must_use]
    pub fn preimage_content_type(mut self, content_type: impl Into<ContentType>) -> Self {
        self.set(cose::PREIMAGE_CONTENT_TYPE, content_type.into().into_value());
        self
    }

    /// Where the bytes that were hashed can be found. Only a hash envelope
    /// has one. A service that logs hashes only can refuse this header.
    #[must_use]
    pub fn payload_location(mut self, location: &str) -> Self {
        self.set(cose::PAYLOAD_LOCATION, Value::Text(location.to_owned()));
        self
    }

    /// Fixes the statement and the algorithm it will be signed with.
    ///
    /// # Errors
    ///
    /// The statement would break a rule that [`Statement`] checks:
    /// [`Category::Header`] or [`Category::Claims`]. [`Category::Unsupported`]
    /// for [`Algorithm::EdDsa`].
    pub fn prepare(mut self, algorithm: Algorithm) -> Result<Unsigned, Error> {
        algorithm.check_writable()?;
        if self.certificate_hash {
            let first = self
                .certificates
                .first()
                .ok_or(header("there is no certificate to take the hash of"))?;
            let hash = Value::Bytes(HashAlgorithm::Sha256.digest(first));
            let name = Value::Int(HashAlgorithm::Sha256.number());
            self.set(cose::X5T, Value::Array(vec![name, hash]));
        }
        let mut chain: Vec<Value> = self.certificates.drain(..).map(Value::Bytes).collect();
        match chain.len() {
            0 => {}
            1 => self.set(cose::X5CHAIN, chain.remove(0)),
            _ => self.set(cose::X5CHAIN, Value::Array(chain)),
        }
        let mut claims = vec![(ISS, Value::Text(self.issuer)), (SUB, Value::Text(self.subject))];
        if let Some(seconds) = self.issued_at {
            claims.push((IAT, Value::Int(seconds)));
        }
        let mut headers = self.headers;
        headers.push((cose::ALG, Value::Int(algorithm.number())));
        headers.push((cose::CWT_CLAIMS, Value::Map(Map::sorted(claims))));
        let protected = Map::sorted(headers);
        check_scitt(&protected, &Map::default())?;
        let protected = Value::Map(protected).encode();
        Ok(Unsigned { protected, payload: self.payload, algorithm, named: self.named })
    }
}

/// A statement that is complete but for its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsigned {
    protected: Vec<u8>,
    payload: Vec<u8>,
    algorithm: Algorithm,
    /// The thumbprint of the key that has to sign, if the caller gave the key.
    named: Option<Hash>,
}

impl Unsigned {
    /// The bytes to sign with the algorithm given to [`Draft::prepare`].
    #[must_use]
    pub fn to_be_signed(&self) -> Vec<u8> {
        cose::to_be_signed(&self.protected, &self.payload)
    }

    /// The statement with this signature. The signature is not checked.
    ///
    /// # Errors
    ///
    /// [`Category::Signature`] if the signature has not the length of the
    /// algorithm's. An ECDSA signature must be r and s, each as long as the
    /// curve's numbers. The DER form has another length.
    pub fn finish(&self, signature: &[u8]) -> Result<Vec<u8>, Error> {
        self.algorithm.key_type().check_signature_len(signature)?;
        let no_headers = Value::Map(Map::default());
        Ok(cose::encode(&self.protected, &no_headers, Some(&self.payload), signature))
    }

    /// The statement, signed with `key`.
    ///
    /// # Errors
    ///
    /// [`Category::Key`] if the key is not one for the algorithm given to
    /// [`Draft::prepare`], or not the one given to [`Draft::key`], and those of
    /// [`SigningKey::sign`](crate::signer::SigningKey::sign).
    #[cfg(feature = "signer")]
    pub fn sign(&self, key: &crate::signer::SigningKey) -> Result<Vec<u8>, Error> {
        crate::signer::check_named(self.named.as_ref(), key.public_key())?;
        self.finish(&key.sign_as(self.algorithm, &self.to_be_signed())?)
    }

    /// The statement, signed by `signer`, whose key can be anywhere. The
    /// signature is checked with its public key.
    ///
    /// # Errors
    ///
    /// Those of the signer. From this crate: [`Category::Key`], before the signer
    /// is asked, if its key is not one for the algorithm given to
    /// [`Draft::prepare`], or not the one given to [`Draft::key`], and
    /// [`Category::Signature`] if the signature does not verify. With
    /// [`Draft::key_id`] or [`Draft::certificates`] alone, nobody compares what the
    /// statement names with the key of the signer.
    pub fn sign_with<S: Signer + ?Sized>(&self, signer: &S) -> Result<Vec<u8>, S::Error> {
        let signature =
            sign_checked(signer, self.named.as_ref(), self.algorithm, &self.to_be_signed())?;
        Ok(self.finish(&signature)?)
    }
}

/// A `COSE_Sign1` with an algorithm: the first level of reading.
///
/// Nothing is checked but the form. A receipt is one too, so a signature here
/// does not say that its signer made a statement: [`Statement`] refuses
/// receipts. A `crit` header with anything but `alg` is refused, because this
/// level enforces no other header.
///
/// This level is for statements that others made. It also reads one whose time
/// is [in a tag](Self::has_tagged_time), and that can be checked but not made a
/// [`Statement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseStatement(Sign1);

impl CoseStatement {
    /// Reads a statement of at most [`MAX_LEN`] bytes. No signature is
    /// checked.
    ///
    /// # Errors
    ///
    /// [`Category::Limit`], [`Category::Encoding`], [`Category::Header`] or
    /// [`Category::Critical`].
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        Self::read_within(bytes, MAX_LEN)
    }

    /// [`read`](Self::read) with another limit, in bytes.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_within(bytes: &[u8], max_len: usize) -> Result<Self, Error> {
        Sign1::read_tagged_time(bytes, max_len, &[cose::ALG]).map(Self)
    }

    /// The number of the signature algorithm. It can be one that this crate
    /// does not have.
    #[must_use]
    pub const fn algorithm_number(&self) -> i64 {
        self.0.alg
    }

    /// The protected header, which the signature covers.
    #[must_use]
    pub const fn protected(&self) -> &Map {
        &self.0.protected
    }

    /// The unprotected header. **Nobody has signed it.**
    #[must_use]
    pub const fn unprotected(&self) -> &Map {
        &self.0.unprotected
    }

    /// The CWT claims in the protected header; `None` if there are none. Their
    /// types are not checked.
    #[must_use]
    pub fn claims(&self) -> Option<&Map> {
        match self.protected().get(cose::CWT_CLAIMS) {
            Some(Value::Map(claims)) => Some(claims),
            _ => None,
        }
    }

    /// True if the claim `iat` is in the CBOR tag 1. The
    /// [claims](Self::claims) have it as the integer inside.
    ///
    /// Some issuers write that. [RFC 8392 section
    /// 2](https://www.rfc-editor.org/rfc/rfc8392.html#section-2) says that the
    /// tag is left out, so [`Statement`] refuses it, and so does a log.
    #[must_use]
    pub const fn has_tagged_time(&self) -> bool {
        self.0.tagged_time
    }

    /// The payload, or `None` if it is kept apart from the statement.
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.0.payload.as_deref()
    }

    /// The hash algorithm and the digest, if the statement is a hash envelope;
    /// `None` if its payload is content.
    ///
    /// # Errors
    ///
    /// Those of [`Statement::hash_envelope`], and [`Category::Header`] if the
    /// headers of the envelope break a rule of RFC 9995.
    pub fn hash_envelope(&self) -> Result<Option<(HashAlgorithm, &[u8])>, Error> {
        self.envelope_of(self.payload())
    }

    fn envelope_of<'a>(
        &self,
        payload: Option<&'a [u8]>,
    ) -> Result<Option<(HashAlgorithm, &'a [u8])>, Error> {
        check_hash_envelope(self.protected(), self.unprotected())?;
        if !matches!(self.protected().get(cose::PAYLOAD_HASH_ALG), None | Some(Value::Int(_))) {
            return Err(header("payload-hash-alg is not an integer"));
        }
        hash_envelope(self.protected(), payload)
    }

    /// Checks the signature.
    ///
    /// This says that the holder of `key` signed the statement. Whether that
    /// key belongs to the issuer is for the caller to know. It must not be a
    /// key with which a log signs receipts.
    ///
    /// # Errors
    ///
    /// [`Category::Signature`]; [`Category::Unsupported`] or
    /// [`Category::Key`] for the algorithm; [`Category::Header`] if the
    /// payload is not in the statement.
    pub fn verify(&self, key: &PublicKey) -> Result<VerifiedCose<'_>, Error> {
        let payload = self.payload().ok_or(header("the payload is not in the statement"))?;
        let algorithm = self.0.verify(key, payload)?;
        Ok(VerifiedCose { statement: self, payload, key: key.clone(), algorithm })
    }

    /// Checks the signature of a statement whose payload is kept apart.
    ///
    /// # Errors
    ///
    /// Those of [`verify`](Self::verify), and [`Category::Header`] if the
    /// statement has a payload itself.
    pub fn verify_detached<'a>(
        &'a self,
        key: &PublicKey,
        payload: &'a [u8],
    ) -> Result<VerifiedCose<'a>, Error> {
        if self.0.payload.is_some() {
            return Err(header("the statement has a payload itself"));
        }
        let algorithm = self.0.verify(key, payload)?;
        Ok(VerifiedCose { statement: self, payload, key: key.clone(), algorithm })
    }

    /// The statement as a log registers it: with an empty unprotected header
    /// ([RFC 9943 section 6.3](https://www.rfc-editor.org/rfc/rfc9943.html#section-6.3)).
    /// Everything else is unchanged, to the byte.
    #[must_use]
    pub fn registered_form(&self) -> Vec<u8> {
        let no_headers = Value::Map(Map::default());
        cose::encode(&self.0.protected_bytes, &no_headers, self.payload(), &self.0.signature)
    }

    /// The receipts in the unprotected header, as bytes for
    /// [`Receipt::read`](crate::receipt::Receipt::read). None are checked.
    ///
    /// # Errors
    ///
    /// [`Category::Header`] if they are not an array of byte strings with at
    /// least one.
    pub fn receipts(&self) -> Result<Vec<&[u8]>, Error> {
        let receipts = match self.unprotected().get(cose::RECEIPTS) {
            None => return Ok(Vec::new()),
            Some(Value::Array(receipts)) if !receipts.is_empty() => receipts,
            Some(_) => return Err(header("the receipts are not an array with receipts")),
        };
        let bytes = receipts.iter().map(|receipt| match receipt {
            Value::Bytes(bytes) => Ok(bytes.as_slice()),
            _ => Err(header("a receipt is not in a byte string")),
        });
        bytes.collect()
    }

    /// The statement with `receipts` added to those it already has: a
    /// transparent statement
    /// ([RFC 9943 section 7](https://www.rfc-editor.org/rfc/rfc9943.html#section-7)).
    /// Nothing else in it changes, and its entry stays the same. The receipts
    /// are not checked.
    ///
    /// # Errors
    ///
    /// Those of [`receipts`](Self::receipts), for the receipts it has.
    /// [`Category::Limit`] if the result is over [`MAX_LEN`], and
    /// [`Category::Header`] if the issuer put receipts into the protected
    /// header. Nobody could read the result.
    pub fn with_receipts(&self, receipts: &[&[u8]]) -> Result<Vec<u8>, Error> {
        if self.protected().get(cose::RECEIPTS).is_some() {
            return Err(header("the receipts are in the protected header"));
        }
        let all: Vec<Value> = self
            .receipts()?
            .iter()
            .chain(receipts)
            .map(|receipt| Value::Bytes(receipt.to_vec()))
            .collect();
        let mut unprotected = self.unprotected().clone();
        if !all.is_empty() {
            unprotected = unprotected.with(cose::RECEIPTS, Value::Array(all));
        }
        let Sign1 { protected_bytes, signature, .. } = &self.0;
        let bytes =
            cose::encode(protected_bytes, &Value::Map(unprotected), self.payload(), signature);
        if bytes.len() > MAX_LEN {
            return Err(Error::new(Category::Limit, "the receipts make the statement too long"));
        }
        Ok(bytes)
    }

    /// The log entry of this statement: the SHA-256 of its
    /// [registered form](Self::registered_form).
    ///
    /// An entry names these bytes, never "what was said". Anybody can make
    /// another entry of the same statement without the key:
    ///
    /// - An ECDSA signature (r, s) has a second valid form, (r, n - s).
    /// - With `null` in place of the payload the signature still verifies for
    ///   whoever has the payload. [`HashOnlyProfile`] refuses that form.
    ///
    /// And the issuer can sign the same content twice.
    #[must_use]
    pub fn entry(&self) -> Hash {
        crypto::sha256(&[&self.registered_form()])
    }
}

/// A [`CoseStatement`] whose signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct VerifiedCose<'a> {
    statement: &'a CoseStatement,
    payload: &'a [u8],
    key: PublicKey,
    algorithm: Algorithm,
}

impl<'a> VerifiedCose<'a> {
    /// The statement.
    #[must_use]
    pub const fn statement(&self) -> &'a CoseStatement {
        self.statement
    }

    /// The payload that was signed, whether it is in the statement or not.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// As [`CoseStatement::hash_envelope`], also for a payload that is kept
    /// apart.
    ///
    /// # Errors
    ///
    /// Those of [`CoseStatement::hash_envelope`].
    pub fn hash_envelope(&self) -> Result<Option<(HashAlgorithm, &'a [u8])>, Error> {
        self.statement.envelope_of(Some(self.payload))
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
}

/// A signed statement as RFC 9943 defines it: the second level of reading.
///
/// **Its signature is not checked**, so everything here is the word of
/// whoever sent it. The issuer it names tells which key to
/// [`verify`](Self::verify) it with; the result has another type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    cose: CoseStatement,
    issuer: String,
    subject: String,
    issued_at: Option<i64>,
}

impl Statement {
    /// Reads a statement of at most [`MAX_LEN`] bytes. No signature is
    /// checked.
    ///
    /// # Errors
    ///
    /// Those of [`CoseStatement::read`], and [`Category::Claims`].
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        Self::read_within(bytes, MAX_LEN)
    }

    /// [`read`](Self::read) with another limit, in bytes.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_within(bytes: &[u8], max_len: usize) -> Result<Self, Error> {
        CoseStatement(Sign1::read_tagged_time(bytes, max_len, &UNDERSTOOD)?).try_into()
    }

    /// Checks the signature.
    ///
    /// This says that the holder of `key` signed the statement. Whether that
    /// key belongs to the [issuer](Self::issuer) is for the caller to know. It
    /// must not be a key with which a log signs receipts.
    ///
    /// # Errors
    ///
    /// Those of [`CoseStatement::verify`].
    pub fn verify(&self, key: &PublicKey) -> Result<VerifiedStatement<'_>, Error> {
        Ok(VerifiedStatement { statement: self, cose: self.cose.verify(key)?, path: None })
    }

    /// Checks the certificates of the statement, and its signature with the key
    /// of the first one.
    ///
    /// `time` is the moment at which the certificates have to be valid, in
    /// seconds since 1970. For a statement in a log that is the time of its
    /// registration, which a [receipt](crate::receipt::VerifiedReceipt::registered_at)
    /// has: an issuer's certificate is often shorter-lived than what it signed.
    /// The rules are those of the module [`certificate`]. A
    /// `kid` beside the certificates is not looked at.
    ///
    /// # Errors
    ///
    /// [`Category::Chain`] if there are no certificates, if the issuer did not
    /// sign that they belong to the statement
    /// ([`CertificateBinding::None`]), or if they do not lead to one of
    /// `anchors`. [`Category::CertificateTime`], and
    /// [`Category::CertificateName`] if the first does not name the
    /// [issuer](Self::issuer). Then those of [`verify`](Self::verify).
    pub fn verify_with_certificates(
        &self,
        anchors: &[TrustAnchor],
        rules: &PathRules,
        time: u64,
    ) -> Result<VerifiedStatement<'_>, Error> {
        let chain = |rule| Error::new(Category::Chain, rule);
        match self.certificate_binding() {
            Some(CertificateBinding::Signed | CertificateBinding::Hash) => {}
            Some(CertificateBinding::None) => {
                return Err(chain("nobody signed that the certificates belong to the statement"));
            }
            None => return Err(chain("the statement has no certificates")),
        }
        let certificates = self.certificates();
        // Before all signatures of the path.
        if let Some(first) = certificates.first() {
            if self.cose.0.algorithm()?.key_type() != certificate::key(first)?.key_type() {
                let rule = "the key of the certificate is not one for the algorithm";
                return Err(Error::new(Category::Key, rule));
            }
        }
        let issuer = rules.issuer_in_certificate.then_some(self.issuer.as_str());
        let path = CertificatePath::find(&certificates, anchors, rules, time, issuer)?;
        let cose = self.cose.verify(path.key())?;
        Ok(VerifiedStatement { statement: self, cose, path: Some(path) })
    }

    /// Checks the signature of a statement whose payload is kept apart.
    ///
    /// # Errors
    ///
    /// Those of [`CoseStatement::verify_detached`].
    pub fn verify_detached<'a>(
        &'a self,
        key: &PublicKey,
        payload: &'a [u8],
    ) -> Result<VerifiedStatement<'a>, Error> {
        Ok(VerifiedStatement {
            statement: self,
            cose: self.cose.verify_detached(key, payload)?,
            path: None,
        })
    }

    /// The statement at the first level, with its headers, payload, signature
    /// and entry.
    #[must_use]
    pub const fn cose(&self) -> &CoseStatement {
        &self.cose
    }

    /// Who makes the statement (`iss`).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// What the statement is about (`sub`).
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// When the issuer says it made the statement (`iat`), in seconds since
    /// 1970.
    #[must_use]
    pub const fn issued_at(&self) -> Option<i64> {
        self.issued_at
    }

    /// The CWT claims, with those that this crate does not know.
    #[must_use]
    pub fn claims(&self) -> &Map {
        self.cose.claims().unwrap_or(const { &Map::empty() })
    }

    /// The `kid` in the protected header.
    #[must_use]
    pub fn key_id(&self) -> Option<&[u8]> {
        self.cose.0.key_id()
    }

    /// The certificates of `x5chain`, in DER, the issuer's first.
    ///
    /// **Nothing about them is checked**: not that one issued the next, not
    /// their dates, not their names, and not that the statement is signed with
    /// the key of the first. [`certificate_binding`](Self::certificate_binding)
    /// says whether the issuer signed that they belong to the statement, and
    /// [`verify_with_certificates`](Self::verify_with_certificates) checks all of it.
    #[must_use]
    pub fn certificates(&self) -> Vec<&[u8]> {
        chain(self.cose.protected(), self.cose.unprotected()).unwrap_or_default()
    }

    /// How the issuer's signature covers the
    /// [certificates](Self::certificates); `None` if there are none.
    #[must_use]
    pub fn certificate_binding(&self) -> Option<CertificateBinding> {
        let (protected, unprotected) = (self.cose.protected(), self.cose.unprotected());
        if protected.get(cose::X5CHAIN).is_some() {
            Some(CertificateBinding::Signed)
        } else if unprotected.get(cose::X5CHAIN).is_none() {
            None
        } else if protected.get(cose::X5T).is_some() {
            Some(CertificateBinding::Hash)
        } else {
            Some(CertificateBinding::None)
        }
    }

    /// The hash algorithm and the digest, if the statement is a hash envelope;
    /// `None` if its payload is content.
    ///
    /// # Errors
    ///
    /// It is a hash envelope without a digest: [`Category::Header`] if the
    /// payload is not in the statement or has not the length of the hash, and
    /// [`Category::Unsupported`] if this crate does not have the algorithm.
    pub fn hash_envelope(&self) -> Result<Option<(HashAlgorithm, &[u8])>, Error> {
        hash_envelope(self.cose.protected(), self.cose.payload())
    }
}

fn hash_envelope<'a>(
    protected: &Map,
    payload: Option<&'a [u8]>,
) -> Result<Option<(HashAlgorithm, &'a [u8])>, Error> {
    let Some(Value::Int(number)) = protected.get(cose::PAYLOAD_HASH_ALG) else {
        return Ok(None);
    };
    let rule = "the hash algorithm of the envelope is not supported";
    let hash =
        HashAlgorithm::from_number(*number).ok_or(Error::new(Category::Unsupported, rule))?;
    let digest = payload.ok_or(header("the payload is not in the statement"))?;
    if digest.len() != hash.digest_len() {
        return Err(header("the payload has not the length of its hash algorithm"));
    }
    Ok(Some((hash, digest)))
}

/// How a signature covers the certificates beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateBinding {
    /// They are in the protected header, all signed.
    Signed,
    /// They are in the unprotected header, and the protected one has the hash
    /// of the first (`x5t`), which was compared. The others are not signed.
    Hash,
    /// Nothing that is signed says that they belong to the statement.
    None,
}

/// A [`Statement`] whose signature is checked: the holder of
/// [`key`](Self::key) signed it.
///
/// It exists only after that check, so a function that takes one cannot get
/// an unchecked statement by mistake.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct VerifiedStatement<'a> {
    statement: &'a Statement,
    cose: VerifiedCose<'a>,
    path: Option<CertificatePath>,
}

impl<'a> VerifiedStatement<'a> {
    /// Who makes the statement (`iss`). That the key is the issuer's is the
    /// caller's knowledge, not that of this crate.
    #[must_use]
    pub fn issuer(&self) -> &'a str {
        self.statement.issuer()
    }

    /// What the statement is about (`sub`).
    #[must_use]
    pub fn subject(&self) -> &'a str {
        self.statement.subject()
    }

    /// When the issuer says it made the statement (`iat`), in seconds since
    /// 1970.
    #[must_use]
    pub const fn issued_at(&self) -> Option<i64> {
        self.statement.issued_at()
    }

    /// The payload that was signed, whether it is in the statement or not.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.cose.payload()
    }

    /// As [`Statement::hash_envelope`], also for a payload that is kept apart.
    ///
    /// # Errors
    ///
    /// Those of [`Statement::hash_envelope`].
    pub fn hash_envelope(&self) -> Result<Option<(HashAlgorithm, &'a [u8])>, Error> {
        hash_envelope(self.statement.cose.protected(), Some(self.cose.payload()))
    }

    /// The key that verifies the signature.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        self.cose.key()
    }

    /// The path of certificates that says whose key it is. `None` if the caller
    /// gave the key.
    #[must_use]
    pub const fn certificate_path(&self) -> Option<&CertificatePath> {
        self.path.as_ref()
    }

    /// The algorithm under which the signature verified, as the protected
    /// header states it.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.cose.algorithm()
    }

    /// The log entry: see [`CoseStatement::entry`].
    #[must_use]
    pub fn entry(&self) -> Hash {
        self.statement.cose.entry()
    }

    /// The statement, with all its headers and claims.
    #[must_use]
    pub const fn statement(&self) -> &'a Statement {
        self.statement
    }
}

impl TryFrom<CoseStatement> for Statement {
    type Error = Error;

    fn try_from(cose: CoseStatement) -> Result<Self, Error> {
        if cose.has_tagged_time() {
            return Err(claims("iat is in a CBOR tag, which RFC 8392 section 2 leaves out"));
        }
        let (issuer, subject, issued_at) = check_scitt(cose.protected(), cose.unprotected())?;
        Ok(Self { cose, issuer, subject, issued_at })
    }
}

/// Checks what RFC 9943 and RFC 9995 require of the headers. Returns `iss`,
/// `sub` and `iat`.
fn check_scitt(protected: &Map, unprotected: &Map) -> Result<(String, String, Option<i64>), Error> {
    for label in [cose::VDS, cose::VDP] {
        if protected.get(label).is_some() || unprotected.get(label).is_some() {
            return Err(header("a receipt is not a statement"));
        }
    }
    check_types(protected)?;
    check_types(unprotected)?;
    check_hash_envelope(protected, unprotected)?;

    let Some(Value::Map(found)) = protected.get(cose::CWT_CLAIMS) else {
        return Err(claims("the protected header has no map of CWT claims"));
    };
    let text = |label, rule| match found.get(label) {
        Some(Value::Text(text)) if !text.is_empty() => Ok(text.clone()),
        _ => Err(claims(rule)),
    };
    let issuer = text(ISS, "the claims have no issuer")?;
    let subject = text(SUB, "the claims have no subject")?;
    let issued_at = match found.get(IAT) {
        None => None,
        Some(Value::Int(seconds)) => Some(*seconds),
        Some(_) => return Err(claims("iat is not an integer")),
    };

    let certified = protected.get(cose::X5T).is_some() || protected.get(cose::X5CHAIN).is_some();
    if certified && !(is_uri(&issuer) && issuer.chars().count() <= MAX_URI_CHARS) {
        return Err(claims("with a certificate the issuer is a URI of at most 8192 characters"));
    }
    if !certified && protected.get(cose::KID).is_none() {
        return Err(header("the protected header has no kid, x5t or x5chain"));
    }
    check_certificate_hash(protected, unprotected)?;
    Ok((issuer, subject, issued_at))
}

/// Checks the types of the headers that this crate knows.
fn check_types(map: &Map) -> Result<(), Error> {
    for label in [cose::CONTENT_TYPE, cose::TYP, cose::PREIMAGE_CONTENT_TYPE] {
        match map.get(label) {
            None | Some(Value::Text(_) | Value::Int(0..)) => {}
            Some(_) => return Err(header("a content type is not a text or an unsigned integer")),
        }
    }
    if !matches!(map.get(cose::KID), None | Some(Value::Bytes(_))) {
        return Err(header("kid is not a byte string"));
    }
    if !matches!(map.get(cose::PAYLOAD_LOCATION), None | Some(Value::Text(_))) {
        return Err(header("payload-location is not a text"));
    }
    if !matches!(map.get(cose::PAYLOAD_HASH_ALG), None | Some(Value::Int(_))) {
        return Err(header("payload-hash-alg is not an integer"));
    }
    Ok(())
}

/// The rules of RFC 9995 section 4.
fn check_hash_envelope(protected: &Map, unprotected: &Map) -> Result<(), Error> {
    let hints = [cose::PREIMAGE_CONTENT_TYPE, cose::PAYLOAD_LOCATION];
    if unprotected.get(cose::PAYLOAD_HASH_ALG).is_some()
        || hints.iter().any(|label| unprotected.get(*label).is_some())
    {
        return Err(header("a hash envelope header is not in the protected header"));
    }
    if protected.get(cose::PAYLOAD_HASH_ALG).is_none() {
        if hints.iter().any(|label| protected.get(*label).is_some()) {
            return Err(header("a hash envelope header is there without payload-hash-alg"));
        }
    } else if [protected, unprotected].iter().any(|map| map.get(cose::CONTENT_TYPE).is_some()) {
        return Err(header("a hash envelope has no content type"));
    }
    Ok(())
}

/// The certificates of `x5chain`, whichever header it is in.
fn chain<'a>(protected: &'a Map, unprotected: &'a Map) -> Result<Vec<&'a [u8]>, Error> {
    let found = protected.get(cose::X5CHAIN).or_else(|| unprotected.get(cose::X5CHAIN));
    let bytes = |value: &'a Value| match value {
        Value::Bytes(certificate) => Ok(certificate.as_slice()),
        _ => Err(header("a certificate is not a byte string")),
    };
    match found {
        None => Ok(Vec::new()),
        Some(Value::Array(certificates)) if certificates.len() >= 2 => {
            certificates.iter().map(bytes).collect()
        }
        Some(Value::Array(_)) => Err(header("x5chain is an array of fewer than two certificates")),
        Some(one) => Ok(vec![bytes(one)?]),
    }
}

/// Checks the form of `x5chain` and `x5t`, and that they name the same
/// certificate.
fn check_certificate_hash(protected: &Map, unprotected: &Map) -> Result<(), Error> {
    let chain = chain(protected, unprotected)?;
    let (algorithm, hash) = match protected.get(cose::X5T) {
        None => return Ok(()),
        Some(Value::Array(pair)) => match pair.as_slice() {
            [algorithm @ (Value::Int(_) | Value::Text(_)), Value::Bytes(hash)] => (algorithm, hash),
            _ => return Err(header("x5t is not a hash algorithm and a hash")),
        },
        Some(_) => return Err(header("x5t is not an array")),
    };
    let Some(algorithm) = known_hash(algorithm) else {
        if chain.is_empty() {
            return Ok(());
        }
        let rule = "x5t has a hash that cannot be compared with the certificate";
        return Err(Error::new(Category::Unsupported, rule));
    };
    if hash.len() != algorithm.digest_len() {
        return Err(header("x5t has not the length of its hash algorithm"));
    }
    if chain.first().is_some_and(|first| *hash != algorithm.digest(first)) {
        return Err(header("x5t is not the hash of the first certificate"));
    }
    Ok(())
}

/// The hash algorithm that `value` names, if this crate has it.
fn known_hash(value: &Value) -> Option<HashAlgorithm> {
    match value {
        Value::Int(number) => HashAlgorithm::from_number(*number),
        _ => None,
    }
}

/// True for a scheme, a colon, and at least one more character, all of them
/// characters that [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986.html)
/// allows.
fn is_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    let mut rest_ok = !rest.is_empty();
    let mut bytes = rest.bytes();
    while let Some(byte) = bytes.next() {
        rest_ok &= match byte {
            b'%' => (0..2).all(|_| bytes.next().is_some_and(|b| b.is_ascii_hexdigit())),
            _ => byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&byte),
        };
    }
    scheme_ok && rest_ok
}

/// The rules of a service that logs hashes only: no content, and little room
/// to hide any.
///
/// A client can check a statement before it sends it. Such a service has the
/// same rules, perhaps with other limits. They look at the form: a digest can
/// still be a text of 32 bytes, and a subject can still name a person.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashOnlyProfile {
    /// The longest statement in bytes, without its unprotected header:
    /// 49,152.
    pub max_statement_len: usize,
    /// The longest issuer in characters: 512.
    pub max_issuer_chars: usize,
    /// The longest subject in characters: 256.
    pub max_subject_chars: usize,
    /// The longest `typ` and content type in characters: 127.
    pub max_type_chars: usize,
    /// The longest `kid` in bytes: 64.
    pub max_key_id_len: usize,
    /// The most certificates: 4.
    pub max_certificates: usize,
}

impl Default for HashOnlyProfile {
    fn default() -> Self {
        Self {
            max_statement_len: 49_152,
            max_issuer_chars: 512,
            max_subject_chars: 256,
            max_type_chars: 127,
            max_key_id_len: 64,
            max_certificates: 4,
        }
    }
}

/// Which rule of a [`HashOnlyProfile`] a statement breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProfileError {
    /// The statement is not a hash envelope: its payload is content.
    ContentPayload,
    /// The hash of the payload, or that of a certificate (`x5t`), is not
    /// SHA-256, SHA-384 or SHA-512.
    HashAlgorithm,
    /// The payload is not in the statement.
    PayloadMissing,
    /// The payload has not the length of a digest.
    DigestLength,
    /// The protected header has a label that is not allowed.
    HeaderNotAllowed,
    /// There is a claim other than `iss`, `sub` and `iat`.
    ClaimNotAllowed,
    /// The unprotected header has something other than receipts.
    UnprotectedNotAllowed,
    /// The issuer or the subject is too long.
    ClaimLength,
    /// The issuer or the subject has a control character.
    ClaimCharacter,
    /// A content type, `typ` or `kid` is too long.
    HeaderLength,
    /// There are too many certificates.
    Certificates,
    /// The statement is too long.
    StatementLength,
}

impl ProfileError {
    /// The word for this rule, for example `content-payload`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContentPayload => "content-payload",
            Self::HashAlgorithm => "hash-algorithm",
            Self::PayloadMissing => "payload-missing",
            Self::DigestLength => "digest-length",
            Self::HeaderNotAllowed => "header-not-allowed",
            Self::ClaimNotAllowed => "claim-not-allowed",
            Self::UnprotectedNotAllowed => "unprotected-not-allowed",
            Self::ClaimLength => "claim-length",
            Self::ClaimCharacter => "claim-character",
            Self::HeaderLength => "header-length",
            Self::Certificates => "certificates",
            Self::StatementLength => "statement-length",
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ProfileError {}

impl HashOnlyProfile {
    /// Checks a statement.
    ///
    /// # Errors
    ///
    /// The first rule that it breaks.
    pub fn check(&self, statement: &Statement) -> Result<(), ProfileError> {
        let cose = statement.cose();
        let protected = cose.protected();
        let Some(Value::Int(hash)) = protected.get(cose::PAYLOAD_HASH_ALG) else {
            return Err(ProfileError::ContentPayload);
        };
        let hash = HashAlgorithm::from_number(*hash).ok_or(ProfileError::HashAlgorithm)?;
        let payload = cose.payload().ok_or(ProfileError::PayloadMissing)?;
        if payload.len() != hash.digest_len() {
            return Err(ProfileError::DigestLength);
        }
        let only = |map: &Map, allowed: &[i64]| {
            cose::numbers(map).all(|label| label.is_some_and(|label| allowed.contains(&label)))
        };
        let headers = [
            cose::ALG,
            cose::KID,
            cose::CWT_CLAIMS,
            cose::TYP,
            cose::X5CHAIN,
            cose::X5T,
            cose::PAYLOAD_HASH_ALG,
            cose::PREIMAGE_CONTENT_TYPE,
        ];
        if !only(protected, &headers) {
            return Err(ProfileError::HeaderNotAllowed);
        }
        if let Some(Value::Array(hash)) = protected.get(cose::X5T) {
            if hash.first().and_then(known_hash).is_none() {
                return Err(ProfileError::HashAlgorithm);
            }
        }
        if !only(statement.claims(), &[ISS, SUB, IAT]) {
            return Err(ProfileError::ClaimNotAllowed);
        }
        if !only(cose.unprotected(), &[cose::RECEIPTS]) {
            return Err(ProfileError::UnprotectedNotAllowed);
        }
        self.check_lengths(statement)
    }

    fn check_lengths(&self, statement: &Statement) -> Result<(), ProfileError> {
        let protected = statement.cose().protected();
        let (issuer, subject) = (statement.issuer(), statement.subject());
        if issuer.chars().count() > self.max_issuer_chars
            || subject.chars().count() > self.max_subject_chars
        {
            return Err(ProfileError::ClaimLength);
        }
        if issuer.chars().chain(subject.chars()).any(char::is_control) {
            return Err(ProfileError::ClaimCharacter);
        }
        let too_long = |label| match protected.get(label) {
            Some(Value::Text(text)) => text.chars().count() > self.max_type_chars,
            Some(Value::Bytes(bytes)) => bytes.len() > self.max_key_id_len,
            _ => false,
        };
        if [cose::TYP, cose::PREIMAGE_CONTENT_TYPE, cose::KID].into_iter().any(too_long) {
            return Err(ProfileError::HeaderLength);
        }
        if statement.certificates().len() > self.max_certificates {
            return Err(ProfileError::Certificates);
        }
        if statement.cose().registered_form().len() > self.max_statement_len {
            return Err(ProfileError::StatementLength);
        }
        Ok(())
    }
}
