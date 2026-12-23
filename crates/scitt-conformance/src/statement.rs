// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The statement that the service accepts, and the ones that it has to refuse.

use ciborium::Value;
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm};

use crate::cbor::{self, Sign1};

const ALG: i64 = 1;
const KID: i64 = 4;
const CWT_CLAIMS: i64 = 15;
const SUB: i64 = 2;

/// In the range for private use of the COSE registry, so nobody has it.
const NO_ALGORITHM: i64 = -70_000;

/// What signs statements that the service accepts.
#[derive(Debug)]
pub(crate) struct Issuer {
    pub(crate) key: SigningKey,
    pub(crate) name: String,
    pub(crate) subject: String,
    /// In DER, the issuer's first.
    pub(crate) certificates: Vec<Vec<u8>>,
}

impl Issuer {
    /// A new statement about nothing: the digest is that of `content`.
    pub(crate) fn statement(&self, content: &[u8]) -> Result<Vec<u8>, String> {
        let algorithm = match self.key.public_key().key_type() {
            KeyType::P256 => Algorithm::Es256,
            KeyType::P384 => Algorithm::Es384,
            KeyType::Ed25519 => Algorithm::Ed25519,
            KeyType::MlDsa65 => Algorithm::MlDsa65,
            KeyType::MlDsa87 => Algorithm::MlDsa87,
            _ => return Err("no statement is signed with a key of this type".to_owned()),
        };
        let hash = HashAlgorithm::Sha256;
        let draft = Draft::hash_envelope(&self.name, &self.subject, hash, &hash.digest(content));
        draft
            .map(|draft| {
                if self.certificates.is_empty() {
                    draft.key(self.key.public_key())
                } else {
                    draft.certificates(self.certificates.clone())
                }
            })
            .and_then(|draft| draft.prepare(algorithm)?.sign(&self.key))
            .map_err(|error| error.to_string())
    }

    /// `statement` with another protected header, signed again.
    fn sign_again(&self, statement: &Sign1, header: Vec<(Value, Value)>) -> Option<Vec<u8>> {
        let protected = cbor::write(&Value::Map(header));
        let mut statement = Sign1 { protected, ..statement.clone() };
        statement.signature = self.key.sign(&statement.to_be_signed()).ok()?;
        Some(statement.write())
    }
}

/// A statement, and the form in which it is an entry.
#[derive(Debug)]
pub(crate) struct Statement {
    pub(crate) bytes: Vec<u8>,
    parts: Sign1,
}

impl Statement {
    pub(crate) fn read(bytes: Vec<u8>) -> Result<Self, String> {
        let parts = Sign1::read(&bytes)?;
        parts.header()?;
        Ok(Self { bytes, parts })
    }

    /// The statement with an empty unprotected header, as RFC 9943 section 6.3
    /// puts it into the log.
    pub(crate) fn registered_form(&self) -> Vec<u8> {
        Sign1 { unprotected: Vec::new(), ..self.parts.clone() }.write()
    }

    pub(crate) const fn has_payload(&self) -> bool {
        self.parts.payload.is_some()
    }

    /// With one bit of the signature changed.
    pub(crate) fn with_other_signature(&self) -> Vec<u8> {
        let mut parts = self.parts.clone();
        let middle = parts.signature.len() / 2;
        match parts.signature.get_mut(middle) {
            Some(byte) => *byte ^= 1,
            None => parts.signature.push(0),
        }
        parts.write()
    }

    pub(crate) fn without_payload(&self) -> Vec<u8> {
        Sign1 { payload: None, ..self.parts.clone() }.write()
    }

    /// With an algorithm that does not exist, and the old signature.
    pub(crate) fn with_unknown_algorithm(&self) -> Vec<u8> {
        let mut header = self.header_without(ALG);
        header.insert(0, (ALG.into(), NO_ALGORITHM.into()));
        Sign1 { protected: cbor::write(&Value::Map(header)), ..self.parts.clone() }.write()
    }

    /// Statements with a good signature and without a header that RFC 9943
    /// requires, each with a name of what is missing.
    pub(crate) fn without_headers(&self, issuer: &Issuer) -> Vec<(&'static str, Vec<u8>)> {
        let mut found = Vec::new();
        let mut add = |name, header| {
            found.extend(issuer.sign_again(&self.parts, header).map(|bytes| (name, bytes)));
        };
        add("without CWT claims", self.header_without(CWT_CLAIMS));
        let mut header = self.header_without(-1);
        for (label, value) in &mut header {
            if let (true, Value::Map(claims)) = (*label == Value::from(CWT_CLAIMS), value) {
                claims.retain(|(claim, _)| *claim != Value::from(SUB));
            }
        }
        add("without a subject", header);
        if issuer.certificates.is_empty() {
            add("without a kid or a certificate", self.header_without(KID));
        }
        found
    }

    fn header_without(&self, label: i64) -> Vec<(Value, Value)> {
        let mut header = self.parts.header().unwrap_or_default();
        header.retain(|(name, _)| *name != Value::from(label));
        header
    }
}
