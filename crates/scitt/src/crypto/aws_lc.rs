// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The backend on `aws-lc-rs`.

use aws_lc_rs::digest::{Context, SHA256, SHA384, SHA512};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87,
    ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256, VerificationAlgorithm,
};

use super::{KeyError, Scheme};
use crate::key::KeyType;
use crate::statement::HashAlgorithm;

#[derive(Clone)]
pub(crate) struct Hasher(Context);

impl Hasher {
    pub(crate) fn new(algorithm: HashAlgorithm) -> Self {
        Self(Context::new(match algorithm {
            HashAlgorithm::Sha256 => &SHA256,
            HashAlgorithm::Sha384 => &SHA384,
            HashAlgorithm::Sha512 => &SHA512,
        }))
    }

    pub(crate) fn update(&mut self, part: &[u8]) {
        self.0.update(part);
    }

    pub(crate) fn finish(self, out: &mut [u8]) {
        out.copy_from_slice(self.0.finish().as_ref());
    }
}

/// The SHA-256 of `parts`, one after the other.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Hasher::new(HashAlgorithm::Sha256);
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0; 32];
    hasher.finish(&mut out);
    out
}

#[derive(Clone)]
pub(crate) enum VerifyingKey {
    Usual(ParsedPublicKey),
    /// A parsed key belongs to one scheme here, so an RSA key is there twice.
    Rsa {
        pss: ParsedPublicKey,
        pkcs1: ParsedPublicKey,
    },
}

impl VerifyingKey {
    pub(crate) fn new(key_type: KeyType, bytes: &[u8]) -> Result<Self, KeyError> {
        let parse = |algorithm: &'static dyn VerificationAlgorithm| {
            ParsedPublicKey::new(algorithm, bytes).map_err(|_| KeyError::Invalid)
        };
        Ok(Self::Usual(match key_type {
            KeyType::P256 => parse(&ECDSA_P256_SHA256_FIXED)?,
            KeyType::P384 => parse(&ECDSA_P384_SHA384_FIXED)?,
            KeyType::Ed25519 => parse(&ED25519)?,
            KeyType::MlDsa44 => parse(&ML_DSA_44)?,
            KeyType::MlDsa65 => parse(&ML_DSA_65)?,
            KeyType::MlDsa87 => parse(&ML_DSA_87)?,
            KeyType::Rsa => {
                return Ok(Self::Rsa {
                    pss: parse(&RSA_PSS_2048_8192_SHA256)?,
                    pkcs1: parse(&RSA_PKCS1_2048_8192_SHA256)?,
                });
            }
        }))
    }

    pub(crate) fn verify(&self, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool {
        match (self, scheme) {
            (Self::Usual(key), Scheme::Usual)
            | (Self::Rsa { pss: key, .. }, Scheme::RsaPss)
            | (Self::Rsa { pkcs1: key, .. }, Scheme::RsaPkcs1) => {
                key.verify_sig(message, signature).is_ok()
            }
            _ => false,
        }
    }
}
