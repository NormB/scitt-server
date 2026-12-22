// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The backend on `aws-lc-rs`.

use aws_lc_rs::digest::{Context, SHA256, SHA384, SHA512};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87,
    ParsedPublicKey, VerificationAlgorithm,
};

use super::KeyError;
use crate::key::KeyType;
use crate::statement::HashAlgorithm;

pub(super) fn hash(algorithm: HashAlgorithm, parts: &[&[u8]], out: &mut [u8]) {
    let mut context = Context::new(match algorithm {
        HashAlgorithm::Sha256 => &SHA256,
        HashAlgorithm::Sha384 => &SHA384,
        HashAlgorithm::Sha512 => &SHA512,
    });
    for part in parts {
        context.update(part);
    }
    out.copy_from_slice(context.finish().as_ref());
}

#[derive(Clone)]
pub(crate) struct VerifyingKey(ParsedPublicKey);

impl VerifyingKey {
    pub(crate) fn new(key_type: KeyType, bytes: &[u8]) -> Result<Self, KeyError> {
        let algorithm: &'static dyn VerificationAlgorithm = match key_type {
            KeyType::P256 => &ECDSA_P256_SHA256_FIXED,
            KeyType::P384 => &ECDSA_P384_SHA384_FIXED,
            KeyType::Ed25519 => &ED25519,
            KeyType::MlDsa44 => &ML_DSA_44,
            KeyType::MlDsa65 => &ML_DSA_65,
            KeyType::MlDsa87 => &ML_DSA_87,
        };
        ParsedPublicKey::new(algorithm, bytes).map(Self).map_err(|_| KeyError::Invalid)
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.0.verify_sig(message, signature).is_ok()
    }
}
