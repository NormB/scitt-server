// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Private keys in `aws-lc-rs`, which erases them when they are dropped.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::pkcs8::Document;
use aws_lc_rs::rand::{self, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
    ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
};

use super::{KeyError, SignerError};
use crate::key::KeyType;

pub(crate) enum SigningKey {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    MlDsa(PqdsaKeyPair),
}

/// How the library names a key type.
enum Kind {
    Ecdsa(&'static EcdsaSigningAlgorithm),
    Ed25519,
    MlDsa(&'static PqdsaSigningAlgorithm),
}

const fn kind(key_type: KeyType) -> Result<Kind, KeyError> {
    Ok(match key_type {
        KeyType::P256 => Kind::Ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING),
        KeyType::P384 => Kind::Ecdsa(&ECDSA_P384_SHA384_FIXED_SIGNING),
        KeyType::Ed25519 => Kind::Ed25519,
        KeyType::MlDsa44 => Kind::MlDsa(&ML_DSA_44_SIGNING),
        KeyType::MlDsa65 => Kind::MlDsa(&ML_DSA_65_SIGNING),
        KeyType::MlDsa87 => Kind::MlDsa(&ML_DSA_87_SIGNING),
        KeyType::Rsa => return Err(KeyError::Unsupported),
    })
}

pub(crate) fn random(out: &mut [u8]) -> Result<(), KeyError> {
    rand::fill(out).map_err(|_| KeyError::Invalid)
}

impl SigningKey {
    pub(crate) fn generate(key_type: KeyType) -> Result<Self, KeyError> {
        let failed = |_: Unspecified| KeyError::Invalid;
        match kind(key_type)? {
            Kind::Ecdsa(algorithm) => {
                EcdsaKeyPair::generate(algorithm).map(Self::Ecdsa).map_err(failed)
            }
            Kind::Ed25519 => Ed25519KeyPair::generate().map(Self::Ed25519).map_err(failed),
            Kind::MlDsa(algorithm) => {
                PqdsaKeyPair::generate(algorithm).map(Self::MlDsa).map_err(failed)
            }
        }
    }

    pub(crate) fn from_pkcs8(key_type: KeyType, der: &[u8]) -> Result<Self, KeyError> {
        let key = match kind(key_type)? {
            Kind::Ecdsa(algorithm) => EcdsaKeyPair::from_pkcs8(algorithm, der).map(Self::Ecdsa),
            Kind::Ed25519 => Ed25519KeyPair::from_pkcs8(der).map(Self::Ed25519),
            Kind::MlDsa(algorithm) => PqdsaKeyPair::from_pkcs8(algorithm, der).map(Self::MlDsa),
        };
        key.map_err(|_| KeyError::Invalid)
    }

    /// PKCS #8, version 1. The result is erased when it is dropped.
    pub(crate) fn to_pkcs8(&self) -> Result<Document, SignerError> {
        match self {
            Self::Ecdsa(pair) => pair.to_pkcs8v1(),
            Self::Ed25519(pair) => pair.to_pkcs8v1(),
            Self::MlDsa(pair) => pair.to_pkcs8v1(),
        }
        .map_err(|_| SignerError)
    }

    pub(crate) fn raw_public_key(&self) -> &[u8] {
        match self {
            Self::Ecdsa(pair) => pair.public_key().as_ref(),
            Self::Ed25519(pair) => pair.public_key().as_ref(),
            Self::MlDsa(pair) => pair.public_key().as_ref(),
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        match self {
            Self::Ecdsa(pair) => {
                pair.sign(&SystemRandom::new(), message).map(|found| found.as_ref().to_vec())
            }
            Self::Ed25519(pair) => pair.try_sign(message).map(|found| found.as_ref().to_vec()),
            Self::MlDsa(pair) => {
                let mut signature = vec![0; pair.algorithm().signature_len()];
                pair.sign(message, &mut signature).map(|len| {
                    signature.truncate(len);
                    signature
                })
            }
        }
        .map_err(|_| SignerError)
    }
}
