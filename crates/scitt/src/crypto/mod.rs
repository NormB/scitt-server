// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The one place that calls a cryptographic library.
//!
//! A backend is a module with these items:
//!
//! ```text
//! struct Hasher;            // Clone, Send, Sync
//! Hasher::new(algorithm: HashAlgorithm) -> Hasher;
//! Hasher::update(&mut self, part: &[u8]);
//! Hasher::finish(self, out: &mut [u8]);
//! struct VerifyingKey;      // Clone, Send, Sync
//! VerifyingKey::new(key_type: KeyType, bytes: &[u8]) -> Result<VerifyingKey, KeyError>;
//! VerifyingKey::verify(&self, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool;
//! ```
//!
//! `out` has the length of the hash. `bytes` has the length of the key type;
//! for RSA it is an `RSAPublicKey` in DER with numbers that were checked. A
//! backend without a key type says so with [`KeyError::Unsupported`]. It never
//! uses another one instead.

#[cfg(not(feature = "aws-lc"))]
compile_error!("scitt needs a cryptographic library: turn on the feature aws-lc");

#[cfg(feature = "aws-lc")]
#[path = "aws_lc.rs"]
mod backend;

pub(crate) use backend::{Hasher, VerifyingKey};

use crate::statement::HashAlgorithm;

/// How a key signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// In the one way that keys of its type have. For ECDSA that is with the
    /// hash as long as the curve, and for ML-DSA with an empty context.
    Usual,
    /// RSA with PSS: SHA-256, also in MGF1, and a salt of 32 bytes.
    RsaPss,
    /// RSA with PKCS #1 v1.5 and SHA-256.
    RsaPkcs1,
}

/// Why a backend does not take a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyError {
    /// The backend does not have the algorithm.
    #[expect(dead_code, reason = "aws-lc-rs has every key type")]
    Unsupported,
    /// The bytes are not a key of this type.
    Invalid,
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
