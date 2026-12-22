// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The one place that calls a cryptographic library.
//!
//! A backend is a module with these items:
//!
//! ```text
//! fn hash(algorithm: HashAlgorithm, parts: &[&[u8]], out: &mut [u8]);
//! struct VerifyingKey;      // Clone, Send, Sync
//! VerifyingKey::new(key_type: KeyType, bytes: &[u8]) -> Result<VerifyingKey, KeyError>;
//! VerifyingKey::verify(&self, message: &[u8], signature: &[u8]) -> bool;
//! ```
//!
//! `out` has the length of the hash, and `bytes` that of the key type. A
//! backend without a key type says so with [`KeyError::Unsupported`]. It never
//! uses another one instead.

#[cfg(not(feature = "aws-lc"))]
compile_error!("scitt needs a cryptographic library: turn on the feature aws-lc");

#[cfg(feature = "aws-lc")]
#[path = "aws_lc.rs"]
mod backend;

pub(crate) use backend::VerifyingKey;

use crate::statement::HashAlgorithm;

/// Why a backend does not take a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyError {
    /// The backend does not have the algorithm.
    #[expect(dead_code, reason = "aws-lc-rs has every key type")]
    Unsupported,
    /// The bytes are not a key of this type.
    Invalid,
}

/// The hash of `content`.
pub(crate) fn hash(algorithm: HashAlgorithm, content: &[u8]) -> Vec<u8> {
    let mut out = vec![0; algorithm.digest_len()];
    backend::hash(algorithm, &[content], &mut out);
    out
}

/// The SHA-256 of `parts`, one after the other.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    backend::hash(HashAlgorithm::Sha256, parts, &mut out);
    out
}
