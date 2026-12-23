// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The backend on OpenSSL 3.5 or later.
//!
//! It uses the calls that go through a provider, so that a FIPS provider is
//! used if OpenSSL is configured with one. `openssl::sha` does not.

use std::sync::LazyLock;

use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{PKey, Public};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::RsaPssSaltlen;

use super::{KeyError, Scheme};
use crate::key::KeyType;
use crate::statement::HashAlgorithm;

/// OpenSSL without SHA-2 is broken, or a FIPS provider that failed its tests.
/// To go on would be wrong, and no caller can do anything about it.
const NO_SHA2: &str = "OpenSSL has no working SHA-2";

/// Refuses a library older than 3.5, the first one with ML-DSA. A program that
/// was built with a newer one can still meet an older one when it runs.
pub(super) fn check_version() -> Result<(), KeyError> {
    if openssl::version::number() < 0x3050_0000 { Err(KeyError::Outdated) } else { Ok(()) }
}

/// The SHA-256 of `parts`, one after the other.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    // Fetched once, because a log makes very many hashes of 65 bytes.
    static SHA256: LazyLock<Md> =
        LazyLock::new(|| Md::fetch(None, "SHA2-256", None).expect(NO_SHA2));
    let hash = || {
        let mut context = MdCtx::new()?;
        context.digest_init(&SHA256)?;
        for part in parts {
            context.digest_update(part)?;
        }
        let mut out = [0; 32];
        context.digest_final(&mut out)?;
        Ok::<_, ErrorStack>(out)
    };
    hash().expect(NO_SHA2)
}

#[derive(Clone)]
pub(crate) struct Hasher(openssl::hash::Hasher);

impl Hasher {
    pub(crate) fn new(algorithm: HashAlgorithm) -> Self {
        let digest = match algorithm {
            HashAlgorithm::Sha256 => MessageDigest::sha256(),
            HashAlgorithm::Sha384 => MessageDigest::sha384(),
            HashAlgorithm::Sha512 => MessageDigest::sha512(),
        };
        Self(openssl::hash::Hasher::new(digest).expect(NO_SHA2))
    }

    pub(crate) fn update(&mut self, part: &[u8]) {
        self.0.update(part).expect(NO_SHA2);
    }

    pub(crate) fn finish(mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0.finish().expect(NO_SHA2));
    }
}

#[derive(Clone)]
pub(crate) struct VerifyingKey {
    key_type: KeyType,
    key: PKey<Public>,
}

impl VerifyingKey {
    pub(crate) fn new(key_type: KeyType, bytes: &[u8]) -> Result<Self, KeyError> {
        check_version()?;
        let key = match key_type.spki_prefix() {
            Some(prefix) => PKey::public_key_from_der(&[prefix, bytes].concat()),
            None => Rsa::public_key_from_der_pkcs1(bytes).and_then(PKey::from_rsa),
        };
        Ok(Self { key_type, key: key.map_err(|_| KeyError::Invalid)? })
    }

    pub(crate) fn verify(&self, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool {
        // An error is a signature that OpenSSL cannot even read.
        self.check(scheme, message, signature).unwrap_or(false)
    }

    fn check(&self, scheme: Scheme, message: &[u8], signature: &[u8]) -> Result<bool, ErrorStack> {
        let der;
        let (digest, signature) = match self.key_type {
            KeyType::P256 | KeyType::P384 => {
                der = ecdsa_to_der(signature)?;
                (ecdsa_digest(self.key_type), der.as_slice())
            }
            KeyType::Rsa => (Some(rsa_digest(scheme)), signature),
            _ => (None, signature),
        };
        let mut context = MdCtx::new()?;
        let key_context = context.digest_verify_init(digest, &self.key)?;
        match scheme {
            Scheme::Usual => {}
            Scheme::RsaPkcs1 | Scheme::RsaPkcs1Sha384 | Scheme::RsaPkcs1Sha512 => {
                key_context.set_rsa_padding(Padding::PKCS1)?;
            }
            Scheme::RsaPss(hash) => {
                // As long as the hash: 32, 48 or 64 bytes.
                let salt = match hash {
                    HashAlgorithm::Sha256 => 32,
                    HashAlgorithm::Sha384 => 48,
                    HashAlgorithm::Sha512 => 64,
                };
                key_context.set_rsa_padding(Padding::PKCS1_PSS)?;
                key_context.set_rsa_mgf1_md(rsa_digest(scheme))?;
                key_context.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt))?;
            }
        }
        context.digest_verify(message, signature)
    }
}

/// The hash of an RSA signature.
fn rsa_digest(scheme: Scheme) -> &'static MdRef {
    match scheme {
        Scheme::RsaPss(HashAlgorithm::Sha384) | Scheme::RsaPkcs1Sha384 => Md::sha384(),
        Scheme::RsaPss(HashAlgorithm::Sha512) | Scheme::RsaPkcs1Sha512 => Md::sha512(),
        _ => Md::sha256(),
    }
}

/// The hash of an ECDSA signature: as long as the curve.
pub(super) fn ecdsa_digest(key_type: KeyType) -> Option<&'static MdRef> {
    match key_type {
        KeyType::P256 => Some(Md::sha256()),
        KeyType::P384 => Some(Md::sha384()),
        _ => None,
    }
}

/// r and s in the form that OpenSSL reads.
fn ecdsa_to_der(signature: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let (r, s) = signature.split_at(signature.len() / 2);
    EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?.to_der()
}
