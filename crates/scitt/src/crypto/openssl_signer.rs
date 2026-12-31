// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Private keys in OpenSSL, which erases them when they are dropped.

use openssl::bn::BigNumContext;
use openssl::ec::PointConversionForm;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::md_ctx::MdCtx;
use openssl::nid::Nid;
use openssl::pkey::{self, PKey, Private};
use zeroize::Zeroizing;

use super::backend::{check_version, ecdsa_digest};
use super::{KeyError, SignerError};
use crate::key::KeyType;
use crate::signer::der_item;

/// The length of the seed from which an ML-DSA key is made.
const SEED_LEN: usize = 32;

pub(crate) struct SigningKey {
    key_type: KeyType,
    key: PKey<Private>,
    public: Vec<u8>,
}

/// How OpenSSL names a key type.
enum Kind {
    /// The name of the curve, and its number.
    Ec(&'static str, Nid),
    Ed25519,
    /// The name of the parameter set, and the last byte of its object
    /// identifier.
    MlDsa(pkey::KeyType, u8),
}

const fn kind(key_type: KeyType) -> Result<Kind, KeyError> {
    Ok(match key_type {
        KeyType::P256 => Kind::Ec("prime256v1", Nid::X9_62_PRIME256V1),
        KeyType::P384 => Kind::Ec("secp384r1", Nid::SECP384R1),
        KeyType::Ed25519 => Kind::Ed25519,
        KeyType::MlDsa44 => Kind::MlDsa(pkey::KeyType::ML_DSA_44, 0x11),
        KeyType::MlDsa65 => Kind::MlDsa(pkey::KeyType::ML_DSA_65, 0x12),
        KeyType::MlDsa87 => Kind::MlDsa(pkey::KeyType::ML_DSA_87, 0x13),
        KeyType::Rsa => return Err(KeyError::Unsupported),
    })
}

/// PKCS #8 of an ML-DSA key in the seed form, RFC 9881 section 6.
fn seed_to_pkcs8(set: u8, seed: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut der = Zeroizing::new(Vec::with_capacity(54));
    der.extend_from_slice(b"\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03");
    der.push(set);
    der.extend_from_slice(b"\x04\x22\x80\x20");
    der.extend_from_slice(seed);
    der
}

/// The seed in PKCS #8 as OpenSSL writes it: with the expanded key after it.
/// `None` if there is no seed.
fn seed_of_pkcs8(der: &[u8]) -> Option<&[u8]> {
    let (0x30, whole, []) = der_item(der)? else { return None };
    let (0x02, _version, rest) = der_item(whole)? else { return None };
    let (0x30, _algorithm, rest) = der_item(rest)? else { return None };
    let (0x04, key, _) = der_item(rest)? else { return None };
    let seed = match der_item(key)? {
        (0x80, seed, []) => seed,
        (0x30, both, []) => match der_item(both)? {
            (0x04, seed, _) => seed,
            _ => return None,
        },
        _ => return None,
    };
    (seed.len() == SEED_LEN).then_some(seed)
}

pub(crate) fn random(out: &mut [u8]) -> Result<(), KeyError> {
    check_version()?;
    openssl::rand::rand_priv_bytes(out).map_err(|_| KeyError::Invalid)
}

impl SigningKey {
    pub(crate) fn generate(key_type: KeyType) -> Result<Self, KeyError> {
        check_version()?;
        let failed = |_: ErrorStack| KeyError::Invalid;
        let key = match kind(key_type)? {
            Kind::Ec(curve, _) => PKey::ec_gen(curve).map_err(failed)?,
            Kind::Ed25519 => PKey::generate_ed25519().map_err(failed)?,
            Kind::MlDsa(_, set) => {
                let mut seed = Zeroizing::new([0; SEED_LEN]);
                openssl::rand::rand_priv_bytes(&mut *seed).map_err(failed)?;
                return Self::from_pkcs8(key_type, &seed_to_pkcs8(set, &*seed));
            }
        };
        Self::new(key_type, key)
    }

    pub(crate) fn from_pkcs8(key_type: KeyType, der: &[u8]) -> Result<Self, KeyError> {
        check_version()?;
        let key = PKey::private_key_from_pkcs8(der).map_err(|_| KeyError::Invalid)?;
        let fits = match kind(key_type)? {
            // OpenSSL does not compare the two halves of an EC key itself.
            Kind::Ec(_, curve) => key.ec_key().is_ok_and(|key| {
                key.group().curve_name() == Some(curve) && key.check_key().is_ok()
            }),
            Kind::Ed25519 => key.is_a(pkey::KeyType::ED25519),
            Kind::MlDsa(name, _) => key.is_a(name),
        };
        if fits { Self::new(key_type, key) } else { Err(KeyError::Invalid) }
    }

    fn new(key_type: KeyType, key: PKey<Private>) -> Result<Self, KeyError> {
        let public = raw_public_key(&key).map_err(|_| KeyError::Invalid)?;
        Ok(Self { key_type, key, public })
    }

    /// PKCS #8, version 1. The result is erased when it is dropped.
    pub(crate) fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, SignerError> {
        let der = self.key.private_key_to_pkcs8().map(Zeroizing::new).map_err(|_| SignerError)?;
        match kind(self.key_type) {
            Ok(Kind::MlDsa(_, set)) => {
                let seed = seed_of_pkcs8(&der).ok_or(SignerError)?;
                Ok(seed_to_pkcs8(set, seed))
            }
            _ => Ok(der),
        }
    }

    pub(crate) fn raw_public_key(&self) -> &[u8] {
        &self.public
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.try_sign(message).map_err(|_| SignerError)
    }

    fn try_sign(&self, message: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let mut context = MdCtx::new()?;
        let mut signature = Vec::new();
        context.digest_sign_init(ecdsa_digest(self.key_type), &self.key)?;
        context.digest_sign_to_vec(message, &mut signature)?;
        let half = match self.key_type {
            KeyType::P256 => 32,
            KeyType::P384 => 48,
            _ => return Ok(signature),
        };
        let signature = EcdsaSig::from_der(&signature)?;
        let (r, s) = (signature.r().to_vec_padded(half)?, signature.s().to_vec_padded(half)?);
        Ok([r, s].concat())
    }
}

fn raw_public_key(key: &PKey<Private>) -> Result<Vec<u8>, ErrorStack> {
    let Ok(key) = key.ec_key() else {
        return key.raw_public_key();
    };
    let mut context = BigNumContext::new()?;
    key.public_key().to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut context)
}

#[cfg(test)]
mod tests {
    use super::{SEED_LEN, seed_of_pkcs8, seed_to_pkcs8};

    /// OpenSSL writes this form if its configuration says so.
    #[test]
    fn the_seed_is_found_without_the_expanded_key() {
        let seed = [7; SEED_LEN];
        assert_eq!(seed_of_pkcs8(&seed_to_pkcs8(0x12, &seed)), Some(&seed[..]), "the seed");
    }
}
