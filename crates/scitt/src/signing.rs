// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Signatures of a key that this crate does not see: one in a key management
//! service, a hardware security module or a smart card.
//!
//! [`Signer`] is what a caller implements for such a key. This crate gives it
//! the bytes to sign, checks the signature with the public key, and only then
//! uses it. How the bytes get to the key is the caller's: nothing here starts a
//! process or opens a connection.
//!
//! ```
//! use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
//! use scitt::Error;
//! use scitt::key::{Algorithm, KeyType, PublicKey};
//! use scitt::signing::Signer;
//! use scitt::statement::{Draft, HashAlgorithm, Statement};
//!
//! /// Stands for a device.
//! struct Device(Ed25519KeyPair, PublicKey);
//!
//! impl Signer for Device {
//!     type Error = Error;
//!
//!     fn public_key(&self) -> &PublicKey {
//!         &self.1
//!     }
//!
//!     fn sign_as(&self, _algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>, Error> {
//!         Ok(self.0.sign(message).as_ref().to_vec())
//!     }
//! }
//!
//! let pair = Ed25519KeyPair::generate()?;
//! let key = PublicKey::from_raw(KeyType::Ed25519, pair.public_key().as_ref())?;
//! let device = Device(pair, key);
//!
//! let hash = HashAlgorithm::Sha256;
//! let digest = hash.digest(b"the content, which stays here");
//! let unsigned = Draft::hash_envelope("https://issuer.example", "urn:example:1", hash, &digest)?
//!     .key(device.public_key())
//!     .prepare(Algorithm::Ed25519)?;
//! let statement = unsigned.sign_with(&device)?;
//! Statement::read(&statement)?.verify(device.public_key())?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What is signed
//!
//! The message is the whole `Sig_structure` of
//! [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4), and
//! **no hash of it**. What the signer does with it depends on the algorithm:
//!
//! | Algorithm | How | Signature |
//! |---|---|---|
//! | ES256, ESP256 | ECDSA with P-256 over the SHA-256 of the message | r and s, 32 bytes each |
//! | ES384, ESP384 | ECDSA with P-384 over the SHA-384 of the message | r and s, 48 bytes each |
//! | Ed25519 | Ed25519 of [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html), not Ed25519ph | 64 bytes |
//! | ML-DSA-65, ML-DSA-87 | `ML-DSA.Sign` of [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), algorithm 2, with an empty context; not `HashML-DSA` | 3309 or 4627 bytes |
//! | PS256 | RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a salt of 32 bytes | As long as the modulus |
//! | RS256 | RSASSA-PKCS1-v1\_5 with SHA-256 | The same |
//!
//! Many devices give an ECDSA signature in DER: [`ecdsa_from_der`] has the
//! other form. A device that takes only short messages for ML-DSA can be given
//! the message representative µ of FIPS 204, 64 bytes, where || joins bytes:
//!
//! ```text
//! µ = SHAKE256(SHAKE256(public key, 64) || h'0000' || message, 64)
//! ```

use crate::key::{Algorithm, KeyType, PublicKey};
use crate::{Category, Error};

/// Something that signs with one private key, wherever that is.
///
/// With the feature `signer`, `SigningKey` is one.
pub trait Signer {
    /// Why there is no signature. A rule that is broken becomes one, too.
    type Error: From<Error>;

    /// The public key that belongs to the private one.
    fn public_key(&self) -> &PublicKey;

    /// Signs `message`, which is not hashed yet, as the
    /// [table](self#what-is-signed) says.
    ///
    /// It is called only with an algorithm that the
    /// [public key](Self::public_key) is for. The caller checks the signature,
    /// so an implementation does not have to.
    ///
    /// # Errors
    ///
    /// Whatever keeps the signer from signing.
    fn sign_as(&self, algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// A signature of `signer` that verifies with its public key.
pub(crate) fn sign_checked<S: Signer + ?Sized>(
    signer: &S,
    algorithm: Algorithm,
    message: &[u8],
) -> Result<Vec<u8>, S::Error> {
    signer.public_key().check_algorithm(algorithm)?;
    let signature = signer.sign_as(algorithm, message)?;
    signer.public_key().verify(algorithm, message, &signature)?;
    Ok(signature)
}

#[cfg(feature = "signer")]
impl Signer for crate::signer::SigningKey {
    type Error = Error;

    fn public_key(&self) -> &PublicKey {
        self.public_key()
    }

    fn sign_as(&self, algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_as(algorithm, message)
    }
}

/// The ECDSA signature that COSE has, r and s, from the DER form of
/// [RFC 3279](https://www.rfc-editor.org/rfc/rfc3279.html#section-2.2.3) that
/// many devices give.
///
/// # Errors
///
/// [`Category::Unsupported`] if keys of this type do not sign with ECDSA, and
/// [`Category::Signature`] if `der` is not exactly one such structure, or if r
/// or s is 0, negative or longer than the numbers of the curve.
pub fn ecdsa_from_der(key_type: KeyType, der: &[u8]) -> Result<Vec<u8>, Error> {
    let size = match key_type {
        KeyType::P256 => 32,
        KeyType::P384 => 48,
        _ => return Err(Error::new(Category::Unsupported, "only an ECDSA signature has DER")),
    };
    let numbers = || {
        // Both curves stay below the length 128, from where on DER has another
        // form.
        let [0x30, len @ 0..=0x7f, rest @ ..] = der else { return None };
        if usize::from(*len) != rest.len() {
            return None;
        }
        let mut signature = Vec::with_capacity(2 * size);
        let rest = push_number(rest, size, &mut signature)?;
        let rest = push_number(rest, size, &mut signature)?;
        rest.is_empty().then_some(signature)
    };
    numbers().ok_or(Error::new(Category::Signature, "not the DER form of an ECDSA signature"))
}

/// Adds the positive DER integer at the start of `der` to `out`, `size` bytes
/// long. Returns what follows it.
fn push_number<'a>(der: &'a [u8], size: usize, out: &mut Vec<u8>) -> Option<&'a [u8]> {
    let [0x02, len @ 0..=0x7f, rest @ ..] = der else { return None };
    let (number, rest) = rest.split_at_checked(usize::from(*len))?;
    let number = match number {
        // A zero only where the number would be negative without it.
        [0, 0x80..=0xff, ..] => &number[1..],
        [0x01..=0x7f, ..] => number,
        _ => return None,
    };
    out.resize(out.len() + size.checked_sub(number.len())?, 0);
    out.extend_from_slice(number);
    Some(rest)
}
