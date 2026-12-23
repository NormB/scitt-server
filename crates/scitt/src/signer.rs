// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Private keys: made, read, written and used. Only with the feature
//! `signer`, which is off by default.
//!
//! Nothing else in this crate needs a private key. A caller whose key is in a
//! token or in another process signs the bytes that
//! [`Unsigned::to_be_signed`](crate::statement::Unsigned::to_be_signed) and
//! its like hand out, or implements [`Signer`](crate::signing::Signer), and does
//! not need this module.
//!
//! ```
//! use scitt::key::{Algorithm, KeyType};
//! use scitt::signer::SigningKey;
//! use scitt::statement::{Draft, HashAlgorithm, Statement};
//!
//! let key = SigningKey::generate(KeyType::P256)?;
//! let hash = HashAlgorithm::Sha256;
//! let digest = hash.digest(b"the content, which stays here");
//! let unsigned = Draft::hash_envelope("https://issuer.example", "urn:example:1", hash, &digest)?
//!     .key(key.public_key())
//!     .prepare(Algorithm::Es256)?;
//! let statement = unsigned.sign(&key)?;
//! Statement::read(&statement)?.verify(key.public_key())?;
//! # Ok::<(), scitt::Error>(())
//! ```
//!
//! # What the caller must do
//!
//! This module opens no file. Whoever stores a key makes the file readable
//! for its owner only **before** the key is in it, and never writes over
//! another one. A copy that the caller makes of a private key, such as the text
//! that was read from a file, is the caller's to erase.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::crypto::{self, KeyError};
use crate::key::{Algorithm, KeyType, PublicKey};
use crate::{Category, Error};

/// The longest PEM text of a private key that is read, in bytes.
const MAX_PEM_LEN: usize = 16_384;

// In two parts, so that a search for private keys does not find this file.
const BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
const END: &str = concat!("-----END ", "PRIVATE KEY-----");

/// The characters in a line of PEM.
const LINE_LEN: usize = 64;

const fn key(rule: &'static str) -> Error {
    Error::new(Category::Key, rule)
}

/// A private key with its public key.
///
/// It is erased from memory when it is dropped, and `Debug` shows the public
/// key only.
pub struct SigningKey {
    private: crypto::SigningKey,
    public: PublicKey,
}

impl SigningKey {
    /// A new key, from the random numbers of the cryptographic library.
    ///
    /// # Errors
    ///
    /// [`Category::Unsupported`] if keys of this type cannot be made, and
    /// [`Category::Key`] if the library has no random numbers.
    pub fn generate(key_type: KeyType) -> Result<Self, Error> {
        let private = crypto::SigningKey::generate(key_type)
            .map_err(|error| error.error("the key could not be made"))?;
        Self::new(key_type, private)
    }

    /// A key in a PEM text: one block `PRIVATE KEY`, not encrypted, as
    /// `openssl genpkey` writes it. The key says itself of which type it is.
    /// An ML-DSA key can be a seed, an expanded key, or both
    /// ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-6)).
    ///
    /// # Errors
    ///
    /// [`Category::Limit`] for more than 16,384 bytes. [`Category::Key`] if
    /// the text is not exactly one such block, if the key is of no type that
    /// this module has, or if a public key beside it is not its own.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        if pem.len() > MAX_PEM_LEN {
            return Err(Error::new(Category::Limit, "the private key is too long"));
        }
        let body = pem
            .trim()
            .strip_prefix(BEGIN)
            .and_then(|rest| rest.strip_suffix(END))
            .ok_or(key("the text is not one PEM block of a private key"))?;
        let mut base64 = Zeroizing::new(Vec::with_capacity(body.len()));
        base64.extend(body.bytes().filter(|byte| !byte.is_ascii_whitespace()));
        // As long as it can get, so that no copy is left behind.
        let mut der = Zeroizing::new(Vec::with_capacity(base64.len()));
        STANDARD.decode_vec(&*base64, &mut der).map_err(|_| key("the PEM block is not base64"))?;
        let stated = stated_public_key(&der)?;
        let mut read = Err(KeyError::Invalid);
        for key_type in KeyType::FIXED {
            read = crypto::SigningKey::from_pkcs8(key_type, &der).map(|found| (key_type, found));
            if !matches!(read, Err(KeyError::Invalid | KeyError::Unsupported)) {
                break;
            }
        }
        let (key_type, private) = read.map_err(|error| match error {
            KeyError::Outdated => error.error(""),
            _ => key("the private key is of no type that is supported, or damaged"),
        })?;
        let found = Self::new(key_type, private)?;
        if stated.is_some_and(|stated| stated != found.public.as_raw()) {
            return Err(key("the public key beside the private key is another one"));
        }
        Ok(found)
    }

    fn new(key_type: KeyType, private: crypto::SigningKey) -> Result<Self, Error> {
        let public = PublicKey::from_raw(key_type, private.raw_public_key())?;
        Ok(Self { private, public })
    }

    /// The key as [`from_pkcs8_pem`](Self::from_pkcs8_pem) reads it. **Whoever
    /// reads this text can sign.**
    ///
    /// An ML-DSA key is written as its seed.
    ///
    /// # Errors
    ///
    /// [`Category::Key`] for an ML-DSA key that was read without its seed.
    pub fn to_pkcs8_pem(&self) -> Result<PrivatePem, Error> {
        let der = self
            .private
            .to_pkcs8()
            .map_err(|_| key("the key cannot be written: it was read without its seed"))?;
        let der: &[u8] = der.as_ref();
        // `encode_string` would leave a copy on the stack.
        let mut base64 = Zeroizing::new(vec![0; der.len().div_ceil(3) * 4]);
        STANDARD.encode_slice(der, &mut base64).map_err(|_| key("the key cannot be written"))?;
        let lines = base64.len().div_ceil(LINE_LEN);
        let len = BEGIN.len() + 1 + base64.len() + lines + END.len() + 1;
        let mut pem = Zeroizing::new(String::with_capacity(len));
        pem.push_str(BEGIN);
        pem.push('\n');
        for line in base64.chunks(LINE_LEN) {
            pem.extend(line.iter().map(|byte| char::from(*byte)));
            pem.push('\n');
        }
        pem.push_str(END);
        pem.push('\n');
        // Otherwise the text has moved, and left a copy.
        debug_assert_eq!(pem.len(), len, "the length was known");
        Ok(PrivatePem(pem))
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Signs `message` in the one way that keys of this type have, which for
    /// ECDSA gives r and s, not the DER form.
    ///
    /// A statement or a receipt has a function of its own that also compares
    /// the algorithm:
    /// [`Unsigned::sign`](crate::statement::Unsigned::sign) and
    /// [`UnsignedReceipt::sign`](crate::receipt::UnsignedReceipt::sign).
    ///
    /// # Errors
    ///
    /// [`Category::Signature`] if the cryptographic library fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.private
            .sign(message)
            .map_err(|_| Error::new(Category::Signature, "the signature could not be made"))
    }

    /// [`sign`](Self::sign), if the key is one for `algorithm`.
    pub(crate) fn sign_as(&self, algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.public.check_algorithm(algorithm)?;
        self.sign(message)
    }
}

/// The public key that a PKCS #8 text states after the private one
/// ([RFC 5958](https://www.rfc-editor.org/rfc/rfc5958.html#section-2)), if it
/// does. An error if `der` is not one such structure and nothing after it.
///
/// AWS-LC compares this key for some types only, and ignores what follows the
/// structure.
fn stated_public_key(der: &[u8]) -> Result<Option<&[u8]>, Error> {
    let parts = || {
        let (0x30, whole, []) = der_item(der)? else { return None };
        let (0x02, _version, rest) = der_item(whole)? else { return None };
        let (0x30, _algorithm, rest) = der_item(rest)? else { return None };
        let (0x04, _private_key, rest) = der_item(rest)? else { return None };
        match der_item(rest) {
            Some((0xa0, _attributes, after)) => Some(after),
            _ => Some(rest),
        }
    };
    let error = key("the PEM block is not one PKCS #8 private key");
    let rest = parts().ok_or(error)?;
    if rest.is_empty() {
        return Ok(None);
    }
    // A bit string starts with the number of bits that do not count.
    match der_item(rest) {
        Some((0x81, [0, public @ ..], [])) => Ok(Some(public)),
        _ => Err(error),
    }
}

/// The tag and the content of the first DER item, and what follows it.
pub(crate) fn der_item(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, len, rest) = match bytes {
        [tag, len @ 0..=0x7f, rest @ ..] | [tag, 0x81, len, rest @ ..] => {
            (*tag, usize::from(*len), rest)
        }
        [tag, 0x82, high, low, rest @ ..] => {
            (*tag, usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// Shows the public key.
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").field("public", &self.public).finish_non_exhaustive()
    }
}

/// A private key as a PEM text. It is erased from memory when it is dropped,
/// and `Debug` does not show it.
pub struct PrivatePem(Zeroizing<String>);

impl PrivatePem {
    /// The text, which ends with a line feed.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PrivatePem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivatePem(..)")
    }
}
