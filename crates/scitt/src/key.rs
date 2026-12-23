// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Signature algorithms and public keys.
//!
//! Every algorithm is one of the
//! [Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final)
//! or of [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) (FIPS 204), the
//! post-quantum one. A new user takes [`Algorithm::MlDsa65`], because the
//! signatures of a log have to hold for as long as the log lives. The others
//! are for exchange with programs that do not know ML-DSA, and RSA for issuers
//! who have such a key already.
//!
//! What this crate writes is signed by the caller, over bytes that it hands
//! out. It holds a private key only with the feature `signer`.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::cbor::{self, Map, Value};
use crate::crypto::{self, Scheme, VerifyingKey};
use crate::rsa::{self, Numbers};
use crate::statement::HashAlgorithm;
use crate::{Category, Error};

/// The type of a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyType {
    /// An ECDSA key on the curve P-256.
    P256,
    /// An ECDSA key on the curve P-384.
    P384,
    /// An Ed25519 key.
    Ed25519,
    /// An ML-DSA-44 key. Only witnesses of checkpoints use it, no
    /// [`Algorithm`].
    MlDsa44,
    /// An ML-DSA-65 key.
    MlDsa65,
    /// An ML-DSA-87 key.
    MlDsa87,
    /// An RSA key of 2048 to 8192 bits. It signs statements only.
    Rsa,
}

impl KeyType {
    /// Whether signatures by this key are post-quantum: true for ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) only.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => true,
            Self::P256 | Self::P384 | Self::Ed25519 | Self::Rsa => false,
        }
    }

    /// The length of the raw key in bytes. `None` for RSA, where keys differ.
    const fn key_len(self) -> Option<usize> {
        Some(match self {
            Self::P256 => 65,
            Self::P384 => 97,
            Self::Ed25519 => 32,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::Rsa => return None,
        })
    }

    /// The lengths that a signature can have, in bytes. For ECDSA that is the
    /// length of r and s together, not of the DER form.
    const fn signature_lens(self) -> std::ops::RangeInclusive<usize> {
        let len = match self {
            Self::P256 | Self::Ed25519 => 64,
            Self::P384 => 96,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::Rsa => return rsa::MODULUS_LEN,
        };
        len..=len
    }

    /// The DER encoding of a `SubjectPublicKeyInfo` up to the raw key. It has
    /// one form only, since every length in it is fixed. `None` for RSA, where
    /// it is not.
    pub(crate) const fn spki_prefix(self) -> Option<&'static [u8]> {
        Some(match self {
            Self::Rsa => return None,
            Self::P256 => {
                b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
                  \x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00"
            }
            Self::P384 => {
                b"\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
                  \x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00"
            }
            Self::Ed25519 => b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00",
            Self::MlDsa44 => {
                b"\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\
                  \x03\x82\x05\x21\x00"
            }
            Self::MlDsa65 => {
                b"\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\
                  \x03\x82\x07\xa1\x00"
            }
            Self::MlDsa87 => {
                b"\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\
                  \x03\x82\x0a\x21\x00"
            }
        })
    }

    /// Refuses a signature of another length.
    pub(crate) fn check_signature_len(self, signature: &[u8]) -> Result<(), Error> {
        if self.signature_lens().contains(&signature.len()) {
            Ok(())
        } else {
            Err(Error::new(Category::Signature, "the signature has the wrong length"))
        }
    }

    /// The types with raw keys of one length.
    pub(crate) const FIXED: [Self; 6] =
        [Self::P256, Self::P384, Self::Ed25519, Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];
}

/// A signature algorithm of COSE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// `ES256`, -7: ECDSA with SHA-256, here with a P-256 key only.
    Es256,
    /// `ESP256`, -9: the same signature as [`Es256`](Self::Es256), under the
    /// number that also names the curve
    /// ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)).
    Esp256,
    /// `ES384`, -35: ECDSA with SHA-384, here with a P-384 key only.
    Es384,
    /// `ESP384`, -51: the same signature as [`Es384`](Self::Es384), under the
    /// number that also names the curve.
    Esp384,
    /// `Ed25519`, -19.
    Ed25519,
    /// `EdDSA`, -8: the older number, here with an Ed25519 key only. It is
    /// deprecated, so it is read and not written.
    EdDsa,
    /// `ML-DSA-65`, -49 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
    MlDsa65,
    /// `ML-DSA-87`, -50.
    MlDsa87,
    /// `PS256`, -37: RSA with PSS, SHA-256 and a salt of 32 bytes
    /// ([RFC 8230](https://www.rfc-editor.org/rfc/rfc8230.html)). For
    /// statements only.
    Ps256,
    /// `PS384`, -38: RSA with PSS, SHA-384 and a salt of 48 bytes. Statements
    /// of others have it: it is read and not written.
    Ps384,
    /// `PS512`, -39: RSA with PSS, SHA-512 and a salt of 64 bytes. It is read
    /// and not written.
    Ps512,
    /// `RS256`, -257: RSA with PKCS #1 v1.5 and SHA-256
    /// ([RFC 8812](https://www.rfc-editor.org/rfc/rfc8812.html)). For
    /// statements only.
    ///
    /// Prefer [`Ps256`](Self::Ps256): the registry lists this one as not
    /// recommended. Use one key with one of the two only.
    Rs256,
}

impl Algorithm {
    const ALL: [Self; 12] = [
        Self::Es256,
        Self::Esp256,
        Self::Es384,
        Self::Esp384,
        Self::Ed25519,
        Self::EdDsa,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Rs256,
    ];

    /// The number in the header `alg`.
    #[must_use]
    pub const fn number(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Esp256 => -9,
            Self::Es384 => -35,
            Self::Esp384 => -51,
            Self::Ed25519 => -19,
            Self::EdDsa => -8,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
            Self::Ps256 => -37,
            Self::Ps384 => -38,
            Self::Ps512 => -39,
            Self::Rs256 => -257,
        }
    }

    /// The algorithm with this number, if this crate has it.
    #[must_use]
    pub fn from_number(number: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.number() == number)
    }

    /// Refuses an algorithm that is only read.
    pub(crate) const fn check_writable(self) -> Result<(), Error> {
        match self {
            Self::EdDsa => {
                let rule = "EdDSA is deprecated: Ed25519 has its own number";
                Err(Error::new(Category::Unsupported, rule))
            }
            Self::Ps384 | Self::Ps512 => {
                let rule = "PS384 and PS512 are only read: PS256 is the one to write";
                Err(Error::new(Category::Unsupported, rule))
            }
            _ => Ok(()),
        }
    }

    /// The type of the keys that this algorithm uses.
    #[must_use]
    pub const fn key_type(self) -> KeyType {
        match self {
            Self::Es256 | Self::Esp256 => KeyType::P256,
            Self::Es384 | Self::Esp384 => KeyType::P384,
            Self::Ed25519 | Self::EdDsa => KeyType::Ed25519,
            Self::MlDsa65 => KeyType::MlDsa65,
            Self::MlDsa87 => KeyType::MlDsa87,
            Self::Ps256 | Self::Ps384 | Self::Ps512 | Self::Rs256 => KeyType::Rsa,
        }
    }

    /// Whether signatures by this algorithm are post-quantum: true for ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) only.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        self.key_type().is_post_quantum()
    }

    const fn scheme(self) -> Scheme {
        match self {
            Self::Ps256 => Scheme::RsaPss(HashAlgorithm::Sha256),
            Self::Ps384 => Scheme::RsaPss(HashAlgorithm::Sha384),
            Self::Ps512 => Scheme::RsaPss(HashAlgorithm::Sha512),
            Self::Rs256 => Scheme::RsaPkcs1,
            _ => Scheme::Usual,
        }
    }

    /// Refuses an algorithm that is for statements only.
    pub(crate) const fn check_for_receipt(self) -> Result<(), Error> {
        match self.key_type() {
            KeyType::Rsa => {
                Err(Error::new(Category::Unsupported, "a receipt is not signed with RSA"))
            }
            _ => Ok(()),
        }
    }
}

/// A public key.
#[derive(Clone)]
pub struct PublicKey {
    key_type: KeyType,
    raw: Vec<u8>,
    /// For an RSA key, the numbers in `raw`.
    rsa: Option<Numbers>,
    verifying: VerifyingKey,
    /// `kid` and `alg` as a COSE key stated them.
    stated_id: Option<Vec<u8>>,
    stated_alg: Option<i64>,
}

/// The members of a COSE key.
mod member {
    pub(super) const KTY: i64 = 1;
    pub(super) const KID: i64 = 2;
    pub(super) const ALG: i64 = 3;
    pub(super) const KEY_OPS: i64 = 4;
    /// `crv` of OKP and EC2, `pub` of AKP.
    pub(super) const CRV_OR_PUB: i64 = -1;
    pub(super) const X: i64 = -2;
    pub(super) const Y: i64 = -3;
    /// The private part of OKP and EC2.
    pub(super) const D: i64 = -4;
    /// The private part of AKP.
    pub(super) const PRIV: i64 = -2;
    /// The modulus and the exponent of RSA.
    pub(super) const N: i64 = -1;
    pub(super) const E: i64 = -2;
    /// The private parts of RSA.
    pub(super) const RSA_PRIVATE: std::ops::RangeInclusive<i64> = -12..=-3;
}

/// The key types of COSE.
mod kty {
    pub(super) const OKP: i64 = 1;
    pub(super) const EC2: i64 = 2;
    pub(super) const RSA: i64 = 3;
    pub(super) const AKP: i64 = 7;
}

const ML_DSA_44: i64 = -48;

/// The operation "verify" in `key_ops`.
const VERIFY: i64 = 2;

/// The y coordinates, without the sign bit, of the Ed25519 points of small
/// order. Under such a key anybody can make a signature for every message.
const SMALL_ORDER: [[u8; 32]; 5] = [
    // 0 and 1.
    [0; 32],
    {
        let mut one = [0; 32];
        one[0] = 1;
        one
    },
    // p - 1.
    {
        let mut y = P_25519;
        y[0] -= 1;
        y
    },
    // The two of order 8.
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
];

/// The prime 2^255 - 19, the lowest byte first.
const P_25519: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// False for an Ed25519 key of small order, and for one whose y coordinate is
/// not below the prime. Cryptographic libraries differ on these, so it is
/// decided here.
fn is_strong_ed25519(raw: &[u8]) -> bool {
    let mut y = [0; 32];
    y.copy_from_slice(raw);
    y[31] &= 0x7f;
    let below_p = y.iter().rev().lt(P_25519.iter().rev());
    below_p && !SMALL_ORDER.contains(&y)
}

const RSA_RULE: &str = "the RSA key has not an odd modulus of 2048 to 8192 bits and an odd \
                        exponent between 2^16 and 2^33, both in their shortest form";

const fn key(rule: &'static str) -> Error {
    Error::new(Category::Key, rule)
}

impl PublicKey {
    /// A key from its raw bytes.
    ///
    /// | Type | Bytes |
    /// |---|---|
    /// | P-256, P-384 | The uncompressed point: `0x04`, x, y |
    /// | Ed25519 | As in [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) |
    /// | ML-DSA | As in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), algorithm 22 |
    /// | RSA | `RSAPublicKey` in DER, [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) |
    ///
    /// # Errors
    ///
    /// [`Category::Key`] if they are not a key of this type: of another
    /// length, or for ECDSA not a point on the curve. For Ed25519 a key is
    /// refused under which one signature verifies every message, and one that
    /// is not in its shortest form. One that is not on the curve can be taken;
    /// it verifies nothing. [`Category::Unsupported`] if the cryptographic
    /// library of this build does not have the type.
    pub fn from_raw(key_type: KeyType, raw: &[u8]) -> Result<Self, Error> {
        if key_type == KeyType::Rsa {
            let numbers = Numbers::from_der(raw).ok_or(key(RSA_RULE))?;
            return Self::from_rsa(numbers);
        }
        if key_type.key_len() != Some(raw.len()) {
            return Err(key("the key has the wrong length for its type"));
        }
        if matches!(key_type, KeyType::P256 | KeyType::P384) && raw[0] != 0x04 {
            return Err(key("the key is not an uncompressed point"));
        }
        if key_type == KeyType::Ed25519 && !is_strong_ed25519(raw) {
            return Err(key("the Ed25519 key is of small order or not in its one form"));
        }
        Self::new(key_type, raw.to_vec(), None)
    }

    fn from_rsa(numbers: Numbers) -> Result<Self, Error> {
        Self::new(KeyType::Rsa, numbers.to_der(), Some(numbers))
    }

    fn new(key_type: KeyType, raw: Vec<u8>, rsa: Option<Numbers>) -> Result<Self, Error> {
        let verifying = VerifyingKey::new(key_type, &raw)
            .map_err(|error| error.error("the bytes are not a key of this type"))?;
        Ok(Self { key_type, raw, rsa, verifying, stated_id: None, stated_alg: None })
    }

    /// A key as X.509 encodes it: a `SubjectPublicKeyInfo` in DER.
    ///
    /// # Errors
    ///
    /// Those of [`from_raw`](Self::from_raw), and [`Category::Key`] if it is
    /// of no [`KeyType`].
    pub fn from_spki(der: &[u8]) -> Result<Self, Error> {
        let (key_type, raw) = KeyType::FIXED
            .into_iter()
            .find_map(|found| Some((found, der.strip_prefix(found.spki_prefix()?)?)))
            .unzip();
        if let (Some(key_type), Some(raw)) = (key_type, raw) {
            return Self::from_raw(key_type, raw);
        }
        let rule = "the key is of no type that is supported, or in another form";
        Self::from_rsa(Numbers::from_spki(der).ok_or(key(rule))?)
    }

    /// A key in a PEM text, `-----BEGIN PUBLIC KEY-----`, as `openssl pkey
    /// -pubout` writes it.
    ///
    /// # Errors
    ///
    /// Those of [`from_spki`](Self::from_spki), and [`Category::Key`] if the
    /// text is not exactly one such block.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let body = pem
            .trim()
            .strip_prefix("-----BEGIN PUBLIC KEY-----")
            .and_then(|rest| rest.strip_suffix("-----END PUBLIC KEY-----"))
            .ok_or(key("the text is not one PEM block of a public key"))?;
        let base64: String = body.split_ascii_whitespace().collect();
        let der = STANDARD.decode(base64).map_err(|_| key("the PEM block is not base64"))?;
        Self::from_spki(&der)
    }

    /// The key as [`from_spki`](Self::from_spki) reads it.
    #[must_use]
    pub fn to_spki(&self) -> Vec<u8> {
        match (&self.rsa, self.key_type.spki_prefix()) {
            (Some(numbers), _) => numbers.to_spki(),
            (None, prefix) => [prefix.unwrap_or_default(), &self.raw].concat(),
        }
    }

    /// The key as [`from_pem`](Self::from_pem) reads it, with lines of 64
    /// characters.
    #[must_use]
    pub fn to_pem(&self) -> String {
        let base64 = STANDARD.encode(self.to_spki());
        let mut pem = "-----BEGIN PUBLIC KEY-----\n".to_owned();
        for (at, character) in base64.chars().enumerate() {
            if at != 0 && at % 64 == 0 {
                pem.push('\n');
            }
            pem.push(character);
        }
        pem + "\n-----END PUBLIC KEY-----\n"
    }

    /// A COSE key ([RFC 9052 section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7)).
    /// Its `kid` and `alg` are kept, and unknown members are ignored.
    ///
    /// # Errors
    ///
    /// [`Category::Encoding`] if the bytes are not strict CBOR.
    /// [`Category::Key`] or [`Category::Unsupported`] if it is not a whole
    /// public key of a [`KeyType`], if a member has the wrong type, or if the
    /// key has its private part with it or is not one for verifying
    /// (`key_ops`).
    pub fn from_cose_key(bytes: &[u8]) -> Result<Self, Error> {
        match cbor::read(bytes)? {
            Value::Map(map) => Self::from_cose_map(&map),
            _ => Err(key("a COSE key is a map")),
        }
    }

    fn from_cose_map(map: &Map) -> Result<Self, Error> {
        Self::from_known_cose_map(map)?.ok_or(key("the COSE key is of no type that is supported"))
    }

    /// The key in `map`; `None` if it is not a whole key of a type that this
    /// crate has.
    pub(crate) fn from_known_cose_map(map: &Map) -> Result<Option<Self>, Error> {
        let number = |label| match map.get(label) {
            None => Ok(None),
            Some(Value::Int(number)) => Ok(Some(*number)),
            Some(_) => Err(key("kty or alg of the COSE key is not an integer")),
        };
        let kty = number(member::KTY)?;
        let is_private = match kty {
            Some(kty::AKP) => map.get(member::PRIV).is_some(),
            Some(kty::RSA) => member::RSA_PRIVATE.clone().any(|label| map.get(label).is_some()),
            _ => map.get(member::D).is_some(),
        };
        if is_private {
            return Err(key("the COSE key has its private part with it"));
        }
        match map.get(member::KEY_OPS) {
            None => {}
            Some(Value::Array(ops)) if ops.contains(&Value::Int(VERIFY)) => {}
            Some(_) => return Err(key("the COSE key is not one for verifying")),
        }
        let stated_alg = number(member::ALG)?;
        let bytes = |label| match map.get(label) {
            Some(Value::Bytes(bytes)) => Some(bytes.as_slice()),
            _ => None,
        };
        let point = |len: usize| {
            let (x, y) = (bytes(member::X)?, bytes(member::Y)?);
            // A point with one short coordinate gets a wrong length.
            let whole = x.len() == len && y.len() == len;
            Some(if whole { [&[0x04], x, y].concat() } else { Vec::new() })
        };
        let curve = match map.get(member::CRV_OR_PUB) {
            Some(Value::Int(curve)) => Some(*curve),
            _ => None,
        };
        let found = match (kty, curve) {
            (Some(kty::OKP), Some(6)) => {
                bytes(member::X).map(|raw| (KeyType::Ed25519, raw.to_vec()))
            }
            (Some(kty::EC2), Some(1)) => point(32).map(|raw| (KeyType::P256, raw)),
            (Some(kty::EC2), Some(2)) => point(48).map(|raw| (KeyType::P384, raw)),
            (Some(kty::AKP), _) => bytes(member::CRV_OR_PUB).and_then(|raw| {
                let mut types = KeyType::FIXED.into_iter();
                let key_type = types
                    .find(|known| stated_alg.is_some() && known.akp_algorithm() == stated_alg)?;
                Some((key_type, raw.to_vec()))
            }),
            _ => None,
        };
        let mut found = match (found, bytes(member::N), bytes(member::E)) {
            (Some((key_type, raw)), ..) => Self::from_raw(key_type, &raw)?,
            (None, Some(modulus), Some(exponent)) if kty == Some(kty::RSA) => {
                Self::from_rsa(Numbers::new(modulus, exponent).ok_or(key(RSA_RULE))?)?
            }
            _ => return Ok(None),
        };
        found.stated_alg = stated_alg;
        found.stated_id = match map.get(member::KID) {
            None => None,
            Some(Value::Bytes(id)) => Some(id.clone()),
            Some(_) => return Err(key("the kid of the COSE key is not a byte string")),
        };
        Ok(Some(found))
    }

    /// The key as a COSE key in deterministic encoding, with the members that
    /// its type requires and no others.
    #[must_use]
    pub fn to_cose_key(&self) -> Vec<u8> {
        let point = |curve| {
            // The first byte is 0x04, and x and y are equally long.
            let (x, y) = self.raw[1..].split_at(self.raw.len() / 2);
            vec![
                (member::KTY, Value::Int(kty::EC2)),
                (member::CRV_OR_PUB, Value::Int(curve)),
                (member::X, Value::Bytes(x.to_vec())),
                (member::Y, Value::Bytes(y.to_vec())),
            ]
        };
        if let Some(numbers) = &self.rsa {
            let members = vec![
                (member::KTY, Value::Int(kty::RSA)),
                (member::N, Value::Bytes(numbers.modulus.clone())),
                (member::E, Value::Bytes(numbers.exponent.clone())),
            ];
            return Value::Map(Map::sorted(members)).encode();
        }
        let members = match (self.key_type, self.key_type.akp_algorithm()) {
            (_, Some(algorithm)) => vec![
                (member::KTY, Value::Int(kty::AKP)),
                (member::ALG, Value::Int(algorithm)),
                (member::CRV_OR_PUB, Value::Bytes(self.raw.clone())),
            ],
            (KeyType::P256, None) => point(1),
            (KeyType::P384, None) => point(2),
            (_, None) => vec![
                (member::KTY, Value::Int(kty::OKP)),
                (member::CRV_OR_PUB, Value::Int(6)),
                (member::X, Value::Bytes(self.raw.clone())),
            ],
        };
        Value::Map(Map::sorted(members)).encode()
    }

    /// The type of the key.
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// The raw bytes, as [`from_raw`](Self::from_raw) takes them.
    #[must_use]
    pub fn as_raw(&self) -> &[u8] {
        &self.raw
    }

    /// The SHA-256 thumbprint of
    /// [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html).
    #[must_use]
    pub fn thumbprint(&self) -> [u8; 32] {
        crypto::sha256(&[&self.to_cose_key()])
    }

    /// The `kid` that the COSE key stated; the thumbprint for any other key.
    #[must_use]
    pub fn id(&self) -> Vec<u8> {
        self.stated_id.clone().unwrap_or_else(|| self.thumbprint().to_vec())
    }

    /// Checks a signature over `message`.
    ///
    /// # Errors
    ///
    /// [`Category::Key`] if the key is not one for `algorithm`, and
    /// [`Category::Signature`] if the signature does not verify.
    pub fn verify(
        &self,
        algorithm: Algorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.check_algorithm(algorithm)?;
        self.verify_with(algorithm.scheme(), message, signature)
    }

    /// Checks a signature of the one kind that a key of this type makes.
    pub(crate) fn verify_raw(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify_with(Scheme::Usual, message, signature)
    }

    pub(crate) fn verify_with(
        &self,
        scheme: Scheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.key_type.check_signature_len(signature)?;
        // An RSA signature is as long as the modulus.
        let len_ok = self.rsa.as_ref().is_none_or(|key| key.modulus.len() == signature.len());
        if len_ok && self.verifying.verify(scheme, message, signature) {
            Ok(())
        } else {
            Err(Error::new(Category::Signature, "the signature does not verify"))
        }
    }

    pub(crate) fn check_algorithm(&self, algorithm: Algorithm) -> Result<(), Error> {
        if self.key_type != algorithm.key_type() {
            return Err(key("the key is not one for the algorithm"));
        }
        if self.stated_alg.is_some_and(|stated| stated != algorithm.number()) {
            return Err(key("the key is for another algorithm"));
        }
        Ok(())
    }
}

impl KeyType {
    /// The number that a COSE key of the type AKP
    /// ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)) has as its
    /// `alg`. `None` for the types that COSE writes in another way.
    const fn akp_algorithm(self) -> Option<i64> {
        match self {
            Self::MlDsa44 => Some(ML_DSA_44),
            Self::MlDsa65 => Some(Algorithm::MlDsa65.number()),
            Self::MlDsa87 => Some(Algorithm::MlDsa87.number()),
            Self::P256 | Self::P384 | Self::Ed25519 | Self::Rsa => None,
        }
    }
}

/// Two keys are equal if they are the same key, whatever `kid` and `alg` was
/// stated with them.
impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.key_type == other.key_type && self.raw == other.raw
    }
}

impl Eq for PublicKey {}

/// Shows the type and the thumbprint.
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:?} ", self.key_type)?;
        for byte in self.thumbprint() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}
