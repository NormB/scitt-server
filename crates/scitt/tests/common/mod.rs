// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The project's vectors and keys to sign with.
#![allow(dead_code, reason = "each test program uses a part of this")]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    RSA_PKCS1_SHA256, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RsaKeyPair,
    RsaSignatureEncoding,
};
use scitt::key::{Algorithm, KeyType, PublicKey};
use serde_json::Value;

/// A file of docs/vectors.
#[allow(clippy::disallowed_methods, reason = "a test reads its vectors")]
pub fn vectors(name: &str) -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/");
    let text = std::fs::read_to_string(format!("{path}{name}")).expect("the vector file is there");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

/// The cases of a list in a vector file.
pub fn cases<'a>(file: &'a Value, list: &str) -> &'a [Value] {
    let cases = file[list].as_array().expect("a list of cases");
    assert!(!cases.is_empty(), "{list} has cases");
    cases
}

pub fn text<'a>(case: &'a Value, member: &str) -> &'a str {
    case[member].as_str().expect("a text")
}

pub fn bytes(case: &Value, member: &str) -> Vec<u8> {
    hex::decode(text(case, member)).expect("hexadecimal")
}

/// The public key with this name in keys.json.
pub fn vector_key(name: &str) -> PublicKey {
    let file = vectors("keys.json");
    let keys = cases(&file, "keys").iter().chain(cases(&file, "rsa_keys"));
    let found = keys.into_iter().find(|key| text(key, "name") == name);
    PublicKey::from_cose_key(&bytes(found.expect("a known key"), "cose_key")).expect("a key")
}

/// A key to sign with.
pub enum Signer {
    Ecdsa(Box<EcdsaKeyPair>),
    Ed25519(Ed25519KeyPair),
    MlDsa(Box<PqdsaKeyPair>),
    Rsa(Box<RsaKeyPair>, &'static RsaSignatureEncoding),
}

impl Signer {
    pub fn generate(key_type: KeyType) -> Self {
        let ecdsa =
            |algorithm| Self::Ecdsa(Box::new(EcdsaKeyPair::generate(algorithm).expect("a key")));
        let ml_dsa =
            |algorithm| Self::MlDsa(Box::new(PqdsaKeyPair::generate(algorithm).expect("a key")));
        match key_type {
            KeyType::P256 => ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING),
            KeyType::P384 => ecdsa(&ECDSA_P384_SHA384_FIXED_SIGNING),
            KeyType::Ed25519 => Self::Ed25519(Ed25519KeyPair::generate().expect("a key")),
            KeyType::MlDsa44 => ml_dsa(&ML_DSA_44_SIGNING),
            KeyType::MlDsa65 => ml_dsa(&ML_DSA_65_SIGNING),
            KeyType::MlDsa87 => ml_dsa(&ML_DSA_87_SIGNING),
            _ => panic!("a key type without a signer"),
        }
    }

    pub fn rsa(size: KeySize, encoding: &'static RsaSignatureEncoding) -> Self {
        Self::Rsa(Box::new(RsaKeyPair::generate(size).expect("a key")), encoding)
    }

    pub fn raw_public_key(&self) -> &[u8] {
        match self {
            Self::Ecdsa(pair) => pair.public_key().as_ref(),
            Self::Ed25519(pair) => pair.public_key().as_ref(),
            Self::MlDsa(pair) => pair.public_key().as_ref(),
            Self::Rsa(pair, _) => pair.public_key().as_ref(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ecdsa(pair) => {
                pair.sign(&SystemRandom::new(), message).expect("a signature").as_ref().to_vec()
            }
            Self::Ed25519(pair) => pair.sign(message).as_ref().to_vec(),
            Self::MlDsa(pair) => {
                let mut signature = vec![0; pair.algorithm().signature_len()];
                let len = pair.sign(message, &mut signature).expect("a signature");
                signature.truncate(len);
                signature
            }
            Self::Rsa(pair, encoding) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                let random = SystemRandom::new();
                pair.sign(*encoding, &random, message, &mut signature).expect("a signature");
                signature
            }
        }
    }
}

/// A new key pair for `algorithm`.
pub fn key_pair(algorithm: Algorithm) -> (Signer, PublicKey) {
    let signer = match algorithm {
        Algorithm::Ps256 => Signer::rsa(KeySize::Rsa2048, &RSA_PSS_SHA256),
        Algorithm::Ps384 => Signer::rsa(KeySize::Rsa2048, &RSA_PSS_SHA384),
        Algorithm::Ps512 => Signer::rsa(KeySize::Rsa2048, &RSA_PSS_SHA512),
        Algorithm::Rs256 => Signer::rsa(KeySize::Rsa3072, &RSA_PKCS1_SHA256),
        _ => Signer::generate(algorithm.key_type()),
    };
    let key = PublicKey::from_raw(algorithm.key_type(), signer.raw_public_key()).expect("a key");
    (signer, key)
}

/// The result of a check without what it returns.
pub fn passes<T>(result: Result<T, scitt::Error>) -> Result<(), scitt::Error> {
    result.map(|_| ())
}

/// The algorithms with RSA.
pub const RSA_ALGORITHMS: [Algorithm; 4] =
    [Algorithm::Ps256, Algorithm::Ps384, Algorithm::Ps512, Algorithm::Rs256];

/// The algorithms of a statement that this crate writes.
pub const STATEMENT_ALGORITHMS: [Algorithm; 9] = [
    Algorithm::Es256,
    Algorithm::Esp256,
    Algorithm::Es384,
    Algorithm::Esp384,
    Algorithm::Ed25519,
    Algorithm::MlDsa65,
    Algorithm::MlDsa87,
    Algorithm::Ps256,
    Algorithm::Rs256,
];

/// The algorithms of a receipt.
pub const ALGORITHMS: [Algorithm; 7] = [
    Algorithm::Es256,
    Algorithm::Esp256,
    Algorithm::Es384,
    Algorithm::Esp384,
    Algorithm::Ed25519,
    Algorithm::MlDsa65,
    Algorithm::MlDsa87,
];
