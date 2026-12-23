// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Keys that are somewhere else: docs/spec.md, section 3.8.

mod common;

use std::cell::RefCell;
use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use common::{ALGORITHMS, STATEMENT_ALGORITHMS, key_pair};
use scitt::Category;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{InclusionProof, LogClaims, Receipt, TrustedLog, UnsignedReceipt};
use scitt::signer::{Signer, ecdsa_from_der};
use scitt::statement::{Draft, HashAlgorithm, Statement, Unsigned};

#[derive(Debug, PartialEq)]
enum DeviceError {
    /// The user took the card out.
    NoCard,
    Rule(Category),
}

impl From<scitt::Error> for DeviceError {
    fn from(error: scitt::Error) -> Self {
        Self::Rule(error.category())
    }
}

type Sign<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, DeviceError>;

/// A key behind an interface of its own.
struct Device<'a> {
    key: PublicKey,
    sign: Sign<'a>,
    /// What it was asked to sign.
    asked: RefCell<Vec<(Algorithm, Vec<u8>)>>,
}

impl<'a> Device<'a> {
    fn new(key: &PublicKey, sign: Sign<'a>) -> Self {
        Self { key: key.clone(), sign, asked: RefCell::default() }
    }
}

impl Signer for Device<'_> {
    type Error = DeviceError;

    fn public_key(&self) -> &PublicKey {
        &self.key
    }

    fn sign_as(&self, algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>, DeviceError> {
        self.asked.borrow_mut().push((algorithm, message.to_vec()));
        (self.sign)(message)
    }
}

impl fmt::Debug for Device<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.key.fmt(f)
    }
}

fn statement(key: &PublicKey, algorithm: Algorithm) -> Unsigned {
    let draft = Draft::hash_envelope("i", "s", HashAlgorithm::Sha256, &[7; 32]).expect("a draft");
    draft.key(key).prepare(algorithm).expect("a statement")
}

fn receipt(key: &PublicKey, algorithm: Algorithm) -> UnsignedReceipt {
    let proof = InclusionProof::new(0, 2, vec![[1; 32]]);
    let claims = LogClaims::new("log", "s", 1);
    UnsignedReceipt::new(&[7; 32], &proof, &claims, key, algorithm).expect("a receipt")
}

/// LIB-290: each algorithm, with the bytes that the caller would get.
#[test]
fn a_device_signs_statements_and_receipts() {
    for algorithm in STATEMENT_ALGORITHMS {
        let (pair, key) = key_pair(algorithm);
        let sign = |message: &[u8]| Ok(pair.sign(message));
        let device = Device::new(&key, &sign);
        let unsigned = statement(&key, algorithm);
        let bytes = unsigned.sign_with(&device).expect("a statement");
        assert!(Statement::read(&bytes).expect("a statement").verify(&key).is_ok());
        let mut expected = vec![(algorithm, unsigned.to_be_signed())];
        if ALGORITHMS.contains(&algorithm) {
            let unsigned = receipt(&key, algorithm);
            let bytes = unsigned.sign_with(&device).expect("a receipt");
            let log = TrustedLog::with_key(key.clone());
            assert!(Receipt::read(&bytes).expect("a receipt").verify(&[7; 32], &log).is_ok());
            expected.push((algorithm, unsigned.to_be_signed()));
        }
        assert_eq!(*device.asked.borrow(), expected, "{algorithm:?}");
    }
}

/// LIB-291: what comes back is checked.
#[test]
fn a_wrong_signature_is_not_used() {
    for algorithm in ALGORITHMS {
        let (pair, key) = key_pair(algorithm);
        let (other, _) = key_pair(algorithm);
        let hashed = |message: &[u8]| Ok(pair.sign(&HashAlgorithm::Sha256.digest(message)));
        let by_another = |message: &[u8]| Ok(other.sign(message));
        let short = |message: &[u8]| Ok(pair.sign(message)[1..].to_vec());
        let long = |message: &[u8]| Ok([pair.sign(message), vec![0]].concat());
        let nothing = |_: &[u8]| Ok(Vec::new());
        let wrong: [(&str, Sign); 5] = [
            ("the hash was signed", &hashed),
            ("another key", &by_another),
            ("a byte is missing", &short),
            ("a byte too many", &long),
            ("nothing", &nothing),
        ];
        for (name, sign) in wrong {
            let device = Device::new(&key, sign);
            let refused = Err(DeviceError::Rule(Category::Signature));
            let signed = statement(&key, algorithm).sign_with(&device);
            assert_eq!(signed, refused, "{algorithm:?}: {name}");
            let signed = receipt(&key, algorithm).sign_with(&device);
            assert_eq!(signed, refused, "{algorithm:?}: {name}");
        }
    }
}

/// LIB-291: a person at a smart card is not asked for nothing.
#[test]
fn a_device_with_a_key_of_another_type_is_not_asked() {
    let (_, key) = key_pair(Algorithm::Es256);
    let sign = |_: &[u8]| panic!("it was asked");
    let device = Device::new(&key, &sign);
    // An Ed25519 signature is as long as one with P-256.
    let signed = statement(&key, Algorithm::Ed25519).sign_with(&device);
    assert_eq!(signed, Err(DeviceError::Rule(Category::Key)));
}

/// LIB-291, LIB-276: a receipt or a statement that names one key and is signed
/// with another could never be verified.
#[test]
fn only_the_key_that_is_named_signs() {
    for algorithm in ALGORITHMS {
        let (_, named) = key_pair(algorithm);
        let (pair, key) = key_pair(algorithm);
        let asked = |_: &[u8]| panic!("it was asked");
        let device = Device::new(&key, &asked);
        let refused = Err(DeviceError::Rule(Category::Key));
        assert_eq!(receipt(&named, algorithm).sign_with(&device), refused, "{algorithm:?}");
        assert_eq!(statement(&named, algorithm).sign_with(&device), refused, "{algorithm:?}");

        // A `kid` that the caller chose can stand for any key.
        let sign = |message: &[u8]| Ok(pair.sign(message));
        let device = Device::new(&key, &sign);
        let draft = Draft::hash_envelope("i", "s", HashAlgorithm::Sha256, &[7; 32]);
        let draft = draft.expect("a draft").key(&named).key_id(b"my key");
        let signed = draft.prepare(algorithm).expect("a statement").sign_with(&device);
        let signed = signed.expect("a statement");
        assert!(Statement::read(&signed).expect("a statement").verify(&key).is_ok());
    }
}

#[test]
fn the_error_of_the_device_comes_through() {
    let (_, key) = key_pair(Algorithm::MlDsa65);
    let sign = |_: &[u8]| Err(DeviceError::NoCard);
    let signed = statement(&key, Algorithm::MlDsa65).sign_with(&Device::new(&key, &sign));
    assert_eq!(signed, Err(DeviceError::NoCard));
}

/// LIB-292: DER as another library writes it. Among 300 signatures are some
/// with numbers that are shorter than the curve's.
#[test]
fn der_signatures_become_r_and_s() {
    for (algorithm, signing) in [
        (Algorithm::Es256, &ECDSA_P256_SHA256_ASN1_SIGNING),
        (Algorithm::Es384, &ECDSA_P384_SHA384_ASN1_SIGNING),
    ] {
        let pair = EcdsaKeyPair::generate(signing).expect("a key");
        let key = PublicKey::from_raw(algorithm.key_type(), pair.public_key().as_ref());
        let key = key.expect("a public key");
        for number in 0..300_u16 {
            let message = number.to_be_bytes();
            let der = pair.sign(&SystemRandom::new(), &message).expect("a signature");
            let signature = ecdsa_from_der(algorithm.key_type(), der.as_ref()).expect("DER");
            assert_eq!(key.verify(algorithm, &message, &signature), Ok(()), "{number}");
        }
    }
}

/// LIB-292: one DER form for each signature.
#[test]
fn der_that_is_not_one_ecdsa_signature_is_refused() {
    let number =
        |bytes: &[u8]| [&[2, u8::try_from(bytes.len()).expect("a short number")], bytes].concat();
    let der = |parts: &[u8]| {
        [&[0x30, u8::try_from(parts.len()).expect("a short signature")], parts].concat()
    };
    let two = |r: &[u8], s: &[u8]| der(&[number(r), number(s)].concat());
    let short = [&[0; 31][..], &[1], &[0; 30], &[0x80, 2]].concat();
    assert_eq!(ecdsa_from_der(KeyType::P256, &two(&[1], &[0, 0x80, 2])), Ok(short));

    let largest = [&[0][..], &[0xff; 32]].concat();
    assert!(ecdsa_from_der(KeyType::P256, &two(&largest, &largest)).is_ok());
    let good = two(&[1], &[2]);
    for (name, wrong) in [
        ("nothing", Vec::new()),
        ("r and s", vec![1; 64]),
        ("a zero", two(&[0], &[1])),
        ("an empty number", two(&[], &[1])),
        ("a negative number", two(&[1], &[0x80])),
        ("a zero too many", two(&[0, 1], &[1])),
        ("33 bytes", two(&[1; 33], &[1])),
        ("one number", der(&number(&[1]))),
        ("three numbers", der(&number(&[1]).repeat(3))),
        ("a byte after it", [&good[..], &[0]].concat()),
        ("a byte less", good[..good.len() - 1].to_vec()),
        ("a longer form of the length", [&[0x30, 0x81], &good[1..]].concat()),
        ("another type", [&[0x31], &good[1..]].concat()),
    ] {
        let error = ecdsa_from_der(KeyType::P256, &wrong).expect_err(name);
        assert_eq!(error.category(), Category::Signature, "{name}");
    }
    let error = ecdsa_from_der(KeyType::Ed25519, &good).expect_err("not ECDSA");
    assert_eq!(error.category(), Category::Unsupported);
}
