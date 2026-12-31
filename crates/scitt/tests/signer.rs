// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Private keys: docs/spec.md, section 3.6.
#![cfg(feature = "signer")]

mod common;

use aws_lc_rs::encoding::AsRawBytes as _;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
    ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
    VerificationAlgorithm,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{ALGORITHMS, bytes, cases, text, vectors};
use scitt::Category;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{InclusionProof, LogClaims, Receipt, TrustedLog, UnsignedReceipt};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm, Statement};

const TYPES: [KeyType; 6] = [
    KeyType::P256,
    KeyType::P384,
    KeyType::Ed25519,
    KeyType::MlDsa44,
    KeyType::MlDsa65,
    KeyType::MlDsa87,
];

fn category(result: Result<SigningKey, scitt::Error>) -> Category {
    result.expect_err("no key").category()
}

/// A PEM block. Its label is put together here, so that a search for private
/// keys does not find this file.
fn pem(label: &str, der: &[u8]) -> String {
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", STANDARD.encode(der))
}

/// A DER item with a length below 65,536.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let [high, low] = u16::try_from(content.len()).expect("a short item").to_be_bytes();
    let head = match (high, low) {
        (0, 0..=127) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [head, content].concat()
}

/// PKCS #8 written out by hand: RFC 5958, 5915, 8410 and 9881.
fn pkcs8(kind: &str, private: &[u8], public: Option<&[u8]>) -> Vec<u8> {
    const EC: &[u8] = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
    let point = public.map(|point| der(0xa1, &[&der(3, &[&[0], point])])).unwrap_or_default();
    let ec = || der(0x30, &[&[2, 1, 1], &der(4, &[private]), &point]);
    let ml_dsa = |set| der(6, &[b"\x60\x86\x48\x01\x65\x03\x04\x03", &[set]]);
    let (algorithm, key) = match kind {
        "p256" => ([EC, b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"].concat(), ec()),
        "p384" => ([EC, b"\x06\x05\x2b\x81\x04\x00\x22"].concat(), ec()),
        "ed25519" => (b"\x06\x03\x2b\x65\x70".to_vec(), der(4, &[private])),
        "ml-dsa-44" => (ml_dsa(17), der(0x80, &[private])),
        "ml-dsa-65" => (ml_dsa(18), der(0x80, &[private])),
        "ml-dsa-87" => (ml_dsa(19), der(0x80, &[private])),
        _ => panic!("an unknown kind: {kind}"),
    };
    der(0x30, &[&[2, 1, 0], &der(0x30, &[&algorithm]), &der(4, &[&key])])
}

#[test]
fn a_key_that_is_written_and_read_again_is_the_same_key() {
    for key_type in TYPES {
        let key = SigningKey::generate(key_type).expect("a key");
        let pem = key.to_pkcs8_pem().expect("a PEM text");
        let again = SigningKey::from_pkcs8_pem(pem.as_str()).expect("the same key");
        assert_eq!(again.public_key(), key.public_key(), "{key_type:?}");
        assert_eq!(again.public_key().key_type(), key_type);
        assert!(pem.as_str().lines().all(|line| line.len() <= 64), "lines as in RFC 7468");
        assert!(pem.as_str().ends_with("-----\n"), "whole lines");
        let other = SigningKey::generate(key_type).expect("a key");
        assert_ne!(other.public_key(), key.public_key(), "every key is new");
    }
}

#[test]
fn no_rsa_key_is_made() {
    assert_eq!(category(SigningKey::generate(KeyType::Rsa)), Category::Unsupported);
}

#[test]
fn a_signature_fits_into_a_statement() {
    let hash = HashAlgorithm::Sha256;
    for algorithm in ALGORITHMS {
        let key = SigningKey::generate(algorithm.key_type()).expect("a key");
        let draft = Draft::hash_envelope("i", "s", hash, &[7; 32]).expect("a draft");
        let unsigned = draft.key(key.public_key()).prepare(algorithm).expect("a statement");
        let bytes = unsigned.sign(&key).expect("a statement");
        let statement = Statement::read(&bytes).expect("a statement");
        assert!(statement.verify(key.public_key()).is_ok(), "{algorithm:?}");
    }
}

/// Another library, called directly, reads what is written here, and verifies
/// what is signed here. For a build on `aws-lc` it is the same one.
#[test]
fn keys_and_signatures_are_those_of_another_library() {
    for algorithm in ALGORITHMS {
        let key = SigningKey::generate(algorithm.key_type()).expect("a key");
        let written = key.to_pkcs8_pem().expect("a PEM text");
        let base64: String =
            written.as_str().lines().filter(|line| !line.starts_with('-')).collect();
        let der = STANDARD.decode(base64).expect("base64");
        let same = |public: &[u8]| {
            assert_eq!(public, key.public_key().as_raw(), "{algorithm:?}: the public key");
        };
        let verifier: &dyn VerificationAlgorithm = match algorithm.key_type() {
            KeyType::P256 => {
                let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der);
                same(pair.expect("a key").public_key().as_ref());
                &ECDSA_P256_SHA256_FIXED
            }
            KeyType::P384 => {
                let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &der);
                same(pair.expect("a key").public_key().as_ref());
                &ECDSA_P384_SHA384_FIXED
            }
            KeyType::Ed25519 => {
                same(Ed25519KeyPair::from_pkcs8(&der).expect("a key").public_key().as_ref());
                &ED25519
            }
            KeyType::MlDsa65 => {
                let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &der).expect("a key");
                same(pair.public_key().as_ref());
                &ML_DSA_65
            }
            _ => {
                let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &der).expect("a key");
                same(pair.public_key().as_ref());
                &ML_DSA_87
            }
        };
        let signature = key.sign(b"message").expect("a signature");
        let public = UnparsedPublicKey::new(verifier, key.public_key().as_raw());
        assert!(public.verify(b"message", &signature).is_ok(), "{algorithm:?}: the signature");
        assert!(public.verify(b"another", &signature).is_err(), "{algorithm:?}: for one message");
    }
}

/// The keys of the vectors, in PKCS #8 made without the library.
#[test]
fn keys_of_other_programs_are_read() {
    let file = vectors("keys.json");
    let mut read = Vec::new();
    for case in cases(&file, "keys") {
        let kind = text(case, "kind");
        if !["p256", "p384", "ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"].contains(&kind) {
            continue;
        }
        let private = bytes(case, "private");
        let public = PublicKey::from_cose_key(&bytes(case, "cose_key")).expect("a public key");
        let read_key = |point| {
            let text = pem("PRIVATE KEY", &pkcs8(kind, &private, point));
            SigningKey::from_pkcs8_pem(&text).map(|key| key.public_key().clone())
        };
        assert_eq!(read_key(None).as_ref(), Ok(&public), "{}", text(case, "name"));
        if kind.starts_with('p') {
            // As openssl writes it, with the public key.
            assert_eq!(read_key(Some(public.as_raw())).as_ref(), Ok(&public));
            let other = SigningKey::generate(public.key_type()).expect("a key");
            let other = read_key(Some(other.public_key().as_raw()));
            assert_eq!(other.expect_err("not its own").category(), Category::Key);
        }
        read.push(public.key_type());
    }
    for algorithm in ALGORITHMS {
        assert!(read.contains(&algorithm.key_type()), "the vectors have a key for {algorithm:?}");
    }
}

/// The three forms of an ML-DSA key in RFC 9881 section 6.
#[test]
fn ml_dsa_keys_are_read_in_every_form_and_written_as_a_seed() {
    let sequence = |parts: &[&[u8]]| der(0x30, parts);
    let seed = [7; 32];
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).expect("a key");
    let expanded = pair.private_key().as_raw_bytes().expect("the expanded key");
    let other = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[8; 32]).expect("a key");
    let other = other.private_key().as_raw_bytes().expect("the expanded key");
    let read = |key: &[u8]| {
        let algorithm = b"\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12";
        let whole = sequence(&[&[2, 1, 0], algorithm, &der(4, &[key])]);
        SigningKey::from_pkcs8_pem(&pem("PRIVATE KEY", &whole))
    };
    let both = |expanded: &[u8]| sequence(&[&der(4, &[&seed]), &der(4, &[expanded])]);

    let from_seed = read(&der(0x80, &[&seed])).expect("a seed");
    let from_both = read(&both(expanded.as_ref())).expect("both");
    let from_expanded = read(&der(4, &[expanded.as_ref()])).expect("an expanded key");
    for key in [&from_seed, &from_both, &from_expanded] {
        assert_eq!(key.public_key().as_raw(), pair.public_key().as_ref());
    }
    assert_eq!(category(read(&both(other.as_ref()))), Category::Key, "two different keys");

    let written = from_seed.to_pkcs8_pem().expect("a PEM text");
    let as_seed = pem("PRIVATE KEY", &pkcs8("ml-dsa-65", &seed, None));
    assert_eq!(written.as_str().replace('\n', ""), as_seed.replace('\n', ""));
    assert_eq!(from_both.to_pkcs8_pem().expect("a PEM text").as_str(), written.as_str());
    let error = from_expanded.to_pkcs8_pem().expect_err("there is no seed");
    assert_eq!(error.category(), Category::Key);
}

/// PKCS #8 of version 2 names the public key at its end.
#[test]
fn a_public_key_beside_the_private_one_is_its_own() {
    for (kind, key_type) in [("ed25519", KeyType::Ed25519), ("ml-dsa-65", KeyType::MlDsa65)] {
        let seed = [7; 32];
        let own = SigningKey::from_pkcs8_pem(&pem("PRIVATE KEY", &pkcs8(kind, &seed, None)));
        let own = own.expect("a key").public_key().clone();
        let other = SigningKey::generate(key_type).expect("a key").public_key().clone();
        let version_1 = pkcs8(kind, &seed, None);
        // The outer head, the version, and what follows it.
        let rest = &version_1[2 + 3..];
        let read = |more: &[&[u8]]| {
            let whole = der(0x30, &[&[2, 1, 1], rest, &more.concat()]);
            SigningKey::from_pkcs8_pem(&pem("PRIVATE KEY", &whole))
        };
        let public = |key: &PublicKey| der(0x81, &[&[0], key.as_raw()]);
        let found = read(&[&public(&own)]).expect("its own public key");
        assert_eq!(*found.public_key(), own);
        for (name, more) in [
            ("another public key", public(&other)),
            ("no public key", der(0x81, &[&[0]])),
            ("its own and more", [public(&own), vec![5, 0]].concat()),
            ("another and its own", [public(&other), public(&own)].concat()),
        ] {
            assert_eq!(category(read(&[&more])), Category::Key, "{kind}: {name}");
        }
    }
}

#[test]
fn a_key_signs_only_for_its_algorithm() {
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let draft = Draft::hash_envelope("i", "s", HashAlgorithm::Sha256, &[7; 32]).expect("a draft");
    // An Ed25519 signature is as long as one with P-256.
    let unsigned = draft.key(key.public_key()).prepare(Algorithm::Ed25519).expect("a statement");
    assert_eq!(unsigned.sign(&key).expect_err("another algorithm").category(), Category::Key);

    let proof = InclusionProof::new(0, 2, vec![[1; 32]]);
    let claims = LogClaims::new("log", "s", 1);
    let receipt =
        UnsignedReceipt::new(&[7; 32], &proof, &claims, key.public_key(), Algorithm::Es256);
    let receipt = receipt.expect("a receipt");
    let signed = receipt.sign(&key).expect("a receipt");
    let log = TrustedLog::with_key(key.public_key().clone());
    assert!(Receipt::read(&signed).expect("a receipt").verify(&[7; 32], &log).is_ok());
    let other = SigningKey::generate(KeyType::P384).expect("a key");
    assert_eq!(receipt.sign(&other).expect_err("another algorithm").category(), Category::Key);
}

/// LIB-276: another key of the same type than the one that is named.
#[test]
fn a_key_signs_only_what_names_it() {
    let [named, other] = [(); 2].map(|()| SigningKey::generate(KeyType::MlDsa65).expect("a key"));
    let draft = Draft::hash_envelope("i", "s", HashAlgorithm::Sha256, &[7; 32]).expect("a draft");
    let unsigned = draft.key(named.public_key()).prepare(Algorithm::MlDsa65).expect("a statement");
    assert!(unsigned.sign(&named).is_ok());
    assert_eq!(unsigned.sign(&other).expect_err("another key").category(), Category::Key);

    let proof = InclusionProof::new(0, 2, vec![[1; 32]]);
    let claims = LogClaims::new("log", "s", 1);
    let key = named.public_key();
    let receipt = UnsignedReceipt::new(&[7; 32], &proof, &claims, key, Algorithm::MlDsa65);
    let receipt = receipt.expect("a receipt");
    assert!(receipt.sign(&named).is_ok());
    assert_eq!(receipt.sign(&other).expect_err("another key").category(), Category::Key);
}

#[test]
fn what_is_not_one_private_key_is_refused() {
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let good = key.to_pkcs8_pem().expect("a PEM text");
    let good = good.as_str();
    let whole = pkcs8("ed25519", &[7; 32], None);
    let rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    for (name, text) in [
        ("nothing", String::new()),
        ("two keys", format!("{good}{good}")),
        ("text before the key", format!("a comment\n{good}")),
        ("a public key", pem("PUBLIC KEY", &whole)),
        ("an encrypted key", pem("ENCRYPTED PRIVATE KEY", &whole)),
        ("a key without its end", good[..good.len() - 40].to_owned()),
        ("no base64", good.replacen("MI", "!!", 1)),
        ("a key cut short", pem("PRIVATE KEY", &whole[..whole.len() - 1])),
        ("a key and more", pem("PRIVATE KEY", &[&whole[..], &[0]].concat())),
        ("a private key that is 0", pem("PRIVATE KEY", &pkcs8("p256", &[0; 32], None))),
        ("RSA", pem("PRIVATE KEY", &der(0x30, &[&[2, 1, 0], rsa, &der(4, &[&[0; 9]])]))),
    ] {
        assert_eq!(category(SigningKey::from_pkcs8_pem(&text)), Category::Key, "{name}");
    }
    let spaces = |count| format!("{}{good}", " ".repeat(count - good.len()));
    assert!(SigningKey::from_pkcs8_pem(&spaces(16_384)).is_ok(), "the longest text");
    assert_eq!(category(SigningKey::from_pkcs8_pem(&spaces(16_385))), Category::Limit);
}

#[test]
fn a_private_key_is_in_no_debug_output() {
    let key = SigningKey::generate(KeyType::Ed25519).expect("a key");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    assert_eq!(format!("{key:?}"), format!("SigningKey {{ public: {:?}, .. }}", key.public_key()));
    assert_eq!(format!("{pem:?}"), "PrivatePem(..)");
}

#[test]
fn a_key_can_be_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<SigningKey>();
}

/// The lines of a list hide their files behind such numbers.
#[test]
fn random_numbers_are_new_each_time() {
    let numbers = [(); 3].map(|()| scitt::signer::random().expect("a random number"));
    assert!(numbers[0] != numbers[1] && numbers[1] != numbers[2] && numbers[0] != numbers[2]);
    let is_flat = |number: &[u8; 32]| number.iter().all(|byte| *byte == number[0]);
    assert!(!numbers.iter().any(is_flat), "{numbers:?}");
}
