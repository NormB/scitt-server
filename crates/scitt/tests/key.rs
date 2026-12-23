// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Public keys in their encodings.

mod common;

use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use aws_lc_rs::signature::KeyPair as _;
use common::{RSA_ALGORITHMS, STATEMENT_ALGORITHMS, Signer, bytes, cases, key_pair, text, vectors};
use scitt::Category;
use scitt::key::{Algorithm, KeyType, PublicKey};

const TYPES: [KeyType; 6] = [
    KeyType::P256,
    KeyType::P384,
    KeyType::Ed25519,
    KeyType::MlDsa44,
    KeyType::MlDsa65,
    KeyType::MlDsa87,
];

fn key(key_type: KeyType) -> PublicKey {
    let signer = Signer::generate(key_type);
    PublicKey::from_raw(key_type, signer.raw_public_key()).expect("a key")
}

fn refused(cose_key: &str) -> Option<Category> {
    let bytes = hex::decode(cose_key.replace(' ', "")).expect("hexadecimal");
    PublicKey::from_cose_key(&bytes).err().map(|error| error.category())
}

#[test]
fn keys_of_the_vectors_have_their_thumbprints() {
    let file = vectors("keys.json");
    for case in cases(&file, "keys").iter().chain(cases(&file, "rsa_keys")) {
        let name = text(case, "name");
        let key = PublicKey::from_cose_key(&bytes(case, "cose_key")).expect(name);
        assert_eq!(key.thumbprint().as_slice(), bytes(case, "kid"), "{name}: thumbprint");
        assert_eq!(key.to_cose_key(), bytes(case, "cose_key"), "{name}: written again");
        assert_eq!(key.id(), bytes(case, "kid"), "{name}: the id is the thumbprint");
    }
}

#[test]
fn refused_keys_of_the_vectors_have_their_category() {
    let file = vectors("keys.json");
    for case in cases(&file, "reject") {
        let error = PublicKey::from_cose_key(&bytes(case, "cose_key")).err();
        let got = error.map(|error| error.category().as_str());
        assert_eq!(got, Some(text(case, "error")), "{}", text(case, "name"));
    }
}

#[test]
fn every_type_has_a_cose_key() {
    for key_type in TYPES {
        let key = key(key_type);
        let read = PublicKey::from_cose_key(&key.to_cose_key()).expect("a COSE key");
        assert_eq!(read, key, "{key_type:?}");
        assert_eq!(read.key_type(), key_type, "{key_type:?}: type");
    }
}

/// The example keys of RFC 9964 appendix A.2 have the seed of all zeros, and
/// their thumbprints as `kid`.
#[test]
fn ml_dsa_thumbprints_are_those_of_the_rfc() {
    use aws_lc_rs::signature::{
        ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    };
    for (key_type, algorithm, expected) in [
        (
            KeyType::MlDsa44,
            &ML_DSA_44_SIGNING,
            "b8969ab4b37da9f0684e42647eb8a0be8b5b661ebf5d76f0583bf5b8d3a8059a",
        ),
        (
            KeyType::MlDsa65,
            &ML_DSA_65_SIGNING,
            "b788acf242f1f1d6532926d816e76e1636874267f2a48c84c4e65789ab80cc02",
        ),
        (
            KeyType::MlDsa87,
            &ML_DSA_87_SIGNING,
            "d9bc439f97bd6d4093e68f0f3fcf09c9a97adf888ed7308dd565247a166cb4fa",
        ),
    ] {
        let pair = PqdsaKeyPair::from_seed(algorithm, &[0; 32]).expect("a seed");
        let key = PublicKey::from_raw(key_type, pair.public_key().as_ref()).expect("a key");
        assert_eq!(hex::encode(key.thumbprint()), expected, "{key_type:?}");
    }
}

/// The X.509 form of a key, as `aws-lc-rs` writes it.
fn x509(signer: &Signer) -> Vec<u8> {
    let der: PublicKeyX509Der<'_> = match signer {
        Signer::Ecdsa(pair) => pair.public_key().as_der().expect("DER"),
        Signer::Ed25519(pair) => pair.public_key().as_der().expect("DER"),
        Signer::MlDsa(pair) => pair.public_key().as_der().expect("DER"),
        Signer::Rsa(pair, _) => pair.public_key().as_der().expect("DER"),
    };
    der.as_ref().to_vec()
}

#[test]
fn every_type_has_an_x509_key() {
    let signers = TYPES.map(|key_type| (key_type, Signer::generate(key_type)));
    let (rsa, _) = key_pair(Algorithm::Ps256);
    let (longer_rsa, _) = key_pair(Algorithm::Rs256);
    let rsa = [rsa, longer_rsa].map(|signer| (KeyType::Rsa, signer));
    for (key_type, signer) in signers.into_iter().chain(rsa) {
        let der = x509(&signer);
        let key = PublicKey::from_spki(&der).expect("an X.509 key");
        assert_eq!(key.as_raw(), signer.raw_public_key(), "{key_type:?}");
        assert_eq!(key.key_type(), key_type, "{key_type:?}: type");
        assert_eq!(key.to_spki(), der, "{key_type:?}: written again");
        assert_eq!(PublicKey::from_pem(&key.to_pem()), Ok(key.clone()), "{key_type:?}: PEM");
        let pem = key.to_pem();
        let lines: Vec<&str> = pem.lines().collect();
        let body = &lines[1..lines.len() - 1];
        let (last, others) = body.split_last().expect("base64");
        assert!(others.iter().all(|line| line.len() == 64), "{key_type:?}: whole lines");
        assert!((1..=64).contains(&last.len()), "{key_type:?}: the last line");
        assert_eq!(PublicKey::from_raw(key_type, key.as_raw()), Ok(key.clone()), "{key_type:?}");
        assert_eq!(PublicKey::from_cose_key(&key.to_cose_key()), Ok(key), "{key_type:?}: COSE");
        let refused = |der: &[u8]| {
            let error = PublicKey::from_spki(der).err().map(|error| error.category());
            assert_eq!(error, Some(Category::Key), "{key_type:?}: another form");
        };
        refused(&der[..der.len() - 1]);
        refused(&[&der[..], &[0]].concat());
        // No single byte before the key itself can be another one.
        for at in 0..12 {
            let mut other = der.clone();
            other[at] ^= 1;
            refused(&other);
        }
    }
}

/// An `RSAPublicKey` has one form, and only an odd modulus of 2048 to 8192
/// bits and an odd exponent between 2^16 and 2^33 are taken.
#[test]
fn rsa_keys_have_one_form() {
    let der = |tag: u8, content: &[u8]| {
        let len = u16::try_from(content.len()).expect("short").to_be_bytes();
        let head = match content.len() {
            0..=0x7f => vec![tag, len[1]],
            0x80..=0xff => vec![tag, 0x81, len[1]],
            _ => vec![tag, 0x82, len[0], len[1]],
        };
        [&head[..], content].concat()
    };
    let with = |modulus: &[u8], exponent: &[u8]| {
        let raw = der(0x30, &[der(0x02, modulus), der(0x02, exponent)].concat());
        PublicKey::from_raw(KeyType::Rsa, &raw).err().map(|error| error.category())
    };
    let (_, key) = key_pair(Algorithm::Ps256);
    let raw = key.as_raw().to_vec();
    // 30 82 .. .., 02 82 01 01, 00 and 256 bytes, 02 03 01 00 01.
    let modulus = &raw[8..8 + 257];
    let e = [1, 0, 1];
    assert_eq!(with(modulus, &e), None, "the key");
    let key_error = Some(Category::Key);
    assert_eq!(with(&modulus[1..], &e), key_error, "a negative modulus");
    assert_eq!(with(&[&[0], modulus].concat(), &e), key_error, "two zeros before it");
    assert_eq!(with(modulus, &[0, 1, 0, 1]), key_error, "a zero before the exponent");
    assert_eq!(with(modulus, &[3]), key_error, "the exponent 3");
    assert_eq!(with(modulus, &[0, 0xff, 0xff]), key_error, "the exponent 2^16 - 1");
    assert_eq!(with(modulus, &[1, 0, 2]), key_error, "an even exponent");
    assert_eq!(with(modulus, &[1, 0xff, 0xff, 0xff, 0xff]), None, "the exponent 2^33 - 1");
    assert_eq!(with(modulus, &[2, 0, 0, 0, 1]), key_error, "the exponent 2^33 + 1");
    assert_eq!(with(modulus, &[1, 0, 0, 0, 0, 1]), key_error, "an exponent of 41 bits");
    assert_eq!(with(modulus, &[]), key_error, "no exponent");
    assert_eq!(with(modulus, &[&[1][..], &[0; 31], &[1]].concat()), key_error, "a long one");
    let mut even = modulus.to_vec();
    even[256] ^= 1;
    assert_eq!(with(&even, &e), key_error, "an even modulus");
    let mut short = modulus.to_vec();
    short[1] &= 0x7f;
    assert_eq!(with(&short[1..], &e), key_error, "2047 bits");
    let long = [&[0x01][..], &[0; 1023], &[0x01]].concat();
    assert_eq!(with(&long, &e), key_error, "8193 bits");
    let mut symmetric = key.to_cose_key();
    assert_eq!(symmetric[..3], [0xa3, 0x01, 0x03], "a COSE key of the type RSA");
    symmetric[2] = 0x04;
    assert!(PublicKey::from_cose_key(&symmetric).is_err(), "the same numbers in another type");
    let more = [&raw[..], &[0]].concat();
    let got = PublicKey::from_raw(KeyType::Rsa, &more).err().map(|error| error.category());
    assert_eq!(got, key_error, "a byte after the key");
}

#[test]
fn an_rsa_signature_belongs_to_one_scheme_and_length() {
    let pairs = RSA_ALGORITHMS.map(|algorithm| {
        let (signer, key) = key_pair(algorithm);
        (algorithm, signer.sign(b"message"), key)
    });
    for (algorithm, signature, key) in &pairs {
        assert_eq!(key.verify(*algorithm, b"message", signature), Ok(()), "{algorithm:?}");
        for (other, other_signature, _) in &pairs {
            let refused = |signature: &[u8], what: &str| {
                let error = key.verify(*other, b"message", signature).err();
                let error = error.map(|error| error.category());
                assert_eq!(error, Some(Category::Signature), "{algorithm:?}, {other:?}: {what}");
            };
            if other != algorithm {
                refused(signature, "the other scheme");
            }
            refused(&signature[1..], "a short signature");
            refused(&[&[0], &signature[..]].concat(), "a long signature");
            if other != algorithm {
                refused(other_signature, "a signature by another key");
            }
        }
    }
}

/// The keys of RFC 8410 section 10.1 and of `openssl pkey -pubout`.
#[test]
fn a_pem_key_is_read() {
    let ed25519 = "-----BEGIN PUBLIC KEY-----\n\
                   MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
                   -----END PUBLIC KEY-----\n";
    let key = PublicKey::from_pem(ed25519).expect("the key of RFC 8410");
    assert_eq!(
        hex::encode(key.as_raw()),
        "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
        "its raw bytes"
    );
    assert_eq!(key.to_pem(), ed25519, "written again");
    for (what, pem) in [
        ("nothing", String::new()),
        ("two blocks", ed25519.repeat(2)),
        ("a private key", ed25519.replace("PUBLIC", "PRIVATE")),
        ("not base64", ed25519.replace("MCow", "M*ow")),
        ("another key type", ed25519.replace("K2Vw", "K2Vv")),
    ] {
        let error = PublicKey::from_pem(&pem).err().map(|error| error.category());
        assert_eq!(error, Some(Category::Key), "{what}");
    }
}

#[test]
fn bytes_that_are_no_key_are_refused() {
    let point = "00".repeat(32);
    let coordinates = format!("215820{point}225820{point}");
    assert_eq!(refused(&format!("a401022001{coordinates}")), Some(Category::Key), "off P-256");
    assert_eq!(refused(&format!("a401022002{coordinates}")), Some(Category::Key), "P-384, short");
    assert_eq!(refused(&format!("a401022008{coordinates}")), Some(Category::Key), "secp256k1");
    assert_eq!(refused("80"), Some(Category::Key), "an array");
    assert_eq!(refused("a0"), Some(Category::Key), "an empty map");
    assert_eq!(refused("a10101"), Some(Category::Key), "no curve");
    assert_eq!(refused("a2010120 06"), Some(Category::Key), "no coordinate");
    assert_eq!(refused("a3010120062141 00"), Some(Category::Key), "a short key");
    assert_eq!(refused("a3010703382f2040"), Some(Category::Key), "a short ML-DSA key");
    assert_eq!(refused("a201072040"), Some(Category::Key), "ML-DSA without alg");
    let ed25519 = format!("2006215820{}", "19".repeat(32));
    assert_eq!(refused(&format!("a30101{ed25519}")), None, "an Ed25519 key");
    let with_private = format!("a40101{ed25519}235820{point}");
    assert_eq!(refused(&with_private), Some(Category::Key), "a private Ed25519 key");
    for key_type in [KeyType::P256, KeyType::P384] {
        let public = hex::encode(&key(key_type).to_cose_key()[1..]);
        assert_eq!(refused(&format!("a4{public}")), None, "a {key_type:?} key");
        let with_private = format!("a5{public}235820{point}");
        assert_eq!(refused(&with_private), Some(Category::Key), "a private {key_type:?} key");
    }
    let ml_dsa = key(KeyType::MlDsa65).to_cose_key();
    let with_private = format!("a4{}215820{point}", hex::encode(&ml_dsa[1..]));
    assert_eq!(refused(&with_private), Some(Category::Key), "a private ML-DSA key");
    assert_eq!(refused("a3010120062158"), Some(Category::Encoding), "cut");
    for key_type in [KeyType::P256, KeyType::P384] {
        let mut raw = key(key_type).as_raw().to_vec();
        raw[0] = 0x02;
        assert!(PublicKey::from_raw(key_type, &raw).is_err(), "{key_type:?}: not uncompressed");
        raw[0] = 0x04;
        raw[1] ^= 1;
        assert!(PublicKey::from_raw(key_type, &raw).is_err(), "{key_type:?}: not on the curve");
    }
}

/// Under a key of small order one fixed signature verifies every message.
#[test]
fn ed25519_keys_that_verify_everything_are_refused() {
    let y = |hex: &str| hex::decode(hex).expect("hexadecimal");
    let ones = |first: &str| format!("{first}{}7f", "ff".repeat(30));
    let order_8 = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a";
    let other_8 = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";
    for (what, raw) in [
        ("y = 1, the neutral element", y(&format!("01{}", "00".repeat(31)))),
        ("y = -1, order 2", y(&ones("ec"))),
        ("y = 0, order 4", vec![0; 32]),
        ("order 8", y(order_8)),
        ("the other y of order 8", y(other_8)),
        ("y = p", y(&ones("ed"))),
        ("y = p + 1", y(&ones("ee"))),
        ("y = p + 3", y(&ones("f0"))),
        ("the largest y", y(&ones("ff"))),
    ] {
        for sign in [0, 0x80] {
            let mut raw = raw.clone();
            raw[31] |= sign;
            let got = PublicKey::from_raw(KeyType::Ed25519, &raw).err();
            let got = got.map(|error| error.category());
            assert_eq!(got, Some(Category::Key), "{what}, sign {sign:#x}");
        }
    }
    // The largest y below p that is not one of them is no reason to refuse.
    assert!(PublicKey::from_raw(KeyType::Ed25519, &y(&ones("eb"))).is_ok(), "y = p - 2");
}

/// RFC 9053 section 2: a key with `key_ops` verifies only if it says so.
#[test]
fn a_key_that_is_not_for_verifying_is_refused() {
    let bare = key(KeyType::Ed25519).to_cose_key();
    let with = |ops: &[u8]| {
        let bytes = [&[0xa4, 0x01, 0x01, 0x04][..], ops, &bare[3..]].concat();
        PublicKey::from_cose_key(&bytes).err().map(|error| error.category())
    };
    assert_eq!(with(&[0x81, 0x02]), None, "verify");
    assert_eq!(with(&[0x82, 0x01, 0x02]), None, "sign and verify");
    for (what, ops) in [
        ("sign", &b"\x81\x01"[..]),
        ("nothing", b"\x80"),
        ("a number", b"\x02"),
        ("a text", b"\x81\x66verify"),
    ] {
        assert_eq!(with(ops), Some(Category::Key), "{what}");
    }
}

/// The length is checked before the cryptographic library sees the key: some
/// take an ML-DSA key with one byte too many.
#[test]
fn a_raw_key_has_the_length_of_its_type() {
    for key_type in TYPES {
        let raw = key(key_type).as_raw().to_vec();
        let refused =
            |raw: &[u8]| PublicKey::from_raw(key_type, raw).err().map(|error| error.category());
        assert_eq!(refused(&raw), None, "{key_type:?}: the key");
        assert_eq!(refused(&raw[..raw.len() - 1]), Some(Category::Key), "{key_type:?}: one less");
        for more in [0, 1, 0xff] {
            let longer = [&raw[..], &[more]].concat();
            assert_eq!(refused(&longer), Some(Category::Key), "{key_type:?}: {more} after it");
        }
    }
}

#[test]
fn coordinates_have_the_length_of_the_curve() {
    let raw = key(KeyType::P256).as_raw().to_vec();
    let with = |x: &[u8], y: &[u8]| {
        let part = |label: u8, bytes: &[u8]| {
            let len = u8::try_from(bytes.len()).expect("short");
            [&[label, 0x58, len][..], bytes].concat()
        };
        let bytes = [&[0xa4, 0x01, 0x02, 0x20, 0x01][..], &part(0x21, x), &part(0x22, y)].concat();
        PublicKey::from_cose_key(&bytes).err().map(|error| error.category())
    };
    assert_eq!(with(&raw[1..33], &raw[33..]), None, "32 and 32 bytes");
    // Together they are still the 64 bytes of the point.
    assert_eq!(with(&raw[1..32], &raw[32..]), Some(Category::Key), "31 and 33 bytes");
    assert_eq!(with(&raw[1..34], &raw[34..]), Some(Category::Key), "33 and 31 bytes");
}

/// What a backend must refuse: numbers out of range, and a signature for
/// another purpose.
#[test]
fn signatures_out_of_range_are_refused() {
    let refused = |key: &PublicKey, algorithm, signature: &[u8]| {
        let result = key.verify(algorithm, b"message", signature);
        assert_eq!(result.map_err(|error| error.category()), Err(Category::Signature), "{key:?}");
    };
    let n256 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    let n384 = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                c7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    for (algorithm, order) in [(Algorithm::Es256, n256), (Algorithm::Es384, n384)] {
        let (signer, key) = key_pair(algorithm);
        let good = signer.sign(b"message");
        assert_eq!(key.verify(algorithm, b"message", &good), Ok(()), "the signature");
        let order = hex::decode(order).expect("hexadecimal");
        let half = order.len();
        for number in [vec![0; half], order, vec![0xff; half]] {
            refused(&key, algorithm, &[&number, &good[half..]].concat());
            refused(&key, algorithm, &[&good[..half], &number].concat());
        }
        refused(&key, algorithm, &vec![0; 2 * half]);
    }

    let (signer, key) = key_pair(Algorithm::Ed25519);
    let mut signature = signer.sign(b"message");
    let order = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
    let mut carry = 0;
    for (byte, l) in signature[32..].iter_mut().zip(hex::decode(order).expect("hexadecimal")) {
        let sum = u16::from(*byte) + u16::from(l) + carry;
        *byte = u8::try_from(sum % 256).expect("one byte");
        carry = sum / 256;
    }
    refused(&key, Algorithm::Ed25519, &signature);
}

#[test]
fn the_kid_and_alg_of_a_cose_key_count() {
    let (signer, key) = key_pair(Algorithm::Es256);
    let bare = key.to_cose_key();
    // The same map with kid and alg -7, or alg -9, before the curve.
    let with = |more: &[u8]| {
        let bytes = [&[0xa6, 0x01, 0x02][..], more, &bare[3..]].concat();
        PublicKey::from_cose_key(&bytes)
    };
    let stated = with(b"\x02\x41k\x03\x26").expect("a COSE key");
    assert_eq!(stated.id(), b"k", "the stated kid");
    assert_eq!(stated, key, "it is the same key");
    let signature = signer.sign(b"message");
    assert_eq!(stated.verify(Algorithm::Es256, b"message", &signature), Ok(()), "alg -7");
    let other = with(b"\x02\x41k\x03\x28").expect("a COSE key");
    let error = other.verify(Algorithm::Es256, b"message", &signature);
    assert_eq!(error.err().map(|error| error.category()), Some(Category::Key), "alg -9");
    assert_eq!(other.verify(Algorithm::Esp256, b"message", &signature), Ok(()), "alg -9");
    assert!(with(b"\x02\x61k\x03\x26").is_err(), "a kid as text");
    assert!(with(b"\x02\x41k\x03\x40").is_err(), "an alg as bytes");
}

#[test]
fn algorithms_have_their_registered_numbers() {
    let numbers = STATEMENT_ALGORITHMS.map(Algorithm::number);
    assert_eq!(numbers, [-7, -9, -35, -51, -19, -49, -50, -37, -257], "the IANA registry");
    for algorithm in STATEMENT_ALGORITHMS {
        assert_eq!(Algorithm::from_number(algorithm.number()), Some(algorithm), "{algorithm:?}");
    }
    assert_eq!(Algorithm::from_number(-8), Some(Algorithm::EdDsa), "the older number");
    assert_eq!(Algorithm::EdDsa.number(), -8, "the older number");
    for (number, only_read) in [(-38, Algorithm::Ps384), (-39, Algorithm::Ps512)] {
        assert_eq!(Algorithm::from_number(number), Some(only_read), "{number}");
        assert_eq!(only_read.number(), number, "{only_read:?}");
    }
    assert_eq!(Algorithm::from_number(-48), None, "ML-DSA-44 is not one of them");
}

#[test]
fn a_key_is_shown_by_its_thumbprint() {
    let key = key(KeyType::Ed25519);
    let expected = format!("PublicKey(Ed25519 {})", hex::encode(key.thumbprint()));
    assert_eq!(format!("{key:?}"), expected, "the debug text");
}

#[test]
fn only_ml_dsa_is_post_quantum() {
    let types = [KeyType::MlDsa44, KeyType::MlDsa65, KeyType::MlDsa87];
    assert!(types.into_iter().all(KeyType::is_post_quantum), "ML-DSA");
    let types = [KeyType::P256, KeyType::P384, KeyType::Ed25519, KeyType::Rsa];
    assert!(!types.into_iter().any(KeyType::is_post_quantum), "the others");
    let numbers: Vec<i64> = STATEMENT_ALGORITHMS
        .into_iter()
        .chain([Algorithm::EdDsa, Algorithm::Ps384, Algorithm::Ps512])
        .filter(|algorithm| algorithm.is_post_quantum())
        .map(Algorithm::number)
        .collect();
    assert_eq!(numbers, [-49, -50], "the algorithms");
}
