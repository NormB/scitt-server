// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The signature tests of Wycheproof, which collects the edge cases that
//! cryptographic libraries got wrong. The verdicts are the same with every
//! cryptographic library that `scitt` can be built on.

use scitt::key::{Algorithm, PublicKey};
use scitt_interop::{json, text, vectors};

/// The files, their algorithm, and how many tests they have.
const FILES: [(&str, Algorithm, usize); 14] = [
    ("ed25519", Algorithm::Ed25519, 210),
    ("ecdsa_secp256r1_sha256_p1363", Algorithm::Es256, 262),
    ("ecdsa_secp384r1_sha384_p1363", Algorithm::Es384, 280),
    ("mldsa_65_verify", Algorithm::MlDsa65, 210),
    ("mldsa_87_verify", Algorithm::MlDsa87, 241),
    ("rsa_pss_2048_sha256_mgf1_32", Algorithm::Ps256, 108),
    ("rsa_pss_3072_sha256_mgf1_32", Algorithm::Ps256, 108),
    ("rsa_pss_4096_sha256_mgf1_32", Algorithm::Ps256, 108),
    ("rsa_pss_4096_sha384_mgf1_48", Algorithm::Ps384, 141),
    ("rsa_pss_4096_sha512_mgf1_64", Algorithm::Ps512, 179),
    ("rsa_signature_2048_sha256", Algorithm::Rs256, 259),
    ("rsa_signature_3072_sha256", Algorithm::Rs256, 259),
    ("rsa_signature_4096_sha256", Algorithm::Rs256, 258),
    ("rsa_signature_8192_sha256", Algorithm::Rs256, 258),
];

/// Exactly the valid signatures verify, with these exceptions:
///
/// - A signature made with a context is refused, because COSE uses none.
/// - An RSA key with the exponent 3 is refused, whatever it signed.
/// - Wycheproof calls some tests "acceptable", because libraries differ. Of
///   these, Ed25519 keys of mixed order verify. Keys of a small order, and a
///   PKCS #1 encoding without its NULL, are refused.
#[test]
fn exactly_the_valid_signatures_verify() {
    let mut wrong = Vec::new();
    for (name, algorithm, count) in FILES {
        let file = json(&vectors(&format!("wycheproof/testvectors_v1/{name}_test.json")));
        let mut seen = 0;
        for group in file["testGroups"].as_array().expect("groups") {
            let der = hex::decode(text(group, "publicKeyDer")).expect("hexadecimal");
            let key = PublicKey::from_spki(&der);
            let small_exponent = group["publicKey"]["publicExponent"] == "03";
            for test in group["tests"].as_array().expect("tests") {
                seen += 1;
                let context = test["ctx"].as_str().is_some_and(|context| !context.is_empty());
                let expected = match text(test, "result") {
                    "valid" => !context && !small_exponent,
                    "acceptable" => test["flags"][0] == "MixedOrderPublicKey",
                    _ => false,
                };
                let message = hex::decode(text(test, "msg")).expect("hexadecimal");
                let signature = hex::decode(text(test, "sig")).expect("hexadecimal");
                let verifies = key
                    .as_ref()
                    .is_ok_and(|key| key.verify(algorithm, &message, &signature).is_ok());
                if verifies != expected {
                    wrong.push(format!("{name} {}: {}", test["tcId"], test["comment"]));
                }
            }
        }
        assert_eq!(seen, count, "{name}: the number of tests");
    }
    assert!(wrong.is_empty(), "other verdicts than expected: {wrong:#?}");
}
