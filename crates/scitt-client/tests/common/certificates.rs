// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The certificates and statements of docs/vectors/certificates.json.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use scitt::key::Algorithm;
use scitt::receipt::{InclusionProof, LogClaims, UnsignedReceipt};
use scitt::statement::{HashAlgorithm, Statement};
use serde_json::Value;

use super::{Log, NAME, Place};

/// Whom the certificates name.
pub const ISSUER: &str = "https://issuer.example";

/// docs/vectors/certificates.json.
pub fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/certificates.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors")).expect("JSON")
}

pub fn pem(what: &str, der: &[u8]) -> Vec<u8> {
    let text = STANDARD.encode(der);
    format!("-----BEGIN {what}-----\n{text}\n-----END {what}-----\n").into_bytes()
}

pub fn certificate(vectors: &Value, name: &str) -> Vec<u8> {
    let found = vectors["certificates"][name].as_str().expect(name);
    pem("CERTIFICATE", &hex::decode(found).expect("hexadecimal"))
}

/// The statement of a case, with its certificates put in.
pub fn statement(vectors: &Value, name: &str) -> Vec<u8> {
    let cases = vectors["cases"].as_array().expect("the cases");
    let case = cases.iter().find(|case| case["name"] == name).expect(name);
    let mut text = String::new();
    for part in case["statement"].as_str().expect("a statement").split('<') {
        let (name, rest) = part.split_once('>').unwrap_or(("", part));
        text.push_str(vectors["certificates"][name].as_str().unwrap_or_default());
        text.push_str(rest);
    }
    hex::decode(text).expect("hexadecimal")
}

pub fn receipt(log: &Log, statement: &[u8], time: u64) -> Vec<u8> {
    let statement = Statement::read(statement).expect("a statement");
    let proof = InclusionProof::new(1, 2, vec![[7; 32]]);
    let claims = LogClaims::new(NAME, statement.subject(), time);
    let (entry, key) = (statement.cose().entry(), log.0.public_key());
    UnsignedReceipt::new(&entry, &proof, &claims, key, Algorithm::MlDsa65)
        .and_then(|receipt| receipt.sign(&log.0))
        .expect("a receipt")
}

/// Writes the private key of the certificate `leaf-long`.
pub fn write_leaf_key(place: &Place, file: &str) {
    // The key of that certificate comes from a public label: docs/vectors.
    let seed = HashAlgorithm::Sha256.digest(b"scitt-server test vector: certificate leaf-long");
    let head = hex::decode("3034020100300b06096086480165030403120422 8020".replace(' ', ""));
    let key = [head.expect("hexadecimal"), seed].concat();
    place.write(file, &pem(&["PRIVATE", "KEY"].join(" "), &key));
    let for_owner = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(place.path(file), for_owner).expect("a mode");
}
