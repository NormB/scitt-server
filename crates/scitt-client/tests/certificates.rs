// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Issuers that are known by a certificate: `sign --certificates` and
//! `verify --issuer-root`.
#![cfg(feature = "cli")]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Log, NAME, Place, keys_json, signed, withdrawn, words};
use scitt::key::{Algorithm, KeyType};
use scitt::receipt::{InclusionProof, LogClaims, UnsignedReceipt};
use scitt::statement::{HashAlgorithm, Statement};
use serde_json::Value;

const ISSUER: &str = "https://issuer.example";

/// docs/vectors/certificates.json.
fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/certificates.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors")).expect("JSON")
}

fn pem(what: &str, der: &[u8]) -> Vec<u8> {
    let text = STANDARD.encode(der);
    format!("-----BEGIN {what}-----\n{text}\n-----END {what}-----\n").into_bytes()
}

fn certificate(vectors: &Value, name: &str) -> Vec<u8> {
    let found = vectors["certificates"][name].as_str().expect(name);
    pem("CERTIFICATE", &hex::decode(found).expect("hexadecimal"))
}

/// The statement of a case, with its certificates put in.
fn statement(vectors: &Value, name: &str) -> Vec<u8> {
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

fn receipt(log: &Log, statement: &[u8], time: u64) -> Vec<u8> {
    let statement = Statement::read(statement).expect("a statement");
    let proof = InclusionProof::new(1, 2, vec![[7; 32]]);
    let claims = LogClaims::new(NAME, statement.subject(), time);
    let (entry, key) = (statement.cose().entry(), log.0.public_key());
    UnsignedReceipt::new(&entry, &proof, &claims, key, Algorithm::MlDsa65)
        .and_then(|receipt| receipt.sign(&log.0))
        .expect("a receipt")
}

/// CLI-121: a certificate has to be valid when the statement was registered, and
/// that can be years ago.
#[test]
fn the_time_of_the_receipt_counts_for_the_certificates() {
    let vectors = vectors();
    let place = Place::new();
    let past = statement(&vectors, "past");
    let (log, other) = (Log::new(KeyType::MlDsa65), Log::new(KeyType::MlDsa65));
    place.write("statement", &past);
    place.write("root", &certificate(&vectors, "root-long"));
    place.write("service", log.0.public_key().to_pem().as_bytes());
    // 2020, when the certificate was valid, and 2022.
    place.write("good", &receipt(&log, &past, 1_600_000_000));
    place.write("late", &receipt(&log, &past, 1_650_000_000));
    place.write("wrong", &receipt(&other, &past, 1_600_000_000));
    let verify = ["verify", "--statement", "statement", "--issuer-root", "root"];
    let with =
        |receipt| [&verify[..], &["--receipt", receipt, "--service-key", "service"]].concat();

    let good = place.ok(&with("good"));
    assert_eq!(good["certificates"]["time_from"], "receipt");
    assert_eq!(good["certificates"]["checked_at"], 1_600_000_000);
    assert_eq!(good["certificates"]["path"].as_array().map(Vec::len), Some(2));
    for word in ["issuer-signature", "issuer-certificate", "registered"] {
        assert!(words(&good, "proven").contains(&word.to_owned()), "{word}: {good}");
    }
    for word in ["issuer-identity", "revocation", "time"] {
        assert!(words(&good, "not_proven").contains(&word.to_owned()), "{word}: {good}");
    }
    for (arguments, says) in [
        (with("late"), "that of the registration"),
        (verify.to_vec(), "The time is now"),
        // Nobody vouches for the time in it.
        (with("wrong"), "The time is now"),
    ] {
        let ended = place.run(&arguments);
        assert_eq!((ended.status, &ended.json["error"]), (4, &"certificate-time".into()));
        assert!(ended.stderr.contains(says), "{says}: {}", ended.stderr);
    }

    // The earliest of those that count.
    let both = place.ok(&[&with("late")[..], &["--receipt", "good"]].concat());
    assert_eq!(both["certificates"]["checked_at"], 1_600_000_000);

    // The same receipt, under a key that is withdrawn.
    let active = (&other, common::active());
    let operator = Log::new(KeyType::MlDsa65);
    let keys = keys_json(1, None, &[active, (&log, withdrawn(1_700_000_000, "stolen"))]);
    place.write("keys", &signed(&keys, &operator));
    place.write("operator", operator.0.public_key().to_pem().as_bytes());
    let states = ["--keys-statement", "keys", "--operator-key", "operator"];
    let ended = place.run(&[&with("good")[..], &states].concat());
    assert_eq!((ended.status, &ended.json["error"]), (4, &"certificate-time".into()), "{ended:?}");
}

#[test]
fn a_wrong_or_classical_certificate_is_said() {
    let vectors = vectors();
    let place = Place::new();
    for (file, name) in
        [("root", "root-long"), ("classical", "root-p256-long"), ("leaf", "leaf-long")]
    {
        place.write(file, &certificate(&vectors, name));
    }
    for (file, case) in [("long", "long"), ("es256", "es256-long")] {
        place.write(file, &statement(&vectors, case));
    }
    let verify = |file, root, more: &[&str]| {
        place.run(&[&["verify", "--statement", file, "--issuer-root", root], more].concat())
    };
    let ended = verify("long", "root", &["--issuer-purpose", "1.3.6.1.5.5.7.3.3"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["certificates"]["time_from"], "clock");
    for (file, root, more, status, word) in [
        ("long", "classical", &[][..], 4, "chain"),
        ("long", "leaf", &[], 3, "chain"),
        ("long", "root", &["--issuer-purpose", "1.3.6.1"], 4, "chain"),
        ("es256", "classical", &[], 11, "classical-signature"),
    ] {
        let ended = verify(file, root, more);
        assert_eq!((ended.status, &ended.json["error"]), (status, &word.into()), "{ended:?}");
    }
    let ended = verify("es256", "classical", &["--allow-classical-signatures"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["certificates"]["post_quantum"], false);
    assert!(words(&ended.json, "proven").contains(&"issuer-signature".to_owned()));
    let refused = verify("es256", "classical", &[]);
    assert!(words(&refused.json, "not_proven").contains(&"issuer-signature".to_owned()));
    assert!(refused.stderr.contains("certificates"), "{}", refused.stderr);
    for wrong in
        [&["--issuer-key", "root"][..], &["--issuer-purpose", "x"], &["--allow-nonconforming"]]
    {
        let arguments =
            [&["verify", "--statement", "long", "--issuer-root", "root"], wrong].concat();
        assert_eq!(place.output(&arguments).status.code(), Some(2), "{wrong:?}");
    }
    let neither = place.output(&["verify", "--statement", "long"]);
    assert_eq!(neither.status.code(), Some(2), "neither a key nor a root");
}

/// CLI-120.
#[test]
fn a_statement_is_signed_with_certificates() {
    let vectors = vectors();
    let place = Place::new();
    place.write("file", b"the content, which stays here");
    // The key of that certificate comes from a public label: docs/vectors.
    let seed = HashAlgorithm::Sha256.digest(b"scitt-server test vector: certificate leaf-long");
    let head = hex::decode("3034020100300b06096086480165030403120422 8020".replace(' ', ""));
    let key = [head.expect("hexadecimal"), seed].concat();
    place.write("key", &pem(&["PRIVATE", "KEY"].join(" "), &key));
    let for_owner = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(place.path("key"), for_owner).expect("a mode");
    place.write("own", &certificate(&vectors, "leaf-long"));
    place.write("other", &certificate(&vectors, "leaf"));
    place.write("root", &certificate(&vectors, "root-long"));
    let sign = |issuer, certificates, out| {
        let of = ["sign", "--key", "key", "--issuer", issuer, "--subject", "urn:example:1"];
        place.run(&[&of[..], &["--certificates", certificates, "--out", out, "file"]].concat())
    };
    let made = sign(ISSUER, "own", "statement");
    assert_eq!((made.status, &made.json["warnings"]), (0, &serde_json::json!([])), "{made:?}");
    let read = Statement::read(&place.read("statement")).expect("a statement");
    assert_eq!((read.certificates().len(), read.key_id()), (1, None), "in place of the kid");
    let verify = ["verify", "--statement", "statement", "--issuer-root", "root", "--file", "file"];
    place.ok(&verify);

    let made = sign("https://other.example", "own", "another");
    assert!(made.status == 0 && made.stderr.contains("does not have the issuer"), "{made:?}");
    let ended = place.run(&["verify", "--statement", "another", "--issuer-root", "root"]);
    assert_eq!((ended.status, &ended.json["error"]), (4, &"certificate-name".into()));
    let ended = sign(ISSUER, "other", "third");
    assert_eq!((ended.status, &ended.json["error"]), (3, &"key".into()), "{ended:?}");
    assert!(!place.has("third"));
}
