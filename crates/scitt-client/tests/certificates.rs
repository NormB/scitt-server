// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Issuers that are known by a certificate: `sign --certificates` and
//! `verify --issuer-root`.
#![cfg(feature = "cli")]

mod common;

use common::certificates::{ISSUER, certificate, receipt, statement, vectors, write_leaf_key};
use common::{Log, Place, keys_json, signed, withdrawn, words};
use scitt::key::KeyType;
use scitt::statement::Statement;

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
    write_leaf_key(&place, "key");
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
