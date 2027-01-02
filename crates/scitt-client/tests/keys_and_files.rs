// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the command does without a network.
#![cfg(feature = "cli")]

#[path = "../../scitt-server/tests/common/broken_pem.rs"]
mod broken_pem;
mod common;

use std::os::unix::fs::PermissionsExt as _;

use common::{Log, NAME, Place, command, words};
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt::statement::{HashAlgorithm, Statement};

fn mode(place: &Place, name: &str) -> u32 {
    place.path(name).metadata().expect("a file").permissions().mode() & 0o777
}

/// The base64 of a PEM text, one line after the other.
fn secret_lines(pem: &[u8]) -> Vec<String> {
    let text = String::from_utf8(pem.to_vec()).expect("a text");
    text.lines().filter(|line| !line.starts_with('-')).map(str::to_owned).collect()
}

#[test]
fn a_private_key_is_for_its_owner_only_and_in_no_output() {
    for (algorithm, kind) in [
        (&[][..], KeyType::MlDsa65),
        (&["--algorithm", "ml-dsa-87"], KeyType::MlDsa87),
        (&["--algorithm", "es256"], KeyType::P256),
    ] {
        let place = Place::new();
        let output = place.output(&[&["keygen", "--out", "key"], algorithm].concat());
        assert!(output.status.success());
        assert_eq!(mode(&place, "key"), 0o600, "whatever the umask allows");
        let warned = String::from_utf8_lossy(&output.stderr).contains("This key is classical");
        assert_eq!(warned, kind == KeyType::P256, "a classical key is called one");
        let pem = place.read("key");
        for line in secret_lines(&pem) {
            let printed = [output.stdout.as_slice(), &output.stderr].concat();
            assert!(!String::from_utf8_lossy(&printed).contains(&line), "the key is printed");
        }
        let key = SigningKey::from_pkcs8_pem(std::str::from_utf8(&pem).expect("a text"));
        let key = key.expect("a private key");
        assert_eq!(key.public_key().key_type(), kind);
        assert_eq!(place.read("key.pub"), key.public_key().to_pem().into_bytes());
    }
}

#[test]
fn keygen_writes_over_nothing_and_leaves_no_half_pair() {
    let keygen = ["keygen", "--algorithm", "es256", "--out", "key"];
    for taken in ["key", "key.pub"] {
        let place = Place::new();
        place.write(taken, b"mine");
        let ended = place.run(&keygen);
        assert_eq!((ended.status, ended.json["error"].as_str()), (1, Some("exists")));
        assert_eq!(place.read(taken), b"mine");
        assert!(!(place.has("key") && place.has("key.pub")), "the other file is not left behind");
    }
    // A link to a file that is not there would let another program say where
    // the key goes.
    let place = Place::new();
    std::os::unix::fs::symlink("elsewhere", place.path("key")).expect("a link");
    assert_eq!(place.run(&keygen).status, 1);
    assert!(!place.has("elsewhere"));
}

#[test]
fn a_private_key_that_others_can_read_is_not_used() {
    let place = Place::with_statement();
    for mode in [0o640, 0o604, 0o620] {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(place.path("key"), permissions).expect("a mode");
        let ended = place.run(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            "i",
            "--subject",
            "s",
            "--out",
            "other",
            "file",
        ]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (1, Some("key-permissions")));
        assert!(!place.has("other"));
    }
}

/// Its mode is no fault: everybody may read it.
#[test]
fn a_public_key_in_the_place_of_the_private_one_is_called_one() {
    let place = Place::with_statement();
    for mode in [0o644, 0o600] {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(place.path("key.pub"), permissions).expect("a mode");
        let named = ["--issuer", "i", "--subject", "s", "--out", "other", "file"];
        let ended = place.run(&[&["sign", "--key", "key.pub"], &named[..]].concat());
        assert_eq!((ended.status, ended.json["error"].as_str()), (3, Some("key")), "{ended:?}");
        let message = "key.pub is a public key: --key takes the private one";
        assert!(ended.stderr.contains(message), "{}", ended.stderr);
        assert!(!place.has("other"));
    }
}

/// CLI-167.
#[test]
fn the_content_type_of_a_list_is_signed_for_no_file() {
    let place = Place::with_statement();
    let sign = |content_type: &str| {
        let named = ["sign", "--key", "key", "--issuer", "i", "--subject", "s/1"];
        let rest = ["--content-type", content_type, "--out", "other", "file"];
        place.run(&[&named[..], &rest].concat())
    };
    for content_type in [
        "text/plain; scitt-list=1",
        "text/plain;scitt-list=1",
        "TEXT/PLAIN ;\tSCITT-List = 2",
        "text/plain; charset=utf-8; scitt-list=\"1\"",
        "text/plain; \"scitt-list\"=1",
        "application/json; scitt-list",
    ] {
        let ended = sign(content_type);
        let found = (ended.status, ended.json["error"].as_str());
        assert_eq!(found, (3, Some("content-type")), "{content_type}");
        assert!(!place.has("other"), "{content_type}");
    }
    let ended = sign("application/scitt-list+json; title=scitt-list");
    assert_eq!(ended.status, 0, "only the parameter is kept: {ended:?}");
}

/// CLI-159.
#[test]
fn a_personal_subject_is_signed_only_if_that_is_allowed() {
    let place = Place::with_statement();
    for (at, subject) in
        ["tel:+15550100199", "urn:example:alice@example.org", "sip:alice@example.org"]
            .into_iter()
            .enumerate()
    {
        let out = format!("personal-{at}");
        let sign =
            ["sign", "--key", "key", "--issuer", "i", "--subject", subject, "--out", &out, "file"];
        let ended = place.run(&sign);
        assert_eq!((ended.status, &ended.json["error"]), (3, &"personal-subject".into()));
        let message = ended.json["message"].as_str().expect("a message");
        assert!(message.contains("--allow-personal-subject"), "{message}");
        assert!(!message.contains("alice") && !message.contains("555"), "{message}");
        assert!(!place.path(&out).exists(), "{subject}");
        let json = place.ok(&[&sign[..], &["--allow-personal-subject"]].concat());
        assert_eq!(json["subject"], subject);
    }
}

/// CLI-179.
#[test]
fn a_time_in_a_uuid_of_the_subject_is_a_warning() {
    let place = Place::with_statement();
    for (at, (id, warning)) in [
        ("017f22e2-79b0-7cc3-98c4-dc0c0c07398f", Some("holds the time")),
        ("2489e9ad-2ee2-8e00-8ec9-32d5f69181c0", Some("can hold the time")),
        ("919108f7-52d1-4320-9bac-f847db4148a8", None),
    ]
    .into_iter()
    .enumerate()
    {
        let (subject, out) = (format!("urn:uuid:{id}"), format!("uuid-{at}"));
        let json = place.ok(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            "i",
            "--subject",
            &subject,
            "--out",
            &out,
            "file",
        ]);
        assert_eq!(json["subject"], subject);
        let warnings = json["warnings"].as_array().expect("a list");
        assert_eq!(warnings.len(), usize::from(warning.is_some()), "{warnings:?}");
        if let Some(warning) = warning {
            let text = warnings[0].as_str().expect("a text");
            assert!(text.contains(warning) && !text.contains(id), "{text}");
        }
    }
}

#[test]
fn a_statement_holds_the_digest_and_not_the_file() {
    let content: Vec<u8> = (0..200_000_u32).flat_map(u32::to_be_bytes).collect();
    for (name, hash) in [
        ("sha-256", HashAlgorithm::Sha256),
        ("sha-384", HashAlgorithm::Sha384),
        ("sha-512", HashAlgorithm::Sha512),
    ] {
        let place = Place::new();
        place.write("file", &content);
        place.ok(&["keygen", "--algorithm", "ml-dsa-65", "--out", "key"]);
        let json = place.ok(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            "https://issuer.example",
            "--subject",
            "s",
            "--hash",
            name,
            "--content-type",
            "application/json",
            "--out",
            "statement",
            "file",
        ]);
        let statement = Statement::read(&place.read("statement")).expect("a statement");
        let digest = hash.digest(&content);
        assert_eq!(statement.hash_envelope(), Ok(Some((hash, digest.as_slice()))));
        assert_eq!((statement.issuer(), statement.subject()), ("https://issuer.example", "s"));
        assert!(statement.issued_at().is_some_and(|time| time > 1_700_000_000), "the time");
        assert_eq!(json["digest"]["algorithm"], name);
        assert_eq!(json["issuer"], "https://issuer.example");
        place.ok(&[
            "verify",
            "--statement",
            "statement",
            "--issuer-key",
            "key.pub",
            "--file",
            "file",
        ]);
    }
}

#[test]
fn a_statement_that_a_service_would_refuse_is_not_written() {
    let place = Place::with_statement();
    let long = "s".repeat(257);
    for (issuer, subject, error) in [
        ("", "s", "claims"),
        ("i", "", "claims"),
        ("i", long.as_str(), "claim-length"),
        ("i\u{1b}[2J", "s", "claim-character"),
    ] {
        let ended = place.run(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            issuer,
            "--subject",
            subject,
            "--out",
            "other",
            "file",
        ]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (3, Some(error)));
        assert!(!place.has("other"));
    }
    let sign = ["--issuer", "i", "--subject", "s", "--out", "statement", "file"];
    let ended = place.run(&[&["sign", "--key", "key"], &sign[..]].concat());
    assert_eq!((ended.status, ended.json["error"].as_str()), (1, Some("exists")));
    let ended = place.run(&[&["sign", "--key", "key.pub"], &sign[..]].concat());
    assert_ne!(ended.status, 0, "a public key signs nothing");
}

const VERIFY: [&str; 5] = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];

fn verify(more: &[&'static str]) -> Vec<&'static str> {
    [&VERIFY[..], more].concat()
}

#[test]
fn verify_says_what_is_proven_and_what_is_not() {
    let place = Place::with_statement();
    let log = Log::new(KeyType::MlDsa65);
    place.write("receipt", &log.receipt(&place.read("statement")));
    place.write("service.pem", log.0.public_key().to_pem().as_bytes());

    let json = place.ok(&VERIFY);
    assert_eq!(words(&json, "proven"), ["issuer-signature"]);
    let not_proven = ["issuer-identity", "truth", "wanted-subject", "file", "registered"];
    assert_eq!(words(&json, "not_proven"), not_proven);

    let receipt = ["--receipt", "receipt", "--service-key", "service.pem"];
    let all = verify(&[&["--file", "file"], &receipt[..], &["--service-name", NAME]].concat());
    let json = place.ok(&all);
    assert_eq!(words(&json, "proven"), ["issuer-signature", "file", "registered"]);
    let not_proven = [
        "issuer-identity",
        "truth",
        "wanted-subject",
        "service-identity",
        "time",
        "position",
        "one-log",
        "newest",
        "key-state",
    ];
    assert_eq!(words(&json, "not_proven"), not_proven);
    assert_eq!(json["receipts"][0]["service"]["name"], NAME);
    assert_eq!(json["receipts"][0]["service"]["registered_at"], 1_798_000_000);
}

/// CLI-195: an old release is signed and registered too, so its files must not pass for
/// those of a new one.
#[test]
fn verify_compares_the_subject() {
    let place = Place::with_statement();
    let json = place.ok(&verify(&["--subject", "urn:example:1", "--file", "file"]));
    assert_eq!(words(&json, "proven"), ["issuer-signature", "wanted-subject", "file"]);
    assert!(!words(&json, "not_proven").contains(&"wanted-subject".to_owned()), "{json}");

    // No beginning, no pattern, no other case, and the file is not looked at any more.
    for given in
        ["urn:example:2", "urn:example:", "urn:example:*", "urn:example:10", "URN:example:1", ""]
    {
        let ended = place.run(&verify(&["--subject", given, "--file", "missing"]));
        assert_eq!((ended.status, &ended.json["error"]), (4, &"subject".into()), "{given}");
        assert_eq!(words(&ended.json, "proven"), ["issuer-signature"], "{given}");
        assert!(ended.stderr.contains("is about \"urn:example:1\""), "{}", ended.stderr);
    }
    // Somebody else's signature says nothing about a subject.
    place.ok(&["keygen", "--out", "other"]);
    let other = ["verify", "--statement", "statement", "--issuer-key", "other.pub"];
    let ended = place.run(&[&other[..], &["--subject", "urn:example:2"]].concat());
    assert_eq!(ended.json["error"], "signature");
}

#[test]
fn verify_fails_for_every_wrong_part_and_keeps_what_was_proven() {
    let place = Place::with_statement();
    place.write("other-file", b"the content, which stays hers");
    place.ok(&["keygen", "--out", "other"]);
    let log = Log::new(KeyType::MlDsa65);
    let statement = place.read("statement");
    place.write("receipt", &log.receipt(&statement));
    place.write("service.pem", log.0.public_key().to_pem().as_bytes());
    let sign = ["--issuer", "i", "--subject", "urn:example:1", "--out", "second", "file"];
    place.ok(&[&["sign", "--key", "key"], &sign[..]].concat());
    place.write("receipt-of-second", &log.receipt(&place.read("second")));
    let mut changed = statement;
    *changed.last_mut().expect("a signature") ^= 1;
    place.write("changed", &changed);

    let receipt = |receipt, key| vec!["--file", "file", "--receipt", receipt, "--service-key", key];
    let named = [receipt("receipt", "service.pem"), vec!["--service-name", "another"]].concat();
    for (arguments, error, proven) in [
        (verify(&["--file", "other-file"]), "file-digest", &["issuer-signature"][..]),
        (verify(&receipt("receipt", "other.pub")), "signature", &["issuer-signature", "file"]),
        (
            verify(&receipt("receipt-of-second", "service.pem")),
            "signature",
            &["issuer-signature", "file"],
        ),
        (verify(&named), "issuer", &["issuer-signature", "file"]),
        (vec!["verify", "--statement", "statement", "--issuer-key", "other.pub"], "signature", &[]),
        (vec!["verify", "--statement", "changed", "--issuer-key", "key.pub"], "signature", &[]),
    ] {
        let ended = place.run(&arguments);
        assert_eq!(ended.status, 4, "{arguments:?}");
        assert_eq!(ended.json["result"], "error");
        assert_eq!(ended.json["error"], error, "{arguments:?}");
        assert_eq!(words(&ended.json, "proven"), proven, "{arguments:?}");
        assert!(ended.stderr.starts_with("scitt-client verify: "));
    }
}

#[test]
fn verify_says_of_each_signature_whether_it_is_post_quantum() {
    for (issuer, issuer_name) in [("ml-dsa-65", "ML-DSA-65"), ("es256", "ES256")] {
        for (service, service_name) in [(KeyType::MlDsa87, "ML-DSA-87"), (KeyType::P256, "ES256")] {
            let place = Place::new();
            place.write("file", b"content");
            place.ok(&["keygen", "--algorithm", issuer, "--out", "key"]);
            let sign = ["--issuer", "i", "--subject", "s", "--out", "statement", "file"];
            place.ok(&[&["sign", "--key", "key"], &sign[..]].concat());
            let log = Log::new(service);
            place.write("receipt", &log.receipt(&place.read("statement")));
            place.write("service.pem", log.0.public_key().to_pem().as_bytes());

            let alone = place.run(&VERIFY);
            assert_eq!(alone.status, if issuer == "es256" { 11 } else { 0 }, "{alone:?}");

            let all = verify(&["--receipt", "receipt", "--service-key", "service.pem"]);
            let json = place.ok(&[&all[..], &["--allow-classical-signatures"]].concat());
            assert_eq!(words(&json, "proven"), ["issuer-signature", "registered"]);
            assert_eq!(json.get("post_quantum"), None, "one word for two signatures");
            let found: Vec<_> = json["signatures"].as_array().expect("a list").iter().collect();
            let expected = [("statement", issuer_name), ("receipt", service_name)];
            assert_eq!(found.len(), expected.len());
            for (found, (part, name)) in found.iter().zip(expected) {
                assert_eq!(
                    (found["part"].as_str(), found["algorithm"].as_str()),
                    (Some(part), Some(name))
                );
                assert_eq!(found["post_quantum"], name != "ES256");
            }

            let ended = place.run(&all);
            let message = ended.json["message"].as_str().unwrap_or_default();
            for (part, name) in expected {
                let named = message.contains(&format!("{part} ({name})"));
                assert_eq!(named, name == "ES256", "{message}");
            }
            let every = issuer_name != "ES256" && service_name != "ES256";
            assert_eq!(ended.status, if every { 0 } else { 11 }, "{ended:?}");
            let error = (!every).then_some("classical-signature");
            assert_eq!(ended.json["error"].as_str(), error);
            assert_eq!(ended.json["signatures"], json["signatures"]);
            assert_eq!(ended.json.get("post_quantum"), None);
            let proven = [("issuer-signature", issuer_name), ("registered", service_name)];
            let proven = proven.iter().filter(|(_, name)| *name != "ES256").map(|(word, _)| *word);
            assert_eq!(words(&ended.json, "proven"), proven.collect::<Vec<_>>());
            assert_eq!(message.contains("--allow-classical-signatures"), !every, "{message}");
            // Scripts for 0.1.0 have the option that is now the default.
            let old = place.run(&[&all[..], &["--require-post-quantum"]].concat());
            assert_eq!(old.status, ended.status);
            assert!(old.stderr.contains("--require-post-quantum does nothing"), "{old:?}");
        }
    }
    // A signature that does not verify is another failure.
    let place = Place::with_statement();
    place.ok(&["keygen", "--out", "other"]);
    let ended = place.run(&["verify", "--statement", "statement", "--issuer-key", "other.pub"]);
    assert_eq!(ended.status, 4);
}

#[test]
fn a_file_with_several_service_keys_chooses_by_the_receipt() {
    let place = Place::with_statement();
    let (old, new) = (Log::new(KeyType::P256), Log::new(KeyType::P256));
    let both = old.0.public_key().to_pem() + &new.0.public_key().to_pem();
    place.write("service.pem", both.as_bytes());
    for log in [old, new] {
        place.write("receipt", &log.receipt(&place.read("statement")));
        let receipt = ["--receipt", "receipt", "--service-key", "service.pem"];
        place.ok(&verify(&[&receipt[..], &["--allow-classical-signatures"]].concat()));
    }
}

#[test]
fn inspect_shows_and_says_that_it_checks_nothing() {
    let place = Place::with_statement();
    let log = Log::new(KeyType::P256);
    place.write("receipt", &log.receipt(&place.read("statement")));

    let json = place.ok(&["inspect", "statement"]);
    assert_eq!(
        (json["kind"].as_str(), json["checked"].as_bool()),
        (Some("statement"), Some(false))
    );
    assert_eq!(json["issuer"], "https://issuer.example");
    assert_eq!(json["hash_only_profile"], "ok");
    assert_eq!(json["algorithm"], "ML-DSA-65");
    assert_eq!(json["algorithm_number"], -49);
    assert_eq!(json["post_quantum"], true);
    let json = place.ok(&["inspect", "receipt"]);
    assert_eq!((json["kind"].as_str(), json["checked"].as_bool()), (Some("receipt"), Some(false)));
    assert_eq!(json["protected"]["15"]["1"], NAME);
    let made = place.ok(&["inspect", "key.pub"]);
    assert_eq!(made["kind"], "public-key");
    assert_eq!(made["keys"][0]["type"], "ml-dsa-65");
    assert_eq!(made["keys"][0]["post_quantum"], true);

    // A private key by mistake: an error, and nothing of it in the output.
    let output = place.output(&["inspect", "key"]);
    assert_eq!(output.status.code(), Some(3));
    let printed = String::from_utf8([output.stdout, output.stderr].concat()).expect("a text");
    for line in secret_lines(&place.read("key")) {
        assert!(!printed.contains(&line), "the key is printed");
    }
    for (name, bytes) in [("empty", Vec::new()), ("long", vec![0x40; 70_000])] {
        place.write(name, &bytes);
        assert_eq!(place.run(&["inspect", name]).status, 3, "{name}");
    }
    assert_eq!(place.run(&["inspect", "nothing-here"]).status, 1);
}

#[test]
fn the_output_cannot_control_a_terminal() {
    let place = Place::with_statement();
    let subject = "a \u{202e}\u{9b}31m\u{1f512} name";
    // U+009B is a control character, so `sign` would refuse it: an attacker
    // writes the statement without this program.
    let key = place.read("key");
    let key = SigningKey::from_pkcs8_pem(std::str::from_utf8(&key).expect("a text"));
    let key = key.expect("a private key");
    let hash = HashAlgorithm::Sha256;
    let statement = scitt::statement::Draft::hash_envelope("i", subject, hash, &[1; 32])
        .and_then(|draft| draft.key(key.public_key()).prepare(scitt::key::Algorithm::MlDsa65))
        .and_then(|unsigned| unsigned.sign(&key))
        .expect("a statement");
    place.write("odd", &statement);
    let output = place.output(&["inspect", "odd"]);
    let printable = |byte: &u8| matches!(byte, b' '..=b'~' | b'\n');
    assert!(output.stdout.iter().all(printable), "printable ASCII only");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(json["subject"], subject, "and still the same text");
}

#[test]
fn a_wrong_command_line_ends_with_2_and_the_help_says_the_rest() {
    let place = Place::with_statement();
    for arguments in [
        &["keygen", "--algorithm", "rs256", "--out", "k"][..],
        &verify(&["--receipt", "statement"]),
        &verify(&["--service-name", "a"]),
        &verify(&["--require-receipts", "1"]),
        &verify(&["--service-key", "key.pub", "--require-receipts", "0"]),
        &verify(&["--digest", "sha-256:00"]),
        &verify(&["--require-post-quantum", "--allow-classical-signatures"]),
        &["sign", "--key", "key", "--issuer", "i", "--subject", "s", "--out", "o"],
        &["attach", "--statement", "statement", "--out", "o"],
        &verify(&["--operator-key", "key.pub"]),
        &verify(&["--known-statement", "statement"]),
        &[],
    ] {
        assert_eq!(place.output(arguments).status.code(), Some(2), "{arguments:?}");
    }
    let help = command(&place.path("")).arg("--help").output().expect("the help").stdout;
    let help = String::from_utf8(help).expect("a text");
    for word in
        ["Not in this version", "Exit status", "\n  12  ", "\n  13  ", "FIPS 203", "FIPS 204"]
    {
        assert!(help.contains(word), "{word:?} is in the help");
    }
}

/// Of each kind of file: the message names it and the fault, and not its content.
#[test]
fn a_file_that_cannot_be_read_as_pem_is_named_without_its_content() {
    let place = Place::with_statement();
    let sign = ["sign", "--issuer", "i", "--subject", "s", "--out", "other", "--key"];
    let certificates = ["key", "--certificates", "broken", "file"];
    let register = ["find", "--subject", "s", "--url", "https://127.0.0.1:1", "--ca", "broken"];
    for (arguments, label) in [
        ([&sign[..], &["broken", "file"]].concat(), "PRIVATE KEY"),
        ([&sign[..], &certificates].concat(), "CERTIFICATE"),
        (vec!["verify", "--statement", "statement", "--issuer-key", "broken"], "PUBLIC KEY"),
        (register.to_vec(), "CERTIFICATE"),
    ] {
        for (fault, text) in broken_pem::unreadable(label) {
            place.write("broken", text.as_bytes());
            let permissions = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(place.path("broken"), permissions).expect("a mode");
            let output = place.output(&arguments);
            let told = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{arguments:?}, {fault}: {told}");
            assert!(told.contains("broken"), "{arguments:?}, {fault}: {told}");
            broken_pem::assert_no_content(&told, fault);
            broken_pem::assert_no_content(&String::from_utf8_lossy(&output.stdout), fault);
        }
    }
}
