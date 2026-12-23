// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Decision D19: post-quantum signatures are the rule, and an exception is
//! named, and seen wherever somebody looks.

mod common;

use std::path::Path;
use std::process::Output;

use common::{Directory, ISSUER, Log, Server, draft, program, sign};
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::signer::SigningKey;
use scitt_server::{Service, read_private_key, verify};

const OLD: &str = "https://old.example";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn init(place: &Path, data: &str, options: &[&str]) -> Output {
    let mut command = program();
    command.args(["init", "--url", "https://log.example", "--data", data]).args(options);
    command.current_dir(place).output().expect("it ends")
}

fn write_public(place: &Path, name: &str, key: &PublicKey) {
    std::fs::write(place.join(name), key.to_pem()).expect("a file");
}

#[test]
fn a_new_log_has_post_quantum_keys_only() {
    let place = Directory::new();
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    write_public(place.path(), "issuer.pem", issuer.public_key());
    let usual = ["--issuer", ISSUER, "issuer.pem"];
    for (data, more, key_type, lines) in [
        ("usual", &[][..], KeyType::MlDsa65, 1),
        ("larger", &["--algorithm", "ml-dsa-87"], KeyType::MlDsa87, 1),
        ("more", &["--classical-checkpoint-key"], KeyType::MlDsa65, 2),
    ] {
        let output = init(place.path(), data, &[&usual[..], more].concat());
        assert!(output.status.success(), "{}", text(&output.stderr));
        let file = |name: &str| place.path().join(data).join(name);
        for name in ["receipt-key.pem", "operator-key.pem"] {
            let key = read_private_key(&file(name)).expect("a key");
            assert_eq!(key.public_key().key_type(), key_type, "{data}: {name}");
        }
        let keys = std::fs::read_to_string(file("checkpoint-public-keys.txt")).expect("the keys");
        let keys: Vec<KeyLine> = keys.lines().map(|line| line.parse().expect("a key")).collect();
        assert_eq!(keys.len(), lines, "{data}: checkpoint keys");
        let first = keys[0].signature_type();
        assert_eq!(first, SignatureType::MlDsa44Cosignature, "{data}: the first of them");
    }
    let output = init(place.path(), "old", &[&usual[..], &["--algorithm", "es256"]].concat());
    assert!(!output.status.success(), "a classical receipt key is no choice");
}

/// SRV-225: the three commands with which an operator lets one in.
#[test]
fn each_step_of_a_new_policy_names_a_classical_issuer() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let old = SigningKey::generate(KeyType::Ed25519).expect("a key");
    write_public(place.path(), "old.pem", old.public_key());
    write_public(place.path(), "new.pem", log.issuer.public_key());
    let data = log.path().to_str().expect("a text");
    let policy = |arguments: &[&str]| {
        let mut command = program();
        command.arg("policy").args(arguments).current_dir(place.path());
        let output = command.output().expect("it ends");
        (output.status.success(), text(&output.stdout), text(&output.stderr))
    };
    let warning = format!("CLASSICAL ISSUER: the policy lets {OLD:?} sign without ML-DSA");

    let (done, json, error) = policy(&["next", "--data", data]);
    assert!(done && !json.is_empty() && !error.contains("CLASSICAL"), "no such issuer: {error}");
    for (option, key, why) in [
        ("--issuer", "old.pem", "the key is not one for ML-DSA"),
        ("--classical-issuer", "new.pem", "the key is one for ML-DSA"),
    ] {
        let (done, json, error) = policy(&["next", "--data", data, option, OLD, key]);
        assert!(!done && json.is_empty() && error.contains(why), "{option} {key}: {error}");
    }
    let (done, json, error) =
        policy(&["next", "--data", data, "--classical-issuer", OLD, "old.pem"]);
    assert!(done && error.contains(&warning), "next: {error}");
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    let row = &value["issuers"][1];
    assert_eq!((&row["iss"], &row["algorithms"][2]), (&OLD.into(), &(-19).into()), "{json}");

    std::fs::write(place.path().join("policy.json"), json).expect("a file");
    let key = log.path().join("operator-key.pem");
    let key = key.to_str().expect("a text");
    let (done, summary, error) =
        policy(&["sign", "--key", key, "--out", "policy.cose", "policy.json"]);
    assert!(done, "sign: {error}");
    let (_, of_issuer) = summary.split_once(&format!("issuer {OLD:?}")).expect("the issuer");
    let line = of_issuer.lines().nth(1).expect("a line below the issuer");
    assert_eq!(line, "    CLASSICAL: may also sign without ML-DSA: Ed25519", "{summary}");
    assert_eq!(summary.matches("CLASSICAL").count(), 1, "that issuer only: {summary}");

    let (done, _, error) = policy(&["apply", "--data", data, "policy.cose"]);
    assert!(done && error.contains(&warning), "apply: {error}");
    let service = Service::open(log.path()).expect("the log");
    let statement = sign(&old, draft(OLD, "urn:1").key(old.public_key()));
    service.register(&statement).expect("the policy is in force");
}

#[test]
fn a_classical_issuer_is_named_everywhere() {
    let place = Directory::new();
    let old = SigningKey::generate(KeyType::Ed25519).expect("a key");
    write_public(place.path(), "old.pem", old.public_key());
    let output = init(place.path(), "log", &["--issuer", OLD, "old.pem"]);
    let error = text(&output.stderr);
    assert!(!output.status.success() && error.contains("not one for ML-DSA"), "{error}");
    assert!(!place.path().join("log").exists(), "nothing is made");

    let log = Log::with(|setup| setup.classical_issuer(OLD, old.public_key().clone()));
    let errors = place.path().join("errors");
    let mut command = program();
    command.args([
        "serve",
        "--plain-http",
        "--listen",
        "127.0.0.1:0",
        "--metrics",
        "127.0.0.1:0",
        "--data",
    ]);
    command.arg(log.path());
    let file = std::fs::File::create(&errors).expect("a file");
    let server = Server::run_with(command, file.into()).expect("it starts");
    let classical = |subject: &str| sign(&old, draft(OLD, subject).key(old.public_key()));
    assert_eq!(server.post(&classical("urn:1")).status, 201, "it may");
    assert_eq!(server.post(&classical("urn:2")).status, 201, "it may");
    assert_eq!(server.post(&log.statement("urn:3")).status, 201, "a post-quantum one");
    // The exception is for one issuer, and not for the log.
    let forged = sign(&old, draft(ISSUER, "urn:4").key(old.public_key()));
    assert_eq!(server.post(&forged).word(), "algorithm", "another issuer may not");

    let metrics = server.metrics.expect("an address");
    let metrics = common::send(metrics, "GET", "/metrics", &[], b"").expect("the metrics");
    let metrics = text(&metrics.body);
    for line in [
        "scitt_entries_by_signature{signature=\"post-quantum\"} 3",
        "scitt_entries_by_signature{signature=\"classical\"} 2",
    ] {
        assert!(metrics.contains(line), "{line} in\n{metrics}");
    }
    drop(server);
    let shown = std::fs::read_to_string(&errors).expect("the output");
    assert!(shown.contains(&format!("the policy lets {OLD:?} sign without ML-DSA")), "{shown}");
    assert!(shown.contains("cannot see whether it does"), "what the proxy has to do: {shown}");

    let mut command = program();
    let output = command.args(["verify", "--data"]).arg(log.path()).output().expect("it ends");
    let shown = text(&output.stdout);
    let line = format!("CLASSICAL: 2 entries of {OLD:?} are signed without ML-DSA");
    assert!(shown.contains(&line), "{shown}");
    let verified = verify(log.path(), &[]).expect("a good log");
    assert_eq!(verified.classical().collect::<Vec<_>>(), [(OLD, 2)], "the same in the library");
    let usual = Log::with(|setup| setup);
    let output = program().args(["verify", "--data"]).arg(usual.path()).output().expect("it ends");
    let shown = text(&output.stdout);
    assert!(shown.contains("post-quantum") && !shown.contains("CLASSICAL"), "{shown}");
}
