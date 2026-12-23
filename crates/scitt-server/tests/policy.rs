// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The policy is changed in the log.

mod common;

use std::hash::{BuildHasher as _, RandomState};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{Directory, ISSUER, Log, draft, program, sign};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt_server::{
    Change, PolicyChanges, RegisterError, Service, next_policy, read_private_key, sign_change,
    verify,
};

const NEW: &str = "https://new.example";

fn operator(log: &Log) -> SigningKey {
    read_private_key(&log.path().join("operator-key.pem")).expect("the operator key")
}

/// Applies the next policy, with changes to the issuers and to its text.
fn change(
    log: &Log,
    changes: &PolicyChanges,
    edit: impl Fn(String) -> String,
    key: &SigningKey,
) -> Result<u64, scitt_server::Error> {
    let json = edit(next_policy(log.path(), changes)?);
    let signed = sign_change(Change::Policy, json.as_bytes(), key)?;
    Service::open(log.path())?.apply(Change::Policy, signed.statement())
}

/// The first word of a refusal.
fn refused(service: &Service, statement: &[u8]) -> String {
    match service.register(statement) {
        Err(RegisterError::Refused(refusal)) => {
            refusal.detail().split(':').next().expect("a word").to_owned()
        }
        other => panic!("{other:?}"),
    }
}

/// SRV-204, SRV-220: each entry is judged by the policy before it.
#[test]
fn a_policy_is_in_force_from_the_next_entry_on() {
    let log = Log::new(Algorithm::MlDsa65);
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let new = |subject: &str| sign(&issuer, draft(NEW, subject).key(issuer.public_key()));
    let service = Service::open(log.path()).expect("the log");
    service.register(&log.statement("urn:1")).expect("an issuer of the first policy");
    assert_eq!(refused(&service, &new("urn:1")), "issuer", "not yet an issuer");
    drop(service);

    let changes = PolicyChanges::default().without_issuer(ISSUER);
    let changes = changes.issuer(NEW, issuer.public_key().clone());
    let same = |json| json;
    assert_eq!(change(&log, &changes, same, &operator(&log)), Ok(3), "the next entry");
    let service = Service::open(log.path()).expect("the log, with the new policy");
    service.register(&new("urn:2")).expect("the new issuer");
    assert_eq!(refused(&service, &log.statement("urn:2")), "issuer", "the old issuer");
    let known = service.checkpoint(None).expect("the log").expect("a checkpoint");
    drop(service);
    assert_eq!(verify(log.path(), &[known]).expect("a good log").size(), 5, "all entries");

    // The new policy too early, for a statement that is in the log.
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    db.execute("DELETE FROM own WHERE number = 3", []).expect("the list");
    drop(db);
    let error = verify(log.path(), &[]).expect_err("a wrong list").to_string();
    assert!(error.contains("the list"), "{error}");
    let error = Service::open(log.path()).expect_err("the old policy").to_string();
    assert!(error.contains("the list"), "a start does not take the old policy: {error}");
}

/// SRV-202, SRV-206, SRV-216.
#[test]
fn only_the_operator_makes_the_next_policy() {
    let log = Log::new(Algorithm::MlDsa65);
    let key = operator(&log);
    let other = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let same = |json: String| json;
    let refused = |result: Result<u64, scitt_server::Error>| result.expect_err("refused");
    let error = refused(change(&log, &PolicyChanges::default(), same, &other)).to_string();
    assert!(error.contains("no operator key"), "{error}");
    for (what, from, to) in [
        ("a gap", "\"number\": 2", "\"number\": 3"),
        ("another name", "https://log.example\"", "https://log.example/x\""),
        ("another origin", "log.example/tlog/1\"", "log.example/tlog/2\""),
        ("another previous one", "\"previous\": \"", "\"previous\": \"0"),
    ] {
        let edit = |json: String| {
            assert!(json.contains(from), "{what}: {json}");
            json.replace(from, to)
        };
        refused(change(&log, &PolicyChanges::default(), edit, &key));
    }
    let missing = refused(change(&log, &PolicyChanges::default().without_issuer(NEW), same, &key))
        .to_string();
    assert!(missing.contains("no such issuer"), "{missing}");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 2, "nothing is written");

    // The operator's key is replaced: the old one signs that, and no more.
    let keys = |json: String| {
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
        value["operator_keys"] = value["issuers"][0]["keys"].clone();
        value.to_string()
    };
    assert_eq!(change(&log, &PolicyChanges::default(), keys, &key), Ok(2), "signed by the old key");
    refused(change(&log, &PolicyChanges::default(), same, &key));
    assert_eq!(
        change(&log, &PolicyChanges::default(), same, &log.issuer),
        Ok(3),
        "signed by the new key"
    );
}

/// An operator who logs an older policy again must not believe that it is in
/// force.
#[test]
fn an_older_policy_does_not_come_back() {
    let log = Log::new(Algorithm::MlDsa65);
    let key = operator(&log);
    let policy = || {
        let json = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
        sign_change(Change::Policy, json.as_bytes(), &key).expect("a signature")
    };
    let apply = |signed: &scitt_server::Signed| {
        Service::open(log.path())?.apply(Change::Policy, signed.statement())
    };
    let second = policy();
    assert_eq!(apply(&second), Ok(2), "logged");
    assert_eq!(apply(&second), Ok(2), "again, while it is in force");
    let third = policy();
    assert_eq!(apply(&third), Ok(3), "the next one");
    let error = apply(&second).expect_err("an older one").to_string();
    assert!(error.contains("a newer policy is in force"), "{error}");
    assert_eq!(apply(&third), Ok(3), "the one in force");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "each once");
}

/// The JSON comes from the server, and the operator's terminal shows it.
#[test]
fn what_the_operator_sees_has_no_control_characters() {
    let place = Directory::new();
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    let file = place.path().join("key.pem");
    std::fs::write(&file, pem.as_str()).expect("a key file");
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&file, private).expect("the mode");
    let evil = "\\u001b[2J\\u009b1m\\u202e";
    let policy = |name: &str| {
        format!(
            "{{\"type\":\"override\",\"version\":1,\"name\":\"{name}\",\"origin\":\"o\",\"size\":3,\
             \"root\":\"{name}\"}}"
        )
    };
    let unknown = format!("{{\"type\":\"override\",\"{evil}\":1}}");
    for (kind, json) in
        [("override", policy(evil)), ("override", unknown.clone()), ("policy", unknown)]
    {
        std::fs::write(place.path().join("json"), json).expect("a file");
        let _ = std::fs::remove_file(place.path().join("out"));
        let mut command = program();
        command.args([kind, "sign", "--key", "key.pem", "--out", "out", "json"]);
        let output = run(command.current_dir(place.path()));
        for shown in [output.stdout, output.stderr] {
            let shown = String::from_utf8(shown).expect("a text");
            let bad = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
            assert!(!shown.contains(bad), "{shown:?}");
        }
    }
}

fn run(command: &mut Command) -> Output {
    command.output().expect("it ends")
}

/// SRV-207, SRV-208: the three commands, killed at any moment in the last.
#[test]
fn an_operator_changes_the_policy_with_three_commands() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let file = |name: &str| place.path().join(name);
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    std::fs::write(file("new.pem"), issuer.public_key().to_pem()).expect("a file");
    let apply = |statement: &Path| {
        let mut command = program();
        command.args(["policy", "apply", "--data"]).arg(log.path()).arg(statement);
        command
    };
    let mut server = Some(log.start());
    for round in 0..20_u32 {
        let name = format!("{NEW}/{round}");
        let mut next = program();
        next.args(["policy", "next", "--data"]).arg(log.path()).args(["--issuer", &name]);
        let next = run(next.arg(file("new.pem")));
        assert!(next.status.success(), "{}", String::from_utf8_lossy(&next.stderr));
        let (json, signed) = (file("policy.json"), file(&format!("policy-{round}.cose")));
        std::fs::write(&json, next.stdout).expect("a file");
        let mut sign = program();
        sign.args(["policy", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
        let sign = run(sign.arg("--out").arg(&signed).arg(&json));
        let text = String::from_utf8_lossy(&sign.stdout);
        assert!(text.contains(&format!("{name:?}")), "it shows the issuer: {text}");
        assert!(text.contains(&format!("policy {}", round + 2)), "and the number: {text}");

        if let Some(server) = server.take() {
            let error = run(&mut apply(&signed)).stderr;
            let error = String::from_utf8_lossy(&error);
            assert!(error.contains("another process"), "beside the service: {error}");
            drop(server);
        }
        let mut command = apply(&signed);
        let mut child = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("runs");
        std::thread::sleep(Duration::from_micros(RandomState::new().hash_one(round) % 30_000));
        child.kill().expect("a kill");
        child.wait().expect("an end");
        // Again, whether it was logged or not.
        for _ in 0..2 {
            let done = run(&mut apply(&signed));
            let number = u64::from(round) + 2;
            let text = String::from_utf8_lossy(&done.stdout);
            assert!(text.contains(&format!("entry {number},")), "{text}");
        }
    }
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 22, "each once");
}
