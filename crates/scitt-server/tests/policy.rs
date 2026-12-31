// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The policy is changed in the log.

mod common;

use std::hash::{BuildHasher as _, RandomState};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{Directory, ISSUER, LOG, Log, draft, program, sign};
use scitt::checkpoint::SignedCheckpoint;
use scitt::key::{Algorithm, KeyType};
use scitt::receipt::{Receipt, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, Statement};
use scitt_server::{
    Change, PolicyChanges, RegisterError, Service, Setup, WitnessAccess, next_policy,
    read_private_key, sign_change, verify,
};

const NEW: &str = "https://new.example";

/// What `policy next` of scitt-server 0.1.0-alpha.2 printed.
const ALPHA_2: &str = include_str!("policy-0.1.0-alpha.2.json");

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
    let applied = scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        Change::Policy,
        signed.statement(),
    )?;
    Ok(applied.entry())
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

/// SRV-242: by the library and by the commands.
#[test]
fn an_issuer_is_kept_to_its_subjects() {
    let log = Log::with(|setup| setup.subject_prefix(ISSUER, "urn:a:"));
    let service = Service::open(log.path()).expect("the log");
    service.register(&log.statement("urn:a:1")).expect("a subject of the issuer");
    assert_eq!(refused(&service, &log.statement("urn:b:1")), "subject");
    drop(service);

    // One more, and one that is there already.
    let changes = PolicyChanges::default();
    let changes = changes.subject_prefix(ISSUER, "urn:b:").subject_prefix(ISSUER, "urn:a:");
    assert_eq!(change(&log, &changes, |json| json, &operator(&log)), Ok(3));
    let service = Service::open(log.path()).expect("the log, with the new policy");
    for subject in ["urn:a:2", "urn:b:1"] {
        service.register(&log.statement(subject)).expect(subject);
    }
    assert_eq!(refused(&service, &log.statement("urn:c:1")), "subject");
    drop(service);

    for (name, prefix, says) in
        [(NEW, "urn:a:", "no such issuer"), (ISSUER, "", "it limits nothing")]
    {
        let changes = PolicyChanges::default().subject_prefix(name, prefix);
        let error = next_policy(log.path(), &changes).expect_err(says).to_string();
        assert!(error.contains(says), "{error}");
    }

    let prefixes = |json: &[u8]| {
        let json: serde_json::Value = serde_json::from_slice(json).expect("JSON");
        json["issuers"][0]["sub_prefixes"].clone()
    };
    let mut command = program();
    command.args(["policy", "next", "--data"]).arg(log.path());
    let next = command.args(["--subject-prefix", ISSUER, "urn:d:"]).output().expect("it ends");
    assert_eq!(prefixes(&next.stdout), serde_json::json!(["urn:a:", "urn:b:", "urn:d:"]));

    let directory = Directory::new();
    let (key, data) = (directory.path().join("key.pub"), directory.path().join("log"));
    std::fs::write(&key, log.issuer.public_key().to_pem()).expect("a file");
    let mut command = program();
    command.args(["init", "--url", LOG, "--data"]).arg(&data);
    command.args(["--subject-prefix", ISSUER, "urn:a:", "--issuer", ISSUER]).arg(&key);
    let made = command.output().expect("it ends");
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let json = next_policy(&data, &PolicyChanges::default()).expect("the policy");
    assert_eq!(prefixes(json.as_bytes()), serde_json::json!(["urn:a:"]));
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

/// Writes another second policy into the log, as a program without the rules of
/// this one would have. The operator has signed it.
fn replace_second_policy(log: &Log, edit: impl Fn(String) -> String) {
    let json = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    let key = operator(log);
    let content = edit(json).into_bytes();
    let draft = Draft::with_content(LOG, "log.example/tlog/1", "application/json", content);
    let statement = sign(&key, draft.expect("a statement").key(key.public_key()));
    let id = Statement::read(&statement).expect("a statement").cose().entry();
    assert_eq!(change(log, &PolicyChanges::default(), |json| json, &key), Ok(2), "a good one");
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    let sql = "UPDATE entry SET statement = ?1, id = ?2 WHERE number = 2";
    assert_eq!(db.execute(sql, (statement, id)), Ok(1), "another one");
}

/// SRV-801: whoever registered something knew whether it can be removed.
#[test]
fn removal_is_announced_from_entry_0_on_or_never() {
    let on = |json: String| json.replace("\"removal\": false", "\"removal\": true");
    let off = |json: String| json.replace("\"removal\": true", "\"removal\": false");
    let same = |json: String| json;
    let none = PolicyChanges::default();
    let without = Log::new(Algorithm::MlDsa65);
    let next = next_policy(without.path(), &none).expect("a policy");
    assert!(next.contains("\"removal\": false"), "off without the option: {next}");
    let error = change(&without, &none, on, &operator(&without)).expect_err("too late");
    assert!(error.to_string().contains("cannot be turned on"), "{error}");
    assert_eq!(verify(without.path(), &[]).expect("a good log").size(), 2, "nothing is written");

    let log = Log::with(Setup::allow_removal);
    let key = operator(&log);
    let json = next_policy(log.path(), &none).expect("a policy");
    let summary = sign_change(Change::Policy, json.as_bytes(), &key).expect("a signature");
    assert!(summary.summary().contains("may be removed one day"), "{}", summary.summary());
    assert_eq!(change(&log, &none, same, &key), Ok(2), "it stays");
    assert_eq!(change(&log, &none, off, &key), Ok(3), "it is turned off");
    change(&log, &none, on, &key).expect_err("for good");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "each policy");

    // One that a program without this rule wrote.
    replace_second_policy(&without, on);
    let error = verify(without.path(), &[]).expect_err("a wrong policy").to_string();
    assert!(error.contains("entry 2") && error.contains("cannot be turned on"), "{error}");
    let error = Service::open(without.path()).expect_err("a wrong policy").to_string();
    assert!(error.contains("cannot be turned on"), "at a start: {error}");
}

/// Versions before 0.1.0 took any text for the date.
#[test]
fn the_end_of_a_log_is_a_date() {
    let log = Log::new(Algorithm::MlDsa65);
    let until = |text: &'static str| {
        move |json: String| {
            json.replace("\"runs_until\": null", &format!("\"runs_until\": \"{text}\""))
        }
    };
    let none = PolicyChanges::default();
    let error = change(&log, &none, until("next year"), &operator(&log)).expect_err("no date");
    assert!(error.to_string().contains("not a date such as 2030-12-31"), "{error}");
    let other = Log::new(Algorithm::MlDsa65);
    assert_eq!(change(&other, &none, until("2030-12-31"), &operator(&other)), Ok(2), "a date");

    replace_second_policy(&log, until("next year"));
    for error in [
        verify(log.path(), &[]).expect_err("no date").to_string(),
        Service::open(log.path()).expect_err("no date").to_string(),
    ] {
        assert!(error.contains("`runs_until` is not a date"), "{error}");
    }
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
        let applied = scitt_server::apply(
            log.path(),
            None,
            &WitnessAccess::default(),
            Change::Policy,
            signed.statement(),
        );
        applied.map(|applied| applied.entry())
    };
    let second = policy();
    assert_eq!(apply(&second), Ok(2), "logged");
    assert_eq!(apply(&second), Ok(2), "again, while it is in force");
    let third = policy();
    assert_eq!(apply(&third), Ok(3), "the next one");
    let error = apply(&second).expect_err("an older one").to_string();
    assert!(error.contains("a newer one is in force"), "{error}");
    assert_eq!(apply(&third), Ok(3), "the one in force");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "each once");
}

/// SRV-227: the version is the reason, and not the first member that is new or
/// gone.
#[test]
fn a_policy_of_an_earlier_alpha_is_refused_for_its_version() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let file = |name: &str| place.path().join(name);
    let refused = |command: &mut Command| {
        let output = run(command);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "it is refused");
        assert!(error.contains("policy: it has version 1, and"), "why: {error}");
        assert!(error.contains("in what `policy next` prints"), "what to do: {error}");
    };
    std::fs::write(file("policy.json"), ALPHA_2).expect("a file");
    let mut sign = program();
    sign.args(["policy", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
    refused(sign.arg("--out").arg(file("new.cose")).arg(file("policy.json")));
    assert!(!file("new.cose").exists(), "nothing is signed");

    // Signed by that version, which had ES256 for its operator.
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let content = ALPHA_2.as_bytes().to_vec();
    let draft = Draft::with_content(LOG, "log.example/tlog/1", "application/json", content);
    let draft = draft.expect("a statement").key(key.public_key());
    let unsigned = draft.prepare(Algorithm::Es256).expect("a statement");
    std::fs::write(file("old.cose"), unsigned.sign(&key).expect("a signature")).expect("a file");
    let mut apply = program();
    apply.args(["policy", "apply", "--data"]).arg(log.path());
    refused(apply.arg(file("old.cose")));
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 2, "nothing is written");
}

/// Statements of issuers have at most 65,536 bytes. A policy with 30 keys for
/// ML-DSA has more, and is an entry like the others.
#[test]
fn a_policy_can_be_longer_than_the_statement_of_an_issuer() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let file = |name: &str| place.path().join(name);
    let key = log.issuer.public_key();
    let name = |number: u32| format!("{NEW}/{number}");
    let changes = (0..30).fold(PolicyChanges::default(), |changes, number| {
        changes.issuer(&name(number), key.clone())
    });
    let json = next_policy(log.path(), &changes).expect("a policy");
    std::fs::write(file("policy.json"), json).expect("a file");
    let mut sign_it = program();
    sign_it.args(["policy", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
    let output = run(sign_it.arg("--out").arg(file("policy.cose")).arg(file("policy.json")));
    assert!(output.status.success(), "sign: {}", String::from_utf8_lossy(&output.stderr));
    let len = file("policy.cose").metadata().expect("the statement").len();
    assert!(len > 65_536, "{len} bytes are not over the limit");
    let mut apply = program();
    apply.args(["policy", "apply", "--data"]).arg(log.path());
    let output = run(apply.arg(file("policy.cose")));
    assert!(output.status.success(), "apply: {}", String::from_utf8_lossy(&output.stderr));

    let server = log.start();
    let id = log.entry(2);
    let reply = server.get(&format!("/entries/{id}"));
    assert_eq!(reply.status, 200, "its receipt");
    let receipt = Receipt::read(&reply.body).expect("a receipt");
    let receipt_key = read_private_key(&log.path().join("receipt-key.pem")).expect("the key");
    let trusted = TrustedLog::with_key(receipt_key.public_key().clone());
    let id = hex::decode(id).expect("an identifier");
    let receipt = receipt.verify(&id, &trusted).expect("a valid receipt");
    assert_eq!(receipt.unproven_position().leaf_index, 2, "of the policy");
    let statement = sign(&log.issuer, draft(&name(29), "urn:1").key(key));
    assert_eq!(server.post(&statement).status, 201, "the last issuer of the policy");
    drop(server);
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "with the long policy");
}

/// The clock was wrong once, and is behind the newest entry now, by less than an hour.
#[test]
fn no_time_in_the_log_goes_back() {
    let log = Log::new(Algorithm::MlDsa65);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("a time").as_secs();
    let ahead = now + 3000;
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    db.execute("UPDATE entry SET time = ?1 WHERE number = 1", [ahead]).expect("another time");
    drop(db);
    let same = |json| json;
    let applied = change(&log, &PolicyChanges::default(), same, &operator(&log));
    assert_eq!(applied, Ok(2), "a new policy");
    let service = Service::open(log.path()).expect("the log");
    service.register(&log.statement("urn:1")).expect("a statement");
    let keys = service.checkpoint_keys();
    for (what, size) in [("a new policy", 3), ("a statement", 4)] {
        let note = service.checkpoint(Some(size)).expect("the log").expect("a checkpoint");
        let note = SignedCheckpoint::read(&note).expect("a checkpoint");
        // The key signs a time, as those of witnesses do.
        let verified = note.verify(keys, keys).expect("the log signed it");
        let times: Vec<u64> = verified.cosignatures().iter().map(|by| by.time).collect();
        assert_eq!(times, [ahead], "the time in the checkpoint after {what}");
    }
    drop(service);
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    let mut query = db.prepare("SELECT time FROM entry WHERE number > 1").expect("a query");
    let times = query.query_map([], |row| row.get(0)).expect("the entries");
    let times: Vec<u64> = times.map(|time| time.expect("a time")).collect();
    assert_eq!(times, [ahead, ahead], "the times of the policy and of the statement");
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
