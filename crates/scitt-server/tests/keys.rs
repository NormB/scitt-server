// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The keys of a log are changed in the log.

mod common;

use std::fs::Permissions;
use std::hash::{BuildHasher as _, RandomState};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Directory, ISSUER, LOG, Log, Server, program};
use scitt::checkpoint::SignedCheckpoint;
use scitt::client::FetchedKeys;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{Receipt, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::Statement;
use scitt_server::{
    Change, Error, KeyChanges, KeyState, PolicyChanges, ReceiptKey, Service, Signed, make_key,
    next_keys, next_policy, read_private_key, sign_change, verify,
};

const WITHOUT_ML_DSA: &str = "It is for clients that do not know ML-DSA";

fn operator(log: &Log) -> SigningKey {
    read_private_key(&log.path().join("operator-key.pem")).expect("the operator key")
}

fn receipt_key(log: &Log) -> PublicKey {
    let key = read_private_key(&log.path().join("receipt-key.pem")).expect("the receipt key");
    key.public_key().clone()
}

/// The thumbprint, as the commands take it.
fn id(key: &PublicKey) -> String {
    hex::encode(key.thumbprint())
}

/// Makes a private key where the service finds it.
fn new_key(log: &Log, name: &str, key_type: KeyType) -> PublicKey {
    make_key(&log.path().join(name), key_type).expect("a new key")
}

fn sign_keys(json: &str, key: &SigningKey) -> Signed {
    sign_change(Change::Keys, json.as_bytes(), key).expect("a signature")
}

fn apply(log: &Log, change: Change, signed: &Signed) -> Result<u64, Error> {
    let applied = scitt_server::apply(log.path(), None, change, signed.statement())?;
    Ok(applied.entry())
}

/// Applies the next keys, signed by the operator.
fn change(log: &Log, changes: &KeyChanges) -> Result<u64, Error> {
    apply(log, Change::Keys, &sign_keys(&next_keys(log.path(), changes)?, &operator(log)))
}

/// The error of the next keys with an edit by hand.
fn refused(log: &Log, edit: impl Fn(&mut serde_json::Value)) -> String {
    let json = next_keys(log.path(), &KeyChanges::default()).expect("the keys");
    let mut json: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    edit(&mut json);
    let signed = sign_keys(&json.to_string(), &operator(log));
    apply(log, Change::Keys, &signed).expect_err("refused").to_string()
}

fn size(log: &Log) -> u64 {
    verify(log.path(), &[]).expect("a good log").size()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn run(command: &mut Command) -> Output {
    command.output().expect("it ends")
}

fn command(arguments: &[&str], data: &Path) -> Command {
    let mut command = program();
    command.args(arguments).arg("--data").arg(data);
    command
}

/// What a start that must fail writes to standard error.
fn refused_start(log: &Log) -> String {
    let output = run(command(&["serve"], log.path()).args(["--listen", "127.0.0.1:0"]));
    assert!(!output.status.success(), "it must not start");
    text(&output.stderr)
}

/// The path of the receipt of a new entry.
fn register(log: &Log, server: &Server, subject: &str) -> (Vec<u8>, String) {
    let reply = server.post(&log.statement(subject));
    assert_eq!(reply.status, 201, "{}", reply.head);
    let location = reply.header("location").expect("a location");
    (reply.body.clone(), location.strip_prefix(LOG).expect("a path of the log").to_owned())
}

/// What a receipt says, if `key` signed it.
#[derive(Debug, PartialEq, Eq)]
struct Says {
    algorithm: i64,
    index: u64,
    time: u64,
    subject: String,
    size: u64,
}

fn read(receipt: &[u8], path: &str, key: &PublicKey) -> Result<Says, scitt::Error> {
    let entry = hex::decode(path.strip_prefix("/entries/").expect("an entry")).expect("an entry");
    let receipt = Receipt::read(receipt)?;
    let verified = receipt.verify(&entry, &TrustedLog::with_key(key.clone()).named(LOG))?;
    Ok(Says {
        algorithm: verified.algorithm().number(),
        index: verified.unproven_position().leaf_index,
        time: verified.registered_at().expect("a time"),
        subject: verified.subject().expect("a subject").to_owned(),
        size: verified.unproven_position().tree_size,
    })
}

fn served_keys(server: &Server) -> Vec<PublicKey> {
    let reply = server.get("/.well-known/scitt-keys");
    assert_eq!(reply.status, 200, "the key set");
    FetchedKeys::read(&reply.body).expect("a key set").into_trusted()
}

/// The signed statements that the service answers with, as entries of the log.
fn served_statements(server: &Server) -> [String; 2] {
    ["policy", "keys"].map(|name| {
        let replies = ["/", "/tlog/1/"].map(|place| server.get(&format!("{place}{name}")));
        for reply in &replies {
            assert_eq!(reply.status, 200, "{name}");
            assert_eq!(reply.header("content-type"), Some("application/cose"), "{name}");
            assert_eq!(reply.header("cache-control"), Some("no-cache"), "{name}: it can change");
        }
        assert_eq!(replies[0].body, replies[1].body, "{name}: the same in both places");
        let entry = Statement::read(&replies[0].body).expect("a statement").cose().entry();
        let receipt = server.get(&format!("/entries/{}", hex::encode(entry)));
        assert_eq!(receipt.status, 200, "{name}: an entry like the others");
        hex::encode(entry)
    })
}

/// SRV-504, SRV-505, SRV-424: one entry before and after a rotation.
#[test]
fn a_new_key_signs_receipts_for_older_entries_too() {
    let log = Log::new(Algorithm::MlDsa65);
    let old = receipt_key(&log);
    let server = log.start();
    let (first, path) = register(&log, &server, "urn:example:1");
    let before = read(&first, &path, &old).expect("under the first key");
    assert_eq!((before.algorithm, before.index, before.size), (-49, 2, 3), "before");
    assert_eq!(served_keys(&server), std::slice::from_ref(&old), "one key");
    assert_eq!(served_statements(&server), [log.entry(0), log.entry(1)], "the first two entries");
    drop(server);

    let new = new_key(&log, "receipt-key-2.pem", KeyType::MlDsa87);
    let changes = KeyChanges::default().receipt_key(new.clone()).retire(&id(&old));
    assert_eq!(change(&log, &changes), Ok(3), "the next entry");
    std::fs::remove_file(log.path().join("receipt-key.pem")).expect("the old private key");

    let server = log.start();
    let receipt = server.get(&path).body;
    let after = read(&receipt, &path, &new).expect("under the new key");
    assert!(read(&receipt, &path, &old).is_err(), "and not under the old one");
    assert_eq!(after, Says { algorithm: -50, size: 4, ..before }, "the rest is the same");
    assert_eq!(server.get("/tlog/1/checkpoint/4").status, 200, "a size with a checkpoint");
    let of_keys = format!("/entries/{}", log.entry(3));
    read(&server.get(&of_keys).body, &of_keys, &new).expect("a receipt of the new keys too");
    let (of_new_entry, new_path) = register(&log, &server, "urn:example:2");
    read(&of_new_entry, &new_path, &new).expect("a new entry");

    // The old receipt is still good, and its key is still to be had.
    assert_eq!(served_keys(&server), [new.clone(), old.clone()], "both keys");
    for key in [&new, &old] {
        let name = URL_SAFE_NO_PAD.encode(key.thumbprint());
        let reply = server.get(&format!("/.well-known/scitt-keys/{name}"));
        let found = FetchedKeys::read_one(&reply.body).expect("a key").into_trusted();
        assert_eq!(found, std::slice::from_ref(key), "the key by its identifier");
    }
    read(&first, &path, &old).expect("the first receipt");
    assert_eq!(server.get(&format!("{path}?alg=-49")).word(), "algorithm", "it signs no more");
    assert_eq!(server.get(&format!("{path}?alg=-50")).status, 200, "the new one does");
    assert_eq!(served_statements(&server), [log.entry(0), log.entry(3)], "the new keys");
    let file = std::fs::read_to_string(log.path().join("receipt-public-key.pem"));
    assert_eq!(file.expect("a file"), new.to_pem() + &old.to_pem(), "the file to hand out");
    drop(server);
    assert_eq!(size(&log), 5, "the whole log is good");
}

/// SRV-239, SRV-510, SRV-511: a classical key beside the one for ML-DSA.
#[test]
fn one_entry_has_two_receipts() {
    let log = Log::new(Algorithm::MlDsa65);
    let first = receipt_key(&log);
    let server = log.start();
    let (receipt, path) = register(&log, &server, "urn:example:1");
    let before = read(&receipt, &path, &first).expect("a receipt");
    assert_eq!(server.get(&format!("{path}?alg=-7")).word(), "algorithm", "not yet");
    drop(server);

    let private = log.path().join("receipt-key-es256.pem");
    let made = run(program().args(["keys", "make", "--algorithm", "es256", "--out"]).arg(&private));
    let shown = text(&made.stdout);
    assert!(made.status.success() && shown.contains("CLASSICAL"), "{shown}");
    let public = log.path().join("receipt-key-es256.pem.pub");
    let next = |option: &str| run(command(&["keys", "next"], log.path()).arg(option).arg(&public));
    let error = text(&next("--add").stderr);
    assert!(error.contains("not one for ML-DSA"), "it has to be called classical: {error}");
    let output = next("--classical-receipt-key");
    let error = text(&output.stderr);
    assert!(output.status.success() && error.contains(WITHOUT_ML_DSA), "what for: {error}");
    let signed = sign_keys(&text(&output.stdout), &operator(&log));
    assert!(signed.summary().contains("CLASSICAL"), "{}", signed.summary());
    assert_eq!(apply(&log, Change::Keys, &signed), Ok(3), "the next entry");

    let classical = PublicKey::from_pem(&std::fs::read_to_string(&public).expect("a file"));
    let classical = classical.expect("a public key");
    let server = log.start();
    let plain = read(&server.get(&path).body, &path, &first).expect("the plain answer");
    assert_eq!(plain, Says { size: 4, ..before }, "the same key as before");
    let one = read(&server.get(&format!("{path}?alg=-49")).body, &path, &first);
    assert_eq!(one.expect("by its number"), plain, "the same");
    let other = read(&server.get(&format!("{path}?alg=-7")).body, &path, &classical);
    let other = other.expect("under the classical key");
    assert_eq!(other, Says { algorithm: -7, ..plain }, "for the same tree");
    assert_eq!(served_keys(&server), [first.clone(), classical.clone()], "both keys");
    let unknown = server.get(&format!("/entries/{}?alg=-7", "ab".repeat(32)));
    assert_eq!((unknown.status, unknown.word().as_str()), (404, "entry"), "in every case");
    drop(server);
    let file = |name: &str| std::fs::read_to_string(log.path().join(name)).expect("a file");
    assert_eq!(file("receipt-public-key.pem"), first.to_pem(), "ML-DSA alone");
    assert_eq!(file("receipt-public-key-classical.pem"), classical.to_pem(), "under its name");

    // It is withdrawn, and leaves the files to hand out.
    let changes = KeyChanges::default().withdraw(&id(&classical), 1, "no longer trusted");
    assert_eq!(change(&log, &changes), Ok(4), "the next entry");
    assert!(!log.path().join("receipt-public-key-classical.pem").exists(), "nothing to hand out");
}

/// SRV-238, SRV-239, SRV-202.
#[test]
fn init_takes_more_operators_and_a_classical_receipt_key() {
    let place = Directory::new();
    let file = |name: &str| place.path().join(name);
    let second = SigningKey::generate(KeyType::MlDsa87).expect("a key");
    let classical = SigningKey::generate(KeyType::P256).expect("a key");
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    for (name, key) in [("second", &second), ("classical", &classical), ("issuer", &issuer)] {
        std::fs::write(file(name), key.public_key().to_pem()).expect("a file");
    }
    let init = |data: &str, more: &[&str]| {
        let mut command = program();
        command.args(["init", "--url", LOG, "--issuer", ISSUER, "issuer", "--data", data]);
        let output = run(command.args(more).current_dir(place.path()));
        (output.status.success(), text(&output.stderr))
    };
    let (done, error) = init("usual", &[]);
    assert!(done && error.contains("ONE OPERATOR KEY: if it is lost, nobody can"), "{error}");
    assert!(!error.contains("CLASSICAL"), "{error}");
    for (what, keys) in [
        ("one key twice", &["--operator-key", "second", "--operator-key", "second"][..]),
        ("a classical key", &["--operator-key", "classical"]),
    ] {
        assert!(!init("refused", keys).0, "{what}");
        assert!(!file("refused").exists(), "{what}: nothing is made");
    }
    let (done, error) = init("log", &["--operator-key", "second", "--classical-receipt-key"]);
    assert!(done && !error.contains("ONE OPERATOR KEY"), "{error}");
    assert!(error.contains(WITHOUT_ML_DSA), "what the key is for: {error}");

    let data = file("log");
    let mode = data.join("receipt-key-es256.pem").metadata().expect("a file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "nobody else reads the private key");
    let service = Service::open(&data).expect("the log");
    let algorithms: Vec<_> = service.receipt_keys().iter().map(ReceiptKey::algorithm).collect();
    assert_eq!(algorithms, [Algorithm::MlDsa65, Algorithm::Es256], "the order");
    drop(service);
    // The second operator needs nothing of the first.
    std::fs::remove_file(data.join("operator-key.pem")).expect("the first key is lost");
    let json = next_policy(&data, &PolicyChanges::default()).expect("a policy");
    let policy = sign_change(Change::Policy, json.as_bytes(), &second).expect("a signature");
    let applied = scitt_server::apply(&data, None, Change::Policy, policy.statement());
    assert_eq!(applied.expect("the second operator").entry(), 2, "a policy");
    let keys = sign_keys(&next_keys(&data, &KeyChanges::default()).expect("keys"), &second);
    let applied = scitt_server::apply(&data, None, Change::Keys, keys.statement());
    assert_eq!(applied.expect("the second operator").entry(), 3, "keys");
}

/// SRV-505, SRV-506, SRV-236.
#[test]
fn a_withdrawn_key_is_named_at_every_start_and_signs_no_more() {
    let log = Log::new(Algorithm::MlDsa65);
    let old = receipt_key(&log);
    let server = log.start();
    let (_, path) = register(&log, &server, "urn:example:1");
    drop(server);
    let new = new_key(&log, "receipt-key-2.pem", KeyType::MlDsa65);
    let changes = KeyChanges::default().receipt_key(new.clone());
    let changes = changes.withdraw(&id(&old), 1_798_000_000, "copied\u{1b}[2J");
    let signed = sign_keys(&next_keys(log.path(), &changes).expect("keys"), &operator(&log));
    let line = format!("{}, MlDsa65: WITHDRAWN, in doubt since 1798000000", id(&old));
    assert!(signed.summary().contains(&line), "{}", signed.summary());
    assert_eq!(apply(&log, Change::Keys, &signed), Ok(3), "the next entry");

    // The private key can be there or not.
    for round in 0..2 {
        let errors = log.beside("errors");
        let mut serve = command(&["serve"], log.path());
        serve.args(["--listen", "127.0.0.1:0"]);
        let file = std::fs::File::create(&errors).expect("a file");
        let server = Server::run_with(serve, file.into()).expect("it starts");
        let shown = std::fs::read_to_string(&errors).expect("the output");
        let line = format!("WITHDRAWN RECEIPT KEY: {}, in doubt since 1798000000", id(&old));
        assert!(shown.contains(&line) && shown.contains("copied"), "start {round}: {shown}");
        assert!(!shown.contains('\u{1b}'), "no control characters: {shown:?}");
        let receipt = server.get(&path).body;
        read(&receipt, &path, &new).expect("under the new key");
        assert_eq!(served_keys(&server), [new.clone(), old.clone()], "it is served for ever");
        let _ = std::fs::remove_file(log.path().join("receipt-key.pem"));
    }
    let file = std::fs::read_to_string(log.path().join("receipt-public-key.pem"));
    assert_eq!(file.expect("a file"), new.to_pem(), "nobody is told to trust the old one");

    let (key, state) = {
        let service = Service::open(log.path()).expect("the log");
        let key = &service.receipt_keys()[1];
        (key.key().clone(), key.state().clone())
    };
    let KeyState::Withdrawn { at, reason } = state else { panic!("{state:?}") };
    assert_eq!((key, at, reason.as_str()), (old, 1_798_000_000, "copied\u{1b}[2J"), "as stated");
    let error = refused(&log, |json| {
        let first = json["receipt_keys"][0].clone();
        let mut again = first.clone();
        again["key"] = json["receipt_keys"][1]["key"].clone();
        json["receipt_keys"] = vec![first, again].into();
    });
    assert!(error.contains("stays that"), "it does not come back: {error}");
    assert_eq!(size(&log), 4, "nothing is written");
}

/// SRV-232: before anything is written, and at each start.
#[test]
fn every_active_key_needs_its_private_key() {
    let log = Log::new(Algorithm::MlDsa65);
    let old = receipt_key(&log);
    let place = Directory::new();
    let missing = |error: &str, key: &PublicKey| {
        assert!(error.contains(&format!("the private key of {}", id(key))), "{error}");
        assert!(error.contains("is missing"), "{error}");
    };
    let new = make_key(&place.path().join("new.pem"), KeyType::MlDsa65).expect("a key");
    let changes = KeyChanges::default().receipt_key(new.clone()).retire(&id(&old));
    missing(&change(&log, &changes).expect_err("no private key").to_string(), &new);
    let line = make_key(&place.path().join("line.pem"), KeyType::Ed25519).expect("a key");
    let of_checkpoints = KeyChanges::default().classical_checkpoint_key(line.clone());
    missing(&change(&log, &of_checkpoints).expect_err("no private key").to_string(), &line);

    let file = log.path().join("receipt-key-2.pem");
    std::fs::copy(place.path().join("new.pem"), &file).expect("a copy");
    std::fs::set_permissions(&file, Permissions::from_mode(0o640)).expect("the mode");
    let error = change(&log, &changes).expect_err("others can read it").to_string();
    assert!(error.contains("chmod 600"), "{error}");
    std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("the mode");
    assert_eq!(size(&log), 2, "nothing is written");
    let service = Service::open(log.path()).expect("the log starts with its old keys");
    assert_eq!(service.receipt_key(), &old, "the old key");
    drop(service);

    // The old key is lost. That stops the service, and not its replacement.
    std::fs::remove_file(log.path().join("receipt-key.pem")).expect("the old key");
    missing(&refused_start(&log), &old);
    assert_eq!(change(&log, &changes), Ok(2), "the next entry");
    drop(log.start());
    std::fs::write(&file, "cut off\n").expect("a damaged file");
    let error = refused_start(&log);
    missing(&error, &new);
    assert!(error.contains("receipt-key-2.pem: "), "which file is damaged: {error}");
}

/// SRV-202, SRV-203, SRV-220.
#[test]
fn only_an_operator_in_force_changes_the_keys() {
    let log = Log::new(Algorithm::MlDsa65);
    let next = || next_keys(log.path(), &KeyChanges::default()).expect("the keys");
    let stranger = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let by_stranger = sign_keys(&next(), &stranger);
    let error = apply(&log, Change::Keys, &by_stranger).expect_err("a stranger").to_string();
    assert!(error.contains("no operator key"), "{error}");
    let error = apply(&log, Change::Policy, &by_stranger).expect_err("no policy").to_string();
    assert!(error.contains("another type"), "{error}");

    // The operator key is replaced by that of the issuer.
    let old = operator(&log);
    let json = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    let mut json: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    json["operator_keys"] = json["issuers"][0]["keys"].clone();
    let policy = sign_change(Change::Policy, json.to_string().as_bytes(), &old);
    let policy = policy.expect("a signature");
    assert_eq!(apply(&log, Change::Policy, &policy), Ok(2), "a new operator");
    let by_old = sign_keys(&next(), &old);
    let error = apply(&log, Change::Keys, &by_old).expect_err("the old operator").to_string();
    assert!(error.contains("no operator key"), "{error}");
    let by_new = sign_keys(&next(), &log.issuer);

    let server = log.start();
    assert_eq!(server.post(by_new.statement()).word(), "content-payload", "not over HTTP");
    let error = apply(&log, Change::Keys, &by_new).expect_err("beside the service").to_string();
    assert!(error.contains("another process") && error.contains("stop it first"), "{error}");
    drop(server);
    assert_eq!(size(&log), 3, "nothing is written");

    // Somebody writes them into the database.
    let copy = log.beside("copy");
    scitt_server::backup(log.path(), &copy).expect("a copy");
    let db = rusqlite::Connection::open(copy.join("log.sqlite")).expect("the database");
    let entry = Statement::read(by_old.statement()).expect("a statement").cose().entry();
    db.execute("INSERT INTO entry VALUES (3, ?1, 1, ?2, 0)", (entry, by_old.statement()))
        .expect("an entry");
    db.execute("INSERT INTO own VALUES (3)", []).expect("an entry");
    drop(db);
    let error = verify(&copy, &[]).expect_err("the old operator").to_string();
    assert!(error.contains("entry 3") && error.contains("no operator key"), "{error}");

    assert_eq!(apply(&log, Change::Keys, &by_new), Ok(3), "the new operator");
    assert_eq!(size(&log), 4, "a good log");
}

/// SRV-206, SRV-503, SRV-237, and an older statement that is applied again.
#[test]
fn keys_that_do_not_follow_are_refused() {
    let log = Log::new(Algorithm::MlDsa65);
    let next = || {
        let json = next_keys(log.path(), &KeyChanges::default()).expect("the keys");
        sign_keys(&json, &operator(&log))
    };
    let second = next();
    assert_eq!(apply(&log, Change::Keys, &second), Ok(2), "logged");
    assert_eq!(apply(&log, Change::Keys, &second), Ok(2), "again, while it is in force");
    let third = next();
    assert_eq!(apply(&log, Change::Keys, &third), Ok(3), "the next one");
    let error = apply(&log, Change::Keys, &second).expect_err("an older one").to_string();
    assert!(error.contains("a newer one is in force"), "{error}");
    assert_eq!(apply(&log, Change::Keys, &third), Ok(3), "the one in force");

    let error = refused(&log, |json| json["number"] = 9.into());
    assert!(error.contains("have number 4 and previous"), "{error}");
    let error = refused(&log, |json| json["name"] = "https://log.example/x".into());
    assert!(error.contains("another log") || error.contains("another name"), "{error}");
    let other = Log::new(Algorithm::MlDsa65);
    let foreign = next_keys(other.path(), &KeyChanges::default()).expect("the keys");
    let foreign: serde_json::Value = serde_json::from_str(&foreign).expect("JSON");
    let error = refused(&log, |json| {
        json["checkpoint_keys"] = foreign["checkpoint_keys"].clone();
    });
    assert!(error.contains("it never changes"), "{error}");
    let error = next_keys(log.path(), &KeyChanges::default().retire(&id(&receipt_key(&log))));
    let error = error.expect_err("no key would be left").to_string();
    assert!(error.contains("no receipt key is active"), "{error}");
    let changes = KeyChanges::default().receipt_key(operator(&log).public_key().clone());
    let error = next_keys(log.path(), &changes).expect_err("the operator key").to_string();
    assert!(error.contains("a key of the service is an operator key"), "{error}");
    assert_eq!(size(&log), 4, "nothing more is written");
}

/// SRV-237, SRV-222, SRV-601: the classical signature of checkpoints comes and
/// goes, and the other one stays.
#[test]
fn a_classical_checkpoint_key_can_be_added_and_dropped() {
    let log = Log::new(Algorithm::MlDsa65);
    let checkpoint = |signatures: usize| {
        let service = Service::open(log.path()).expect("the log");
        let keys = service.checkpoint_keys().to_vec();
        assert_eq!(keys.len(), signatures, "keys");
        let note = service.checkpoint(None).expect("the log").expect("a checkpoint");
        let lines = text(&note).lines().filter(|line| line.starts_with('\u{2014}')).count();
        assert_eq!(lines, signatures, "signatures");
        let verified = SignedCheckpoint::read(&note).expect("a checkpoint").verify(&keys, &[]);
        assert_eq!(verified.expect("signed").log_keys(), keys, "by all keys");
        let file = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
        let lines: Vec<String> = keys.iter().map(ToString::to_string).collect();
        assert_eq!(file.expect("a file").lines().collect::<Vec<_>>(), lines, "to hand out");
        (note, keys[0].clone())
    };
    let first = checkpoint(1);
    let key = new_key(&log, "checkpoint-key-ed25519.pem", KeyType::Ed25519);
    let changes = KeyChanges::default().classical_checkpoint_key(key);
    assert_eq!(change(&log, &changes), Ok(2), "added");
    let second = checkpoint(2);
    drop(log.start());
    let changes = KeyChanges::default().without_classical_checkpoint_key();
    assert_eq!(change(&log, &changes), Ok(3), "dropped");
    std::fs::remove_file(log.path().join("checkpoint-key-ed25519.pem")).expect("its private key");
    let third = checkpoint(1);
    assert_eq!((&first.1, &first.1), (&second.1, &third.1), "the key that others know");
    let known = [first.0, second.0, third.0];
    let verified = verify(log.path(), &known).expect("it continues all of them");
    assert_eq!((verified.size(), verified.checkpoints()), (4, 3), "every one is signed");
    assert!(next_keys(log.path(), &changes).is_err(), "there is none to drop");
}

/// SRV-207: the lock lets one of them write, or the other comes too late.
#[test]
fn two_changes_at_once_make_one_entry() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let old = receipt_key(&log);
    for round in 0..5 {
        let files = [0, 1].map(|number| {
            let new = new_key(&log, &format!("receipt-key-{round}-{number}.pem"), KeyType::MlDsa65);
            let changes = KeyChanges::default().receipt_key(new);
            let json = next_keys(log.path(), &changes).expect("the keys");
            let file = place.path().join(format!("{round}-{number}"));
            std::fs::write(&file, sign_keys(&json, &operator(&log)).statement()).expect("a file");
            file
        });
        let children = files.map(|file| {
            let mut command = command(&["keys", "apply"], log.path());
            command.arg(file).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("runs")
        });
        let ends = children.map(|child| child.wait_with_output().expect("an end"));
        let [first, second] = ends.map(|end| (end.status.success(), text(&end.stderr)));
        assert_ne!(first.0, second.0, "one of them: {first:?} {second:?}");
        let error = if first.0 { second.1 } else { first.1 };
        let known = error.contains("another process") || error.contains("the next ones have");
        assert!(known, "why: {error}");
        assert_eq!(size(&log), round + 3, "one entry");
    }
    let service = Service::open(log.path()).expect("the log");
    assert_eq!(service.receipt_keys().len(), 6, "one new key each time");
    assert_eq!(service.receipt_keys()[5].key(), &old, "the first key comes last");
}

/// SRV-207, SRV-208: the four commands, killed at any moment in the last. The
/// log has the old keys then or the new ones, and starts with them.
#[test]
fn an_operator_changes_the_keys_with_four_commands() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let file = |name: &str| place.path().join(name);
    let done = |command: &mut Command| {
        let output = run(command);
        assert!(output.status.success(), "{}", text(&output.stderr));
        // Nothing secret is shown: no line of a file with a private key.
        let shown = text(&output.stdout) + &text(&output.stderr);
        for file in log.path().read_dir().expect("the directory") {
            let secret = std::fs::read_to_string(file.expect("a file").path()).unwrap_or_default();
            if secret.contains("PRIVATE KEY") {
                let mut lines = secret.lines().filter(|line| !line.starts_with('-'));
                assert!(!lines.any(|line| shown.contains(line)), "a private key: {shown}");
            }
        }
        shown
    };
    let mut key = receipt_key(&log);
    let mut time = Duration::from_millis(30);
    for round in 0..20_u64 {
        let private = log.path().join(format!("receipt-key-{round}.pem"));
        let mut make = program();
        make.args(["keys", "make", "--out"]).arg(&private);
        done(&mut make);
        let mode = private.metadata().expect("a file").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "nobody else reads the private key");
        assert!(!run(&mut make).status.success(), "a key is not written over");
        let new = read_private_key(&private).expect("a key").public_key().clone();
        drop(Service::open(log.path()).expect("it starts with a key that is not in use yet"));

        let mut next = command(&["keys", "next"], log.path());
        next.arg("--add").arg(private.with_added_extension("pub")).args(["--retire", &id(&key)]);
        let next = run(&mut next);
        assert!(next.status.success(), "{}", text(&next.stderr));
        let (json, signed) = (file("keys.json"), file(&format!("keys-{round}.cose")));
        std::fs::write(&json, next.stdout).expect("a file");
        let mut sign = program();
        sign.args(["keys", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
        let shown = done(sign.arg("--out").arg(&signed).arg(&json));
        assert!(shown.contains(&format!("keys {} of", round + 2)), "the number: {shown}");
        assert!(shown.contains(&format!("{}, MlDsa65: active", id(&new))), "the key: {shown}");
        assert!(shown.contains(&format!("{}, MlDsa65: retired", id(&key))), "the old: {shown}");

        let apply = || {
            let mut command = command(&["keys", "apply"], log.path());
            command.arg(&signed);
            command
        };
        let mut child =
            apply().stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("it runs");
        let limit = u64::try_from(time.as_micros()).expect("a short time") + 1;
        std::thread::sleep(Duration::from_micros(RandomState::new().hash_one(round) % limit));
        child.kill().expect("a kill");
        child.wait().expect("an end");

        let service = Service::open(log.path()).expect("it starts without help");
        let count = service.receipt_keys().len() as u64;
        let expected = if count == round + 2 { &new } else { &key };
        assert_eq!(service.receipt_key(), expected, "the keys of the {count} in the log");
        let stated = std::fs::read_to_string(log.path().join("receipt-public-key.pem"));
        let stated = stated.expect("the file to hand out");
        assert!(stated.starts_with(&expected.to_pem()), "it says the same");
        drop(service);
        // Again, whether it was logged or not.
        for _ in 0..2 {
            let start = Instant::now();
            let shown = done(&mut apply());
            time = start.elapsed();
            assert!(shown.contains(&format!("entry {},", round + 2)), "{shown}");
        }
        key = new;
    }
    assert_eq!(size(&log), 22, "each once");
}

/// A crash after the commit, before the line in the anchor file and the files
/// with public keys.
#[test]
fn a_change_that_a_crash_cut_off_is_finished() {
    let names = ["receipt-public-key.pem", "checkpoint-public-keys.txt"];
    for by_apply in [true, false] {
        let log = Log::new(Algorithm::MlDsa65);
        let files = || {
            let paths = names.map(|name| log.path().join(name));
            let [one, other] = paths;
            [log.anchor(), one, other].map(|path| (std::fs::read(&path).expect("a file"), path))
        };
        let before = files();
        let old = receipt_key(&log);
        let new = new_key(&log, "receipt-key-2.pem", KeyType::MlDsa65);
        let line = new_key(&log, "checkpoint-key-2.pem", KeyType::Ed25519);
        let changes = KeyChanges::default().receipt_key(new).classical_checkpoint_key(line);
        let changes = changes.withdraw(&id(&old), 1, "stolen");
        let json = next_keys(log.path(), &changes).expect("the keys");
        let signed = sign_keys(&json, &operator(&log));
        assert_eq!(apply(&log, Change::Keys, &signed), Ok(2), "the next entry");
        let after = files();
        for ((old, path), (new, _)) in before.iter().zip(&after) {
            assert_ne!(old, new, "{} changes", path.display());
            std::fs::write(path, old).expect("as before");
        }
        if by_apply {
            assert_eq!(apply(&log, Change::Keys, &signed), Ok(2), "it is there already");
        } else {
            drop(log.start());
        }
        assert!(files() == after, "by apply: {by_apply}");
        assert_eq!(size(&log), 3, "one entry");
    }
}
