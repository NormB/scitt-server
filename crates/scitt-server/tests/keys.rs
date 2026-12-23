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
use rusqlite::Connection;
use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint};
use scitt::client::FetchedKeys;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{Receipt, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::Statement;
use scitt_server::{
    Change, Error, ErrorKind, KeyChanges, KeyState, PolicyChanges, ReceiptKey, Service, Setup,
    Signed, WitnessAccess, make_key, next_policy, read_private_key, sign_change, verify,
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

/// The JSON of the next keys.
fn next_keys(data: &Path, changes: &KeyChanges) -> Result<String, Error> {
    scitt_server::next_keys(data, changes).map(|draft| draft.json().to_owned())
}

fn sign_keys(json: &str, key: &SigningKey) -> Signed {
    sign_change(Change::Keys, json.as_bytes(), key).expect("a signature")
}

fn apply(log: &Log, change: Change, signed: &Signed) -> Result<u64, Error> {
    let applied = scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        change,
        signed.statement(),
    )?;
    Ok(applied.entry())
}

/// Applies the next keys, signed by the operator.
fn change(log: &Log, changes: &KeyChanges) -> Result<u64, Error> {
    apply(log, Change::Keys, &sign_keys(&next_keys(log.path(), changes)?, &operator(log)))
}

/// The next keys with an edit by hand, signed by the operator.
fn edited(log: &Log, edit: impl Fn(&mut serde_json::Value)) -> Signed {
    let json = next_keys(log.path(), &KeyChanges::default()).expect("the keys");
    let mut json: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    edit(&mut json);
    sign_keys(&json.to_string(), &operator(log))
}

fn refused(log: &Log, edit: impl Fn(&mut serde_json::Value)) -> String {
    apply(log, Change::Keys, &edited(log, edit)).expect_err("refused").to_string()
}

/// The error of `verify` for a copy of the log in which somebody wrote this
/// statement as the next entry, without asking the program.
fn verify_with(log: &Log, statement: &Signed) -> String {
    let copy = Directory::new();
    let data = copy.path().join("log");
    scitt_server::backup(log.path(), &data).expect("a copy");
    let db = Connection::open(data.join("log.sqlite")).expect("the database");
    let entry = Statement::read(statement.statement()).expect("a statement").cose().entry();
    let sql = "INSERT INTO entry SELECT count(*), ?1, max(time), ?2, 0 FROM entry";
    db.execute(sql, (entry, statement.statement())).expect("an entry");
    db.execute("INSERT INTO own SELECT max(number) FROM entry", []).expect("its number");
    drop(db);
    verify(&data, &[]).expect_err("a wrong entry").to_string()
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
    let output =
        run(command(&["serve"], log.path()).args(["--plain-http", "--listen", "127.0.0.1:0"]));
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
    let (posted, new_path) = register(&log, &server, "urn:example:2");
    let posted = read(&posted, &new_path, &first).expect("the answer to a POST");
    assert_eq!(posted.algorithm, -49, "the first key signs it");
    let unknown = server.get(&format!("/entries/{}?alg=-7", "ab".repeat(32)));
    assert_eq!((unknown.status, unknown.word().as_str()), (404, "entry"), "in every case");
    drop(server);
    let file = |name: &str| std::fs::read_to_string(log.path().join(name)).expect("a file");
    assert_eq!(file("receipt-public-key.pem"), first.to_pem(), "ML-DSA alone");
    assert_eq!(file("receipt-public-key-classical.pem"), classical.to_pem(), "under its name");

    // It is withdrawn, and leaves the files to hand out.
    let changes = KeyChanges::default().withdraw(&id(&classical), 1, "no longer trusted");
    assert_eq!(change(&log, &changes), Ok(5), "the next entry");
    assert!(!log.path().join("receipt-public-key-classical.pem").exists(), "nothing to hand out");
    let server = log.start();
    let reply = server.get(&format!("{path}?alg=-7"));
    assert_eq!((reply.status, reply.word().as_str()), (404, "algorithm"), "it signs no more");
    assert_eq!(served_keys(&server), [first, classical], "it is served all the same");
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
    let applied = scitt_server::apply(
        &data,
        None,
        &WitnessAccess::default(),
        Change::Policy,
        policy.statement(),
    );
    assert_eq!(applied.expect("the second operator").entry(), 2, "a policy");
    let keys = sign_keys(&next_keys(&data, &KeyChanges::default()).expect("keys"), &second);
    let applied =
        scitt_server::apply(&data, None, &WitnessAccess::default(), Change::Keys, keys.statement());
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
        serve.args(["--plain-http", "--listen", "127.0.0.1:0"]);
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
    let revive = |json: &mut serde_json::Value| {
        let first = json["receipt_keys"][0].clone();
        let mut again = first.clone();
        again["key"] = json["receipt_keys"][1]["key"].clone();
        json["receipt_keys"] = vec![first, again].into();
    };
    let error = refused(&log, revive);
    assert!(error.contains("stays that"), "it does not come back: {error}");
    let error = verify_with(&log, &edited(&log, revive));
    assert!(error.contains("entry 4") && error.contains("stays that"), "{error}");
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

    let error = verify_with(&log, &by_old);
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
    let swap = |json: &mut serde_json::Value| {
        json["checkpoint_keys"] = foreign["checkpoint_keys"].clone();
    };
    let error = refused(&log, swap);
    assert!(error.contains("it never changes"), "{error}");
    let error = verify_with(&log, &edited(&log, swap));
    assert!(error.contains("entry 4") && error.contains("it never changes"), "{error}");
    let error = next_keys(log.path(), &KeyChanges::default().retire(&id(&receipt_key(&log))));
    let error = error.expect_err("no key would be left").to_string();
    assert!(error.contains("no receipt key is active"), "{error}");
    let changes = KeyChanges::default().receipt_key(operator(&log).public_key().clone());
    let error = next_keys(log.path(), &changes).expect_err("the operator key").to_string();
    assert!(error.contains("a key of the service is an operator key"), "{error}");
    assert_eq!(size(&log), 4, "nothing more is written");
}

/// The number of signatures under the newest checkpoint, and the note. The keys
/// of the log signed it, and the file with public keys names them.
fn checkpoint(log: &Log) -> (usize, Vec<u8>) {
    let service = Service::open(log.path()).expect("the log");
    let keys = service.checkpoint_keys();
    let note = service.checkpoint(None).expect("the log").expect("a checkpoint");
    let verified = SignedCheckpoint::read(&note).expect("a checkpoint").verify(keys, &[]);
    assert_eq!(verified.expect("signed").log_keys(), keys, "by all keys");
    let file = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let lines: Vec<String> = keys.iter().map(ToString::to_string).collect();
    assert_eq!(file.expect("a file").lines().collect::<Vec<_>>(), lines, "to hand out");
    (text(&note).lines().filter(|line| line.starts_with('\u{2014}')).count(), note)
}

fn register_one(log: &Log, subject: &str) {
    let service = Service::open(log.path()).expect("the log");
    service.register(&log.statement(subject)).expect("a registration");
}

/// SRV-237, SRV-222, SRV-601: the classical signature of checkpoints comes and
/// goes, and the other one stays. A key that goes signs the checkpoint of that.
#[test]
fn a_classical_checkpoint_key_can_be_added_replaced_and_dropped() {
    let log = Log::new(Algorithm::MlDsa65);
    let signed_by = |note: &[u8], key: &PublicKey| {
        let line = KeyLine::new("log.example/tlog/1", SignatureType::Ed25519, key.clone());
        let note = SignedCheckpoint::read(note).expect("a checkpoint");
        note.verify(&[line.expect("a key line")], &[]).is_ok()
    };
    // The key that goes, and whether it signed the checkpoint of that.
    let change = |changes: &KeyChanges| {
        let signed = sign_keys(&next_keys(log.path(), changes).expect("keys"), &operator(&log));
        let [first, again] = [0, 1].map(|_| {
            let applied = scitt_server::apply(
                log.path(),
                None,
                &WitnessAccess::default(),
                Change::Keys,
                signed.statement(),
            );
            let applied = applied.expect("applied");
            applied.dropped_checkpoint_key().map(|(key, signed)| (key.key().clone(), signed))
        });
        assert_eq!(first, again, "the same when it is applied again");
        first
    };
    let mut known = vec![checkpoint(&log)];
    let one = new_key(&log, "checkpoint-key-ed25519.pem", KeyType::Ed25519);
    let changes = KeyChanges::default().classical_checkpoint_key(one.clone());
    assert_eq!(change(&changes), None, "added");
    known.push(checkpoint(&log));

    let two = new_key(&log, "checkpoint-key-2.pem", KeyType::Ed25519);
    let changes = KeyChanges::default().classical_checkpoint_key(two.clone());
    let draft = scitt_server::next_keys(log.path(), &changes).expect("the keys");
    assert_eq!(draft.dropped_checkpoint_key().map(KeyLine::key), Some(&one), "it is named");
    assert_eq!(change(&changes), Some((one.clone(), true)), "replaced");
    known.push(checkpoint(&log));
    register_one(&log, "urn:example:1");
    known.push(checkpoint(&log));

    // The private key of the one that goes is lost.
    std::fs::remove_file(log.path().join("checkpoint-key-2.pem")).expect("its private key");
    assert!(Service::open(log.path()).is_err(), "the service needs it");
    let changes = KeyChanges::default().without_classical_checkpoint_key();
    assert_eq!(change(&changes), Some((two.clone(), false)), "dropped");
    known.push(checkpoint(&log));
    register_one(&log, "urn:example:2");
    known.push(checkpoint(&log));

    let counts: Vec<usize> = known.iter().map(|(count, _)| *count).collect();
    assert_eq!(counts, [1, 2, 3, 2, 1, 1], "signatures");
    let by = |key| known.iter().map(|(_, note)| signed_by(note, key)).collect::<Vec<_>>();
    assert_eq!(by(&one), [false, true, true, false, false, false], "by the first");
    assert_eq!(by(&two), [false, false, true, true, false, false], "by the second");
    let known: Vec<Vec<u8>> = known.into_iter().map(|(_, note)| note).collect();
    let verified = verify(log.path(), &known).expect("it continues all of them");
    assert_eq!((verified.size(), verified.checkpoints()), (7, 6), "every one is signed");
    assert!(next_keys(log.path(), &changes).is_err(), "there is none to drop");
}

/// The three commands say what it costs that a checkpoint key goes.
#[test]
fn a_dropped_checkpoint_key_is_named_in_each_step() {
    for is_there in [true, false] {
        let log = Log::with(Setup::classical_checkpoint_key);
        let private = log.path().join("checkpoint-key-ed25519.pem");
        let key = read_private_key(&private).expect("a key").public_key().clone();
        if !is_there {
            std::fs::remove_file(&private).expect("the private key");
        }
        let (json, signed) = (log.beside("keys.json"), log.beside("keys.cose"));
        let mut next = command(&["keys", "next"], log.path());
        let next = run(next.arg("--no-classical-checkpoint-key"));
        let named = format!("CHECKPOINT KEY DROPPED: {}", id(&key));
        let error = text(&next.stderr);
        assert!(error.contains(&named) && error.contains("sees another log"), "{error}");
        std::fs::write(&json, next.stdout).expect("a file");
        let mut sign = program();
        sign.args(["keys", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
        let shown = text(&run(sign.arg("--out").arg(&signed).arg(&json)).stdout);
        assert!(shown.contains("sees another log after this change"), "{shown}");
        let output = run(command(&["keys", "apply"], log.path()).arg(&signed));
        let error = text(&output.stderr);
        assert!(output.status.success() && error.contains(&named), "{error}");
        let missing = "readers who know the log only by that key see no checkpoint of the change";
        assert_eq!(error.contains(missing), !is_there, "{error}");
    }
}

/// SRV-601, SRV-222: no other key signs in the name of the log, and a note
/// without the ML-DSA-44 signature is not taken as one of the log.
#[test]
fn a_checkpoint_with_a_signature_by_another_key_is_found() {
    let log = Log::with(Setup::classical_checkpoint_key);
    let old = read_private_key(&log.path().join("checkpoint-key-ed25519.pem")).expect("a key");
    let changes = KeyChanges::default().without_classical_checkpoint_key();
    assert_eq!(change(&log, &changes), Ok(2), "dropped");
    register_one(&log, "urn:example:1");
    let stranger = SigningKey::generate(KeyType::Ed25519).expect("a key");
    let line = |key: &SigningKey| {
        let public = key.public_key().clone();
        KeyLine::new("log.example/tlog/1", SignatureType::Ed25519, public).expect("a key line")
    };
    let add = |mut note: SignedCheckpoint, key: &SigningKey| {
        let line = line(key);
        let signature = key.sign(&note.checkpoint().to_be_signed(&line, 0)).expect("a signature");
        note.add_signature(&line, 0, &signature).expect("a new signature");
        note.to_string().into_bytes()
    };
    for (size, key, at_start) in [(4_u64, &old, true), (3, &stranger, false)] {
        let db = Connection::open(log.database()).expect("the database");
        let note: Vec<u8> = db
            .query_row("SELECT note FROM checkpoint WHERE size = ?1", [size], |row| row.get(0))
            .expect("a checkpoint");
        let put = |note: &[u8]| {
            let sql = "UPDATE checkpoint SET note = ?1 WHERE size = ?2";
            assert_eq!(db.execute(sql, (note, size)), Ok(1), "one checkpoint");
        };
        put(&add(SignedCheckpoint::read(&note).expect("a checkpoint"), key));
        let error = verify(log.path(), &[]).expect_err("a signature too many").to_string();
        assert!(
            error.contains(&format!("checkpoint {size}: a key that the log does not")),
            "{error}"
        );
        assert_eq!(Service::open(log.path()).is_err(), at_start, "a start reads the newest");
        put(&note);
        assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "as before");
    }

    // Another tree, signed by the classical key while the log had it.
    let other = Checkpoint::new("log.example/tlog/1", 2, [7; 32]).expect("a checkpoint");
    let note = add(SignedCheckpoint::new(other), &old);
    let error = verify(log.path(), &[note]).expect_err("not signed by the log");
    assert_eq!(error.kind(), ErrorKind::Other, "no word of a fork: {error}");
}

/// Files that are no keys, beside those that are.
#[test]
fn other_files_with_the_name_of_a_key_do_not_stop_the_service() {
    let log = Log::new(Algorithm::MlDsa65);
    let file = |name: &str| log.path().join(name);
    let link = |to: &Path, name: &str| std::os::unix::fs::symlink(to, file(name)).expect("a link");
    for names in ["receipt-key", "checkpoint-key"] {
        link(&log.beside("nothing"), &format!("{names}-gone.pem"));
        std::fs::create_dir(file(&format!("{names}-directory.pem"))).expect("a directory");
        let pipe = Command::new("mkfifo").arg(file(&format!("{names}-pipe.pem"))).status();
        assert!(pipe.expect("it runs").success(), "a pipe");
        for (name, bytes, mode) in
            [("binary", &[0xff, 0xfe][..], 0o600), ("closed", b"no key", 0o000)]
        {
            let path = file(&format!("{names}-{name}.pem"));
            std::fs::write(&path, bytes).expect("a file");
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).expect("the mode");
        }
        // The same key twice.
        std::fs::copy(file(&format!("{names}.pem")), file(&format!("{names}-copy.pem")))
            .expect("a copy");
    }
    // What a crash left of a file with public keys.
    std::fs::write(file("receipt-public-key.pem.new"), "cut off").expect("a file");
    let new = new_key(&log, "receipt-key-2.pem", KeyType::MlDsa65);
    let old = receipt_key(&log);
    let changes = KeyChanges::default().receipt_key(new.clone()).retire(&id(&old));
    let signed = sign_keys(&next_keys(log.path(), &changes).expect("the keys"), &operator(&log));
    let (sender, receiver) = std::sync::mpsc::channel();
    let data = log.path().to_owned();
    std::thread::spawn(move || {
        let applied = scitt_server::apply(
            &data,
            None,
            &WitnessAccess::default(),
            Change::Keys,
            signed.statement(),
        );
        sender.send(applied.map(|applied| applied.entry()))
    });
    let applied = receiver.recv_timeout(Duration::from_secs(60)).expect("no wait for the pipe");
    assert_eq!(applied, Ok(2), "the next entry");
    let public = std::fs::read_to_string(file("receipt-public-key.pem")).expect("a file");
    assert_eq!(public, new.to_pem() + &old.to_pem(), "whole");
    assert!(!file("receipt-public-key.pem.new").exists(), "nothing is left over");

    // A key on another disk, while it is there.
    let elsewhere = log.beside("elsewhere.pem");
    std::fs::rename(file("receipt-key-2.pem"), &elsewhere).expect("another place");
    link(&elsewhere, "receipt-key-link.pem");
    drop(Service::open(log.path()).expect("it follows the link"));
    std::fs::remove_file(&elsewhere).expect("the key is gone");
    let error = Service::open(log.path()).expect_err("no key").to_string();
    assert!(error.contains("is missing"), "{error}");
    for name in ["link", "gone", "binary", "closed"] {
        assert!(error.contains(&format!("receipt-key-{name}.pem: ")), "{name}: {error}");
    }
}

/// A private key is never there without its public one.
#[test]
fn a_key_that_cannot_be_written_leaves_nothing() {
    let place = Directory::new();
    let left = || place.path().read_dir().expect("the directory").count();
    // Room in a name for the private key, and not for the public one.
    let long = place.path().join(format!("{}.pem", "k".repeat(248)));
    assert!(make_key(&long, KeyType::MlDsa65).is_err(), "the name of the public key is too long");
    assert_eq!(left(), 0, "nothing");
    // Room on the disk for the public key, and not for the private one.
    let path = place.path().join("key.pem");
    let script = "trap '' XFSZ; exec prlimit --fsize=200 \"$0\" keys make --algorithm es256 \
                  --out \"$1\"";
    let output =
        run(Command::new("sh").args(["-c", script, env!("CARGO_BIN_EXE_scitt-server")]).arg(&path));
    let error = text(&output.stderr);
    assert!(!output.status.success() && error.contains("key.pem: "), "{error}");
    assert_eq!(left(), 0, "nothing");

    // A file that is there stays as it is, and gets no other one beside it.
    for name in ["key.pem", "key.pem.pub"] {
        let there = place.path().join(name);
        std::fs::write(&there, "mine").expect("a file");
        let error = make_key(&path, KeyType::MlDsa65).expect_err("not written over").to_string();
        assert!(error.contains("exists already"), "{error}");
        assert_eq!(std::fs::read_to_string(&there).expect("the file"), "mine", "unchanged");
        assert_eq!(left(), 1, "that one only");
        std::fs::remove_file(&there).expect("the file");
    }
}

/// SRV-240, SRV-510: many active keys of one algorithm, of which the first
/// signs, in a statement that is longer than one of an issuer.
#[test]
fn a_keys_statement_can_be_longer_than_the_statement_of_an_issuer() {
    let log = Log::new(Algorithm::MlDsa65);
    let old = receipt_key(&log);
    let new: Vec<PublicKey> = (0..40)
        .map(|number| new_key(&log, &format!("receipt-key-{number}.pem"), KeyType::MlDsa65))
        .collect();
    let changes = new.iter().fold(KeyChanges::default(), |all, key| all.receipt_key(key.clone()));
    let (json, signed) = (log.beside("keys.json"), log.beside("keys.cose"));
    std::fs::write(&json, next_keys(log.path(), &changes).expect("the keys")).expect("a file");
    let mut sign = program();
    sign.args(["keys", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
    let output = run(sign.arg("--out").arg(&signed).arg(&json));
    assert!(output.status.success(), "sign: {}", text(&output.stderr));
    let len = signed.metadata().expect("the statement").len();
    assert!(len > 65_536, "{len} bytes are not over the limit");
    let output = run(command(&["keys", "apply"], log.path()).arg(&signed));
    assert!(output.status.success(), "apply: {}", text(&output.stderr));

    let server = log.start();
    let reply = server.get("/keys");
    assert_eq!(reply.status, 200, "the keys in force");
    let statement = Statement::read_within(&reply.body, 4 << 20).expect("a statement");
    assert_eq!(hex::encode(statement.cose().entry()), log.entry(2), "the long statement");
    let set = server.get("/.well-known/scitt-keys").body.len();
    assert!(set > 65_536, "{set} bytes: a client reads the whole set");
    let keys = served_keys(&server);
    assert_eq!(keys, [&new[..], &[old]].concat(), "in the order in which they were given");
    let (posted, path) = register(&log, &server, "urn:example:1");
    read(&posted, &path, &new[0]).expect("the first key signs");
    for query in ["", "?alg=-49"] {
        let receipt = server.get(&format!("{path}{query}")).body;
        read(&receipt, &path, &new[0]).expect("the first of those with this algorithm");
    }
    let of_keys = format!("/entries/{}", log.entry(2));
    read(&server.get(&of_keys).body, &of_keys, &new[0]).expect("a receipt of the statement");
    drop(server);
    assert_eq!(size(&log), 4, "the whole log is good");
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

/// SRV-238: whoever checks the statement about the keys needs the operators'.
#[test]
fn the_public_keys_of_the_operators_are_handed_out() {
    let second = SigningKey::generate(KeyType::MlDsa87).expect("a key");
    let log = Log::with(|setup| setup.operator(second.public_key().clone()));
    let first = operator(&log);
    let file = log.path().join("operator-public-key.pem");
    let handed_out = || std::fs::read_to_string(&file).expect("the file");
    let both = first.public_key().to_pem() + &second.public_key().to_pem();
    assert_eq!(handed_out(), both, "from init on");

    // A log of 0.1.0 has no such file.
    std::fs::remove_file(&file).expect("the file");
    let server = log.start();
    assert_eq!(handed_out(), both, "a start writes it");
    let output = run(&mut command(&["policy", "operator-keys"], log.path()));
    assert_eq!(text(&output.stdout), both, "the command, while the service runs");
    drop(server);

    // The second operator takes the first out, who had signed the keys.
    let json = scitt_server::next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    let mut policy: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    policy["operator_keys"].as_array_mut().expect("the keys").remove(0);
    let signed = scitt_server::sign_change(Change::Policy, policy.to_string().as_bytes(), &second);
    let signed = signed.expect("a signature");
    scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        Change::Policy,
        signed.statement(),
    )
    .expect("applied");
    assert_eq!(handed_out(), second.public_key().to_pem(), "a change writes it");
    let keys = next_keys(log.path(), &KeyChanges::default()).expect("the same keys");
    let signed = sign_keys(&keys, &second);
    let applied = scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        Change::Keys,
        signed.statement(),
    );
    assert_eq!(applied.expect("applied").entry(), 3, "the same keys, signed again");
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
