// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What a start and `verify` find in a log that somebody changed.

mod common;

use common::{Directory, ISSUER, LOG, Log};
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt_server::{Service, Setup, init, verify};

/// A log with four statements, so six entries.
fn filled() -> Log {
    let log = Log::new(Algorithm::Es256);
    let service = Service::open(log.path()).expect("the log");
    for number in 0..4 {
        let statement = log.statement(&format!("urn:example:{number}"));
        service.register(&statement).expect("a registration");
    }
    log
}

/// SRV-220, SRV-308. The last column says whether a start finds it too: it
/// does not read the statements, only the first two.
#[test]
fn a_change_is_found() {
    // `flip` changes one byte of a value.
    let flip = |column: &str, number: u32| {
        format!("UPDATE entry SET {column} = flip({column}) WHERE number = {number}")
    };
    let swap = "UPDATE entry SET number = 9 WHERE number = 3; \
                UPDATE entry SET number = 3 WHERE number = 4; \
                UPDATE entry SET number = 4 WHERE number = 9;";
    for (what, sql, place, at_start) in [
        ("an identifier", flip("id", 3), "entry 3", true),
        ("a statement", flip("statement", 4), "entry 4", false),
        ("the policy", flip("statement", 0), "entry 0", true),
        ("the keys", flip("statement", 1), "entry 1", true),
        ("an entry is gone", "DELETE FROM entry WHERE number = 2".into(), "entry 2", true),
        ("the last is gone", "DELETE FROM entry WHERE number = 5".into(), "5 entries", true),
        ("two are swapped", swap.into(), "root", true),
        ("the size", "UPDATE log SET size = 5".into(), "6 entries", true),
        ("the root", "UPDATE log SET root = zeroblob(32)".into(), "root", true),
        ("a newer format", "PRAGMA user_version = 2".into(), "format 2", true),
        ("another program", "PRAGMA application_id = 1".into(), "not a log", true),
    ] {
        let log = filled();
        assert_eq!(verify(log.path()).expect(what).size(), 6, "before");
        let db = Connection::open(log.database()).expect("the database");
        let kind = FunctionFlags::SQLITE_UTF8;
        db.create_scalar_function("flip", 1, kind, |arguments| {
            let mut bytes: Vec<u8> = arguments.get(0)?;
            bytes[31] ^= 1;
            Ok(bytes)
        })
        .expect("a function");
        db.execute_batch(&sql).expect(what);
        drop(db);
        let error = verify(log.path()).expect_err(what).to_string();
        assert!(error.contains(place), "{what}: {error}");
        assert_eq!(Service::open(log.path()).is_err(), at_start, "{what}: at the start");
    }
}

/// A start does not read every statement, so each is compared when it is used.
#[test]
fn no_receipt_is_signed_for_a_changed_statement() {
    let log = filled();
    let bytes = log.statement("urn:example:9");
    let service = Service::open(log.path()).expect("the log");
    let id = *service.register(&bytes).expect("a registration").id();
    drop(service);
    // Another subject of the same length, and so a whole statement.
    let db = Connection::open(log.database()).expect("the database");
    let at = bytes.windows(13).position(|part| part == b"urn:example:9").expect("the subject");
    let mut changed = bytes.clone();
    changed[at + 12] = b'8';
    let sql = "UPDATE entry SET statement = ?1 WHERE id = ?2";
    assert_eq!(db.execute(sql, (&changed, id)), Ok(1), "one entry");
    drop(db);
    let service = Service::open(log.path()).expect("the log");
    let error = service.receipt(&id).expect_err("a changed statement").to_string();
    assert!(error.contains("entry 6"), "{error}");
}

/// A statement that the policy would not let in, with a tree that fits.
#[test]
fn an_entry_against_the_policy_is_found() {
    let log = filled();
    let other = filled();
    let foreign = other.statement("urn:example:9");
    let read = scitt::statement::Statement::read(&foreign).expect("a statement");
    let db = Connection::open(log.database()).expect("the database");
    let sql = "INSERT INTO entry (number, id, time, statement) VALUES (6, ?1, 1, ?2)";
    db.execute(sql, (read.cose().entry(), &foreign)).expect("a new entry");
    let mut tree = scitt::tree::Frontier::new();
    let mut query = db.prepare("SELECT id FROM entry ORDER BY number").expect("a query");
    for id in query.query_map([], |row| row.get::<_, [u8; 32]>(0)).expect("the entries") {
        tree.push(&scitt::tree::leaf_hash(&id.expect("an identifier"))).expect("a tree");
    }
    db.execute("UPDATE log SET size = 7, root = ?1", [tree.root()]).expect("a new root");
    drop(query);
    drop(db);
    let error = verify(log.path()).expect_err("a foreign key").to_string();
    assert!(error.contains("entry 6") && error.contains("key:"), "{error}");
}

#[test]
fn a_log_can_be_checked_while_it_is_written() {
    let log = filled();
    let service = Service::open(log.path()).expect("the log");
    assert_eq!(verify(log.path()).expect("a good log").size(), 6, "with the service");
    service.register(&log.statement("urn:example:5")).expect("a registration");
    assert_eq!(verify(log.path()).expect("a good log").size(), 7, "with the new entry");
}

#[test]
fn a_setup_with_a_wrong_value_makes_no_log() {
    let key = SigningKey::generate(KeyType::P256).expect("a key").public_key().clone();
    let good = Setup::new(LOG, Algorithm::Es256).issuer(ISSUER, key.clone());
    for (what, setup) in [
        ("no issuer", Setup::new(LOG, Algorithm::Es256)),
        ("the issuer is the log", good.clone().issuer(LOG, key.clone())),
        ("an issuer without a name", good.clone().issuer("", key.clone())),
        ("a name that is no URI", good.clone().name("log")),
        ("no URL", Setup::new("log.example", Algorithm::Es256).issuer(ISSUER, key.clone())),
        ("another algorithm", Setup::new(LOG, Algorithm::Ed25519).issuer(ISSUER, key.clone())),
    ] {
        let directory = Directory::new();
        assert!(init(directory.path(), &setup).is_err(), "{what}");
        let mut entries = directory.path().read_dir().expect("a directory");
        assert!(entries.next().is_none(), "{what}: nothing is written");
    }
    let directory = Directory::new();
    init(directory.path(), &good).expect("the good one");
}
