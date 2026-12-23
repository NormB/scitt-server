// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What a start and `verify` find in a log that somebody changed.

mod common;

use std::fs::File;
use std::process::{Command, Stdio};

use common::{Directory, ISSUER, LOG, Log, Server};
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt_server::{ErrorKind, Service, Setup, init, verify};

/// A log with four statements, so six entries.
fn filled() -> Log {
    let log = Log::new(Algorithm::MlDsa65);
    let service = Service::open(log.path()).expect("the log");
    for number in 0..4 {
        let statement = log.statement(&format!("urn:example:{number}"));
        service.register(&statement).expect("a registration");
    }
    log
}

/// SRV-220, SRV-308. The last column says whether a start finds it too: it
/// checks no signature of an old checkpoint. It fails, or the log is read-only.
#[test]
fn a_change_is_found() {
    // `flip` changes one byte of a value.
    let flip = |table: &str, column: &str, row: &str| {
        format!("UPDATE {table} SET {column} = flip({column}) WHERE {row}")
    };
    let swap = "UPDATE entry SET number = 9 WHERE number = 3; \
                UPDATE entry SET number = 3 WHERE number = 4; \
                UPDATE entry SET number = 4 WHERE number = 9;";
    for (what, sql, place, at_start) in [
        ("an identifier", flip("entry", "id", "number = 3"), "entry 3", true),
        ("a statement", flip("entry", "statement", "number = 4"), "entry 4", true),
        (
            "a mark for a classical signature",
            "UPDATE entry SET classical = 1 WHERE number = 3".into(),
            "entry 3",
            false,
        ),
        ("the policy", flip("entry", "statement", "number = 0"), "entry 0", true),
        ("the keys", flip("entry", "statement", "number = 1"), "entry 1", true),
        ("an entry is gone", "DELETE FROM entry WHERE number = 2".into(), "entry 2", true),
        ("the last is gone", "DELETE FROM entry WHERE number = 5".into(), "tile 0", true),
        ("two are swapped", swap.into(), "checkpoint 4", true),
        ("a tile", flip("tile", "hashes", "level = 0"), "tile 0 of level 0", true),
        ("a tile too many", "INSERT INTO tile VALUES (1, 0, x'00')".into(), "tiles", true),
        ("the newest checkpoint", flip("checkpoint", "note", "size = 6"), "checkpoint 6", true),
        ("an older checkpoint", flip("checkpoint", "note", "size = 4"), "checkpoint 4", true),
        ("no checkpoint", "DELETE FROM checkpoint WHERE size = 6".into(), "no checkpoint", true),
        ("a size too much", "UPDATE checkpoint SET size = 7 WHERE size = 3".into(), "sizes", true),
        ("another format", "PRAGMA user_version = 1".into(), "format 1", true),
        ("another program", "PRAGMA application_id = 1".into(), "not a log", true),
    ] {
        let log = filled();
        assert_eq!(verify(log.path(), &[]).expect(what).size(), 6, "before");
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
        let error = verify(log.path(), &[]).expect_err(what).to_string();
        assert!(error.contains(place), "{what}: {error}");
        let start = Service::open(log.path());
        let found = start.map_or(true, |service| service.read_only().is_some());
        assert_eq!(found, at_start, "{what}: at the start");
    }
}

/// SRV-227, SRV-905: the database of 0.1.0-alpha.2 had the format 5, which has
/// no marks for classical signatures, and its keys were for ES256 by default.
#[test]
fn a_log_of_an_earlier_alpha_is_refused_and_not_changed() {
    let log = filled();
    let db = Connection::open(log.database()).expect("the database");
    db.execute_batch("ALTER TABLE entry DROP COLUMN classical; PRAGMA user_version = 5")
        .expect("the older format");
    drop(db);
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    std::fs::write(log.path().join("receipt-key.pem"), pem.as_str()).expect("the older key");
    let files = || [log.database(), log.anchor()].map(|path| std::fs::read(path).expect("a file"));
    let before = files();
    let copy = log.beside("copy");
    let copy_text = copy.to_str().expect("a text");
    let anchor = log.anchor();
    let any_file = anchor.to_str().expect("a text");
    for (names, more) in [
        (&["serve"][..], &["--plain-http", "--listen", "127.0.0.1:0"][..]),
        (&["verify"], &[]),
        (&["backup"], &["--out", copy_text]),
        (&["policy", "next"], &[]),
        (&["policy", "apply"], &[any_file]),
        (&["override", "next"], &[]),
    ] {
        let mut command = common::program();
        command.args(names).arg("--data").arg(log.path()).args(more);
        let output = command.output().expect("it ends");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{names:?}: it is refused");
        assert!(error.contains("the log has format 5"), "{names:?}: {error}");
        assert!(error.contains("0.1.0-alpha.2 or before made it"), "{names:?}: why: {error}");
        assert!(error.contains("make a new log"), "{names:?}: what to do: {error}");
    }
    assert!(!copy.exists(), "nothing is copied");
    assert!(files() == before, "nothing is changed");
}
/// SRV-905: a program that is older than the log leaves it alone.
#[test]
fn a_log_of_a_newer_version_is_refused_and_not_changed() {
    let log = filled();
    let db = Connection::open(log.database()).expect("the database");
    let format = |db: &Connection| {
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i32>(0)).expect("a number")
    };
    let newer = format(&db) + 1;
    db.pragma_update(None, "user_version", newer).expect("the newer format");
    drop(db);
    let files = || [log.database(), log.anchor()].map(|path| std::fs::read(path).expect("a file"));
    let before = files();
    let copy = log.beside("copy");
    for (names, more) in [
        (&["serve"][..], &["--plain-http", "--listen", "127.0.0.1:0"][..]),
        (&["verify"], &[]),
        (&["backup"], &["--out", copy.to_str().expect("a text")]),
        (&["policy", "next"], &[]),
        (&["keys", "apply"], &[log.anchor().to_str().expect("a text")]),
    ] {
        let errors = log.beside("errors");
        let mut command = common::program();
        command.args(names).arg("--data").arg(log.path()).args(more);
        let file = File::create(&errors).expect("a file");
        // One that starts all the same is stopped, and not waited for.
        assert!(Server::run_with(command, file.into()).is_err(), "{names:?}: it is refused");
        let error = std::fs::read_to_string(&errors).expect("the output");
        assert!(error.contains(&format!("the log has format {newer}")), "{names:?}: {error}");
        assert!(error.contains("made by a newer version"), "{names:?}: why: {error}");
    }
    assert!(!copy.exists(), "nothing is copied");
    assert!(files() == before, "nothing is changed");
}

/// A running service compares a statement again before it relies on it.
#[test]
fn no_receipt_is_signed_for_a_changed_statement() {
    let log = filled();
    let bytes = log.statement("urn:example:9");
    let service = Service::open(log.path()).expect("the log");
    let id = *service.register(&bytes).expect("a registration").id();
    // Another subject of the same length, and so a whole statement.
    let db = Connection::open(log.database()).expect("the database");
    let at = bytes.windows(13).position(|part| part == b"urn:example:9").expect("the subject");
    let mut changed = bytes.clone();
    changed[at + 12] = b'8';
    let sql = "UPDATE entry SET statement = ?1 WHERE id = ?2";
    assert_eq!(db.execute(sql, (&changed, id)), Ok(1), "one entry");
    drop(db);
    let error = service.receipt(&id).expect_err("a changed statement").to_string();
    assert!(error.contains("entry 6"), "{error}");
}

/// An entry whose identifier fits, and that the policy would not let in.
#[test]
fn an_entry_against_the_policy_is_found() {
    let log = filled();
    let foreign = filled().statement("urn:example:9");
    let read = scitt::statement::Statement::read(&foreign).expect("a statement");
    let db = Connection::open(log.database()).expect("the database");
    let sql = "INSERT INTO entry VALUES (6, ?1, 1, ?2, 0)";
    db.execute(sql, (read.cose().entry(), &foreign)).expect("a new entry");
    drop(db);
    let error = verify(log.path(), &[]).expect_err("a foreign key").to_string();
    assert!(error.contains("entry 6") && error.contains("key:"), "{error}");
}

/// The whole log is good, and is not the one that somebody saw.
#[test]
fn a_kept_checkpoint_shows_a_fork_and_a_loss() {
    let log = filled();
    let copy = Directory::new();
    for file in log.path().read_dir().expect("the directory") {
        let file = file.expect("a file");
        std::fs::copy(file.path(), copy.path().join(file.file_name())).expect("a copy");
    }
    // The copy gets an anchor file of its own, or it would be read-only.
    let anchor = log.beside("copy.anchor");
    std::fs::copy(log.anchor(), &anchor).expect("a copy");
    let register = |directory: &std::path::Path, subject: &str| {
        let anchor = (directory == copy.path()).then_some(anchor.as_path());
        let service = Service::open_with_anchor(directory, anchor).expect("the log");
        service.register(&log.statement(subject)).expect("a registration");
        service.checkpoint(None).expect("the log").expect("a checkpoint")
    };
    let seen = register(log.path(), "urn:example:5");
    // Out of the way, or the copy would find it.
    std::fs::rename(log.anchor(), log.beside("hidden")).expect("another name");
    let result = |known: &[Vec<u8>]| verify(copy.path(), known).map(|good| good.checkpoints());
    let kind = |known: &[Vec<u8>]| result(known).expect_err("an error").kind();
    assert_eq!(kind(std::slice::from_ref(&seen)), ErrorKind::EntriesLost, "a smaller log");
    let mut false_one = seen.clone();
    // One digit of the size, which the signature covers.
    let at = false_one.iter().position(|byte| *byte == b'7').expect("the size");
    false_one[at] = b'5';
    assert_eq!(kind(&[false_one]), ErrorKind::Other, "nobody signed it: no word of a fork");
    let other = register(copy.path(), "urn:example:6");
    assert_eq!(result(&[]), Ok(6), "each on its own is good");
    assert_eq!(result(std::slice::from_ref(&other)), Ok(6), "and continues its own");
    assert_eq!(kind(std::slice::from_ref(&seen)), ErrorKind::Fork, "a fork");
    let file = copy.path().join("seen");
    std::fs::write(&file, &seen).expect("a file");
    let mut command = common::program();
    command.args(["verify", "--data"]).arg(copy.path()).arg("--checkpoint").arg(&file);
    assert_eq!(command.output().expect("it ends").status.code(), Some(4), "the exit code");
    assert_eq!(kind(&[other, seen]), ErrorKind::Fork, "two checkpoints of one size");
    let foreign = filled();
    let foreign = Service::open(foreign.path()).expect("another log").checkpoint(None);
    let foreign = foreign.expect("the log").expect("a checkpoint");
    assert!(result(&[foreign]).is_err(), "of another log");
}

#[test]
fn a_log_can_be_checked_while_it_is_written() {
    let log = filled();
    let service = Service::open(log.path()).expect("the log");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 6, "with the service");
    service.register(&log.statement("urn:example:5")).expect("a registration");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 7, "with the new entry");
}

#[test]
fn a_setup_with_a_wrong_value_makes_no_log() {
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key").public_key().clone();
    let classical = SigningKey::generate(KeyType::P256).expect("a key").public_key().clone();
    let good = Setup::new(LOG).issuer(ISSUER, key.clone());
    for (what, setup) in [
        ("no issuer", Setup::new(LOG)),
        ("the issuer is the log", good.clone().issuer(LOG, key.clone())),
        ("an issuer without a name", good.clone().issuer("", key.clone())),
        ("a name that is no URI", good.clone().name("log")),
        ("no URL", Setup::new("log.example").issuer(ISSUER, key.clone())),
        ("a classical algorithm", good.clone().algorithm(Algorithm::Es256)),
        ("ML-DSA as a classical key", good.clone().classical_issuer("urn:a", key.clone())),
        ("a classical key", good.clone().issuer("urn:a", classical)),
    ] {
        let directory = Directory::new();
        assert!(init(&directory.path().join("log"), &setup).is_err(), "{what}");
        let mut entries = directory.path().read_dir().expect("a directory");
        assert!(entries.next().is_none(), "{what}: nothing is written");
    }
    let directory = Directory::new();
    init(&directory.path().join("log"), &good).expect("the good one");
}

/// A closed pipe on standard output, as after `| head -n 1`, changes nothing. A
/// full disk is an error, because the output is lost.
#[test]
fn an_output_that_nobody_reads_is_no_error() {
    let log = filled();
    let verify = |output: Stdio| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_scitt-server"));
        command.args(["verify", "--data"]).arg(log.path()).stdout(output);
        command.output().expect("the program")
    };
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let closed = verify(writer.into());
    assert!(closed.status.success(), "{closed:?}");
    if cfg!(target_os = "linux") {
        let full = File::options().write(true).open("/dev/full").expect("the device");
        assert_eq!(verify(full.into()).status.code(), Some(1));
    }
}
