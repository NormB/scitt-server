// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Backup, and the anchor file that finds an older copy.

mod common;

use std::path::Path;
use std::process::Stdio;

use common::{Directory, Log, Server, program};
use scitt::key::Algorithm;
use scitt_server::{
    Change, Error, Service, backup, next_override, next_policy, read_private_key, sign_change,
    verify,
};

fn register(log: &Log, subjects: std::ops::Range<u32>) {
    let service = Service::open(log.path()).expect("the log");
    for number in subjects {
        service.register(&log.statement(&format!("urn:example:{number}"))).expect("registered");
    }
}

/// Copies every file of a directory over those of another one.
fn copy(from: &Path, to: &Path) {
    for file in from.read_dir().expect("a directory") {
        let file = file.expect("a file");
        std::fs::copy(file.path(), to.join(file.file_name())).expect("a copy");
    }
}

fn apply(log: &Log, change: Change, json: &str) -> Result<u64, Error> {
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = sign_change(change, json.as_bytes(), &key)?;
    Service::open(log.path())?.apply(change, signed.statement())
}

fn read_only(log: &Log) -> String {
    let service = Service::open(log.path()).expect("the log opens");
    service.read_only().unwrap_or_default().to_owned()
}

/// SRV-702, SRV-701: receipts are given, and nothing else.
#[test]
fn an_older_copy_registers_nothing() {
    let log = Log::new(Algorithm::Es256);
    register(&log, 0..2);
    let old = Directory::new();
    copy(log.path(), old.path());
    register(&log, 2..5);
    copy(old.path(), log.path());

    let mut command = program();
    command.args(["serve", "--listen", "127.0.0.1:0", "--metrics", "127.0.0.1:0", "--data"]);
    command.arg(log.path());
    let server = Server::run(command).expect("it starts");
    let reply = server.post(&log.statement("urn:example:9"));
    assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"), "a new statement");
    let first = scitt::statement::Statement::read(&log.statement("urn:example:0"));
    let id = hex::encode(first.expect("a statement").cose().entry());
    assert_eq!(server.get(&format!("/entries/{id}")).status, 200, "a receipt");
    let metrics = server.metrics.expect("an address");
    let metrics = common::send(metrics, "GET", "/metrics", &[], b"").expect("the metrics");
    let metrics = String::from_utf8(metrics.body).expect("a text");
    assert!(metrics.contains("scitt_read_only{reason=\"anchor\"} 1"), "{metrics}");
    drop(server);

    assert!(read_only(&log).contains("entries are lost"), "{}", read_only(&log));
    let policy = next_policy(log.path(), &[], &[]).expect("a policy");
    assert!(apply(&log, Change::Policy, &policy).is_err(), "no new policy");
    let json = next_override(log.path()).expect("an override");
    assert!(apply(&log, Change::Override, &json).is_err(), "the operator cannot go on either");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "nothing is written");
}

/// SRV-704.
#[test]
fn a_line_that_a_crash_took_is_added() {
    let log = Log::new(Algorithm::Es256);
    register(&log, 0..3);
    let whole = std::fs::read_to_string(log.anchor()).expect("the anchor file");
    let lines: Vec<&str> = whole.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 4, "one for each checkpoint");
    for cut in [lines[..3].concat(), whole[..whole.len() - 1].to_owned(), whole.clone()] {
        std::fs::write(log.anchor(), &cut).expect("a shorter file");
        assert_eq!(read_only(&log), "", "it goes on after {cut:?}");
        let now = std::fs::read_to_string(log.anchor()).expect("the anchor file");
        assert_eq!(now, whole, "after {cut:?}");
    }
    let mut other = lines.clone();
    let line = lines[1].replacen("3 ", "4 ", 1);
    other[1] = &line;
    for (what, text, why) in [
        ("two lines are missing", lines[..2].concat(), "does not have the newest"),
        ("nothing is there", String::new(), "does not have the newest"),
        ("another root", other.concat(), "another checkpoint"),
    ] {
        std::fs::write(log.anchor(), text).expect("another file");
        assert!(read_only(&log).contains(why), "{what}: {}", read_only(&log));
    }
    for text in ["nothing\n", "3 AAAA 1\n", &"9".repeat(1000)] {
        std::fs::write(log.anchor(), text).expect("another file");
        assert!(Service::open(log.path()).is_err(), "it is not an anchor file: {text:.20}");
    }
}

/// SRV-704: the operator can go on when the anchor file is lost.
#[test]
fn an_operator_overrides_a_lost_anchor_file() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 0..2);
    let json = next_override(log.path()).expect("an override");
    assert!(apply(&log, Change::Override, &json).is_err(), "nothing is to be overridden");
    std::fs::write(log.anchor(), "").expect("an empty file");
    let policy = next_policy(log.path(), &[], &[]).expect("a policy");
    assert!(apply(&log, Change::Policy, &policy).is_err(), "no other change");
    assert!(apply(&log, Change::Override, &policy).is_err(), "nor under another name");
    let smaller = json.replace("\"size\": 4", "\"size\": 3");
    assert_ne!(smaller, json, "another size");
    assert!(apply(&log, Change::Override, &smaller).is_err(), "for another state");
    std::fs::remove_file(log.anchor()).expect("the file is gone");
    assert_eq!(apply(&log, Change::Override, &json), Ok(4), "an entry of the log");
    assert_eq!(read_only(&log), "", "it goes on");
    register(&log, 2..4);
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 7, "with the override");
    std::fs::remove_file(log.anchor()).expect("gone again");
    assert!(apply(&log, Change::Override, &json).is_err(), "an old override does not count again");
}

/// SRV-705.
#[test]
fn a_backup_of_a_running_service_is_a_whole_log() {
    let log = Log::new(Algorithm::Es256);
    let server = log.start();
    let place = Directory::new();
    std::thread::scope(|scope| {
        let writers: Vec<_> = (0..4)
            .map(|thread| {
                let (log, server) = (&log, &server);
                scope.spawn(move || {
                    for number in 0..50 {
                        let statement = log.statement(&format!("urn:{thread}:{number}"));
                        assert_eq!(server.post(&statement).status, 201, "registered");
                    }
                })
            })
            .collect();
        for number in 0..5 {
            let to = place.path().join(number.to_string());
            let mut command = program();
            command.args(["backup", "--data"]).arg(log.path()).arg("--out").arg(&to);
            assert!(command.stdout(Stdio::null()).status().expect("it ends").success(), "copied");
            verify(&to, &[]).expect("a whole log");
            assert_eq!(to.read_dir().expect("a directory").count(), 1, "no private key");
            assert!(backup(log.path(), &to).is_err(), "not over another one");
        }
        for writer in writers {
            writer.join().expect("no error");
        }
    });
    drop(server);

    // The newest backup goes on in the place of a lost database.
    let last = place.path().join("last");
    backup(log.path(), &last).expect("a copy");
    std::fs::remove_file(log.database()).expect("the database is lost");
    std::fs::copy(last.join("log.sqlite"), log.database()).expect("the copy");
    assert_eq!(read_only(&log), "", "the anchor file confirms it");
    register(&log, 0..1);
    // An older one does not.
    std::fs::copy(last.join("log.sqlite"), log.database()).expect("the older copy");
    assert!(read_only(&log).contains("entries are lost"), "{}", read_only(&log));
}
