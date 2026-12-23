// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Backup, and the anchor file that finds an older copy.

mod common;

use std::path::Path;
use std::process::Stdio;

use common::{Directory, Log, Server, program};
use scitt::key::Algorithm;
use scitt_server::{
    Change, Error, PolicyChanges, Service, WitnessAccess, backup, next_policy, read_private_key,
    sign_change, verify,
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
    let applied = scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        change,
        signed.statement(),
    )?;
    Ok(applied.entry())
}

fn next_override(log: &Log) -> Result<String, Error> {
    Service::open(log.path())?.next_override()
}

fn read_only(log: &Log) -> String {
    let service = Service::open(log.path()).expect("the log opens");
    service.read_only().unwrap_or_default()
}

/// SRV-702, SRV-701: receipts are given, and nothing else.
#[test]
fn an_older_copy_registers_nothing() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 0..2);
    let old = Directory::new();
    copy(log.path(), old.path());
    register(&log, 2..5);
    copy(old.path(), log.path());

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
    let server = Server::run(command).expect("it starts");
    let reply = server.post(&log.statement("urn:example:9"));
    assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"), "a new statement");
    let id = log.entry(2);
    assert_eq!(server.get(&format!("/entries/{id}")).status, 200, "a receipt");
    let metrics = server.metrics.expect("an address");
    let metrics = common::send(metrics, "GET", "/metrics", &[], b"").expect("the metrics");
    let metrics = String::from_utf8(metrics.body).expect("a text");
    assert!(metrics.contains("scitt_read_only{reason=\"anchor\"} 1"), "{metrics}");
    drop(server);

    assert!(read_only(&log).contains("entries are lost"), "{}", read_only(&log));
    let policy = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    assert!(apply(&log, Change::Policy, &policy).is_err(), "no new policy");
    let error = next_override(&log).expect_err("the operator cannot go on either").to_string();
    assert!(error.contains("entries are lost"), "and hears why: {error}");
    // Not even with an anchor file at another place.
    let other = log.beside("other.anchor");
    let service = Service::open_with_anchor(log.path(), Some(&other)).expect("it opens");
    assert!(service.read_only().is_some_and(|why| why.contains("entries are lost")), "{service:?}");
    assert!(service.next_override().is_err(), "no override");
    drop(service);
    let (size, root) = (4, verify(log.path(), &[]).expect("a good log"));
    let json = format!(
        "{{\"type\":\"override\",\"version\":1,\"name\":\"{}\",\"origin\":\"log.example/tlog/1\",\
         \"size\":{size},\"root\":\"{}\"}}",
        common::LOG,
        hex::encode(root.root())
    );
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = sign_change(Change::Override, json.as_bytes(), &key).expect("a signature");
    let error = scitt_server::apply(
        log.path(),
        Some(&other),
        &WitnessAccess::default(),
        Change::Override,
        signed.statement(),
    );
    let error = error.expect_err("written by hand").to_string();
    assert!(error.contains("entries are lost"), "{error}");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4, "nothing is written");
}

/// SRV-704.
#[test]
fn a_line_that_a_crash_took_is_added() {
    let log = Log::new(Algorithm::MlDsa65);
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
        ("two lines are missing", lines[..2].concat(), "ends with a checkpoint of 3"),
        ("nothing is there", String::new(), "is empty"),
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
    assert!(next_override(&log).is_err(), "nothing is to be overridden");
    std::fs::write(log.anchor(), "").expect("an empty file");
    let json = next_override(&log).expect("an override");
    let policy = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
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
    let log = Log::new(Algorithm::MlDsa65);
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

/// Two copies of a directory name one anchor file, and one process has it.
#[test]
fn a_copied_directory_does_not_start_beside_the_log() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 0..2);
    let copied = Directory::new();
    copy(log.path(), copied.path());
    let own_anchor = log.beside("copy.anchor");
    std::fs::copy(log.anchor(), &own_anchor).expect("a copy");
    let service = Service::open(log.path()).expect("the log");
    for anchor in [None, Some(own_anchor.as_path())] {
        let error = Service::open_with_anchor(copied.path(), anchor).map(|_| ());
        let error = error.expect_err("the anchor file is in use").to_string();
        assert!(error.contains("another process"), "{error}");
    }
    service.register(&log.statement("urn:example:2")).expect("the log goes on");
    drop(service);
    for anchor in [None, Some(own_anchor.as_path())] {
        let late = Service::open_with_anchor(copied.path(), anchor).expect("it opens");
        assert!(late.read_only().is_some_and(|why| why.contains("entries are lost")), "later");
    }
}

/// The anchor file belongs on another disk, so it can be moved there.
#[test]
fn an_anchor_file_can_be_moved() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 0..2);
    let moved = log.beside("moved.anchor");
    std::fs::rename(log.anchor(), &moved).expect("another place");
    let service = Service::open_with_anchor(log.path(), Some(&moved)).expect("the log");
    assert_eq!(service.read_only(), None, "it goes on");
    service.register(&log.statement("urn:example:2")).expect("a registration");
}

/// Somebody else wrote to the file, cut it, or put another one in its place.
#[test]
fn a_change_of_the_anchor_file_stops_the_service() {
    type Harm = fn(&Path);
    let harms: [(&str, Harm); 4] = [
        ("a new line", |path| {
            let text = std::fs::read_to_string(path).expect("the file");
            let last = text.lines().last().expect("a line").to_owned();
            std::fs::write(path, text + &last + "\n").expect("a longer file");
        }),
        ("a cut", |path| std::fs::write(path, "").expect("an empty file")),
        ("another file", |path| {
            let copy = path.with_extension("copy");
            std::fs::copy(path, &copy).expect("a copy");
            std::fs::rename(copy, path).expect("its place");
        }),
        ("no file", |path| std::fs::remove_file(path).expect("it is gone")),
    ];
    for (what, harm) in harms {
        let log = Log::new(Algorithm::MlDsa65);
        let mut server = log.start();
        assert_eq!(server.post(&log.statement("urn:example:0")).status, 201, "{what}: before");
        harm(&log.anchor());
        let reply = server.post(&log.statement("urn:example:1"));
        assert_eq!((reply.status, reply.word().as_str()), (500, "storage"), "{what}");
        assert!(!server.child.wait().expect("an end").success(), "{what}: it ends");
        let size = verify(log.path(), &[]).expect("a good log").size();
        assert_eq!(size, 3, "{what}: found before anything is written");
    }
}

/// A disk without room for the line: receipts are given all the same.
#[test]
fn a_log_whose_anchor_file_cannot_grow_can_be_read() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 0..700);
    let whole = std::fs::read_to_string(log.anchor()).expect("the anchor file");
    let last = whole.trim_end().rfind('\n').expect("a line") + 1;
    std::fs::write(log.anchor(), &whole[..last]).expect("a line less");
    assert!(last > 40_960, "longer than the limit below");
    let mut command = std::process::Command::new("bash");
    // No file may grow over 40 KiB.
    let script = "trap '' XFSZ; ulimit -f 40; exec \"$0\" serve --data \"$1\" --plain-http --listen 127.0.0.1:0";
    command.args(["-c", script, env!("CARGO_BIN_EXE_scitt-server")]).arg(log.path());
    let server = Server::run(command).expect("it starts");
    let id = log.entry(2);
    assert_eq!(server.get(&format!("/entries/{id}")).status, 200, "a receipt");
    let reply = server.post(&log.statement("urn:example:700"));
    assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"), "a new statement");
    drop(server);
    assert_eq!(read_only(&log), "", "with room it goes on");
}

/// A file that an override puts aside is what shows a loss later.
#[test]
fn an_override_never_writes_over_an_older_anchor_file() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 0..3);
    let whole = std::fs::read_to_string(log.anchor()).expect("the anchor file");
    let short: String = whole.split_inclusive('\n').take(2).collect();
    std::fs::write(log.anchor(), &short).expect("a shorter file");
    let aside = log.beside("log.anchor.before-5");
    std::fs::write(&aside, "from an attempt before\n").expect("a file");
    let json = next_override(&log).expect("an override");
    assert_eq!(apply(&log, Change::Override, &json), Ok(5), "it goes on");
    let kept = std::fs::read_to_string(&aside).expect("the older file");
    assert_eq!(kept, "from an attempt before\n", "unchanged");
    let mut all = std::fs::read_dir(aside.parent().expect("a directory")).expect("a directory");
    let same = |file: std::io::Result<std::fs::DirEntry>| {
        std::fs::read_to_string(file.expect("a file").path()).is_ok_and(|text| text == short)
    };
    assert!(all.any(same), "the newer one is kept too");
}
