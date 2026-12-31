// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! `backup --keep` (SRV-713): what is deleted, and what never is.

mod common;

use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Output;

use common::{Directory, Log, program};
use rusqlite::Connection;
use scitt::key::Algorithm;
use scitt_server::{Service, backup, verify};

fn keep(log: &Log, to: &Path, copies: &str) -> (Option<i32>, String, String) {
    let mut command = program();
    command.args(["backup", "--data"]).arg(log.path()).arg("--out").arg(to);
    let output = command.args(["--keep", copies]).output();
    let Output { status, stdout, stderr } = output.expect("the command runs");
    let text = |bytes| String::from_utf8(bytes).expect("a text");
    (status.code(), text(stdout), text(stderr))
}

fn names(directory: &Path) -> Vec<String> {
    let files = directory.read_dir().expect("a directory");
    let name = |file: std::io::Result<std::fs::DirEntry>| file.expect("a file").file_name();
    let mut names: Vec<_> = files.map(|file| name(file).into_string().expect("a text")).collect();
    names.retain(|name| name != "lock");
    names.sort_unstable();
    names
}

fn register(log: &Log, subject: &str) {
    let service = Service::open(log.path()).expect("the log");
    service.register(&log.statement(subject)).expect("registered");
}

#[test]
fn the_oldest_copies_go_and_the_new_one_is_whole() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let to = place.path().join("backups");
    std::fs::create_dir(&to).expect("a directory");
    for day in 1..=3 {
        backup(log.path(), &to.join(format!("log-2020010{day}-000000"))).expect("a copy");
        register(&log, &format!("urn:example:{day}"));
    }
    // Two runs that were killed: when it copied, and when it deleted.
    for name in ["log-20200104-000000.new", "log-20191231-000000.new"] {
        std::fs::create_dir(to.join(name)).expect("a directory");
    }
    std::fs::write(to.join("log-20200104-000000.new/log.sqlite"), "a part").expect("a file");

    let (status, shown, errors) = keep(&log, &to, "3");
    assert_eq!((status, errors.as_str()), (Some(0), ""), "{shown}");
    let there = names(&to);
    assert_eq!(there[..2], ["log-20200102-000000", "log-20200103-000000"], "{there:?}");
    assert_eq!(there.len(), 3, "{there:?}");
    assert!(shown.contains(&there[2]) && shown.contains("deleted "), "{shown}");
    assert_eq!(verify(&to.join(&there[2]), &[]).expect("a good log").size(), 5);

    assert_eq!(keep(&log, &to.join(&there[2]), "1").0, Some(1), "a copy is not the place");
    assert_eq!(names(&to), there);
}

#[test]
fn what_the_new_copy_does_not_have_is_never_deleted() {
    let (log, other) = (Log::new(Algorithm::MlDsa65), Log::new(Algorithm::MlDsa65));
    let place = Directory::new();
    let to = place.path().join("backups");
    std::fs::create_dir(&to).expect("a directory");
    let old = to.join("log-20200101-000000");
    backup(log.path(), &old).expect("a copy");
    backup(other.path(), &to.join("log-20200102-000000")).expect("a copy of another log");
    // Somebody went on with a copy, or put the keys there.
    let used = to.join("log-20200103-000000");
    backup(log.path(), &used).expect("a copy");
    std::fs::write(used.join("receipt-key.pem"), "a key").expect("a file");
    register(&log, "urn:example:1");
    backup(log.path(), &to.join("log-20200104-000000")).expect("the newest copy");
    backup(log.path(), &to.join("before-the-update")).expect("a copy with a name of its own");
    std::fs::create_dir(to.join("log-20200105-000000")).expect("a directory");
    backup(log.path(), &place.path().join("elsewhere")).expect("a copy");
    symlink("../elsewhere", to.join("log-20200106-000000")).expect("a link");
    let before = names(&to);

    // The log comes back from the first copy: the entry after it is lost.
    std::fs::copy(old.join("log.sqlite"), log.database()).expect("the old state");
    let (status, _, errors) = keep(&log, &to, "1");
    assert_eq!(status, Some(0), "{errors}");
    let left = |day| errors.contains(&format!("log-2020010{day}-000000 has other files too"));
    assert!([2, 3, 4, 5].into_iter().all(left) && !left(1) && !left(6), "{errors}");
    let mut expected = before;
    expected.retain(|name| name != "log-20200101-000000");
    let mut there = names(&to);
    let made = there.iter().position(|name| !expected.contains(name)).expect("the new copy");
    there.remove(made);
    assert_eq!(there, expected);
    assert!(place.path().join("elsewhere/log.sqlite").exists());
}

#[test]
fn nothing_is_deleted_for_a_copy_that_is_no_good_log() {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, "urn:example:1");
    let place = Directory::new();
    let to = place.path().join("backups");
    std::fs::create_dir(&to).expect("a directory");
    backup(log.path(), &to.join("log-20200101-000000")).expect("a copy");
    let db = Connection::open(log.database()).expect("the database");
    db.execute("UPDATE entry SET statement = x'00' WHERE number = 2", []).expect("damage");
    drop(db);
    let (status, shown, errors) = keep(&log, &to, "1");
    assert_eq!((status, shown.as_str()), (Some(1), ""), "{errors}");
    assert_eq!(names(&to), ["log-20200101-000000"]);
}
