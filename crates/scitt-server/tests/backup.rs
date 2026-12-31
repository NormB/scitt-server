// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! `backup --keep` (SRV-713): what is deleted, and what never is.

mod common;

use std::fs::{DirBuilder, File, Permissions};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{Directory, Log, program};
use rusqlite::Connection;
use scitt::key::Algorithm;
use scitt_server::{Service, backup, verify};

/// The file that says who made a copy.
const MARK: &str = "made-by-backup-keep";

fn keep(log: &Log, to: &Path, copies: &str) -> (Option<i32>, String, String) {
    let mut command = program();
    command.args(["backup", "--data"]).arg(log.path()).arg("--out").arg(to);
    let output = command.args(["--keep", copies]).output();
    let Output { status, stdout, stderr } = output.expect("the command runs");
    let text = |bytes| String::from_utf8(bytes).expect("a text");
    (status.code(), text(stdout), text(stderr))
}

/// A directory for copies, for its owner only.
fn place_for(place: &Directory) -> PathBuf {
    let to = place.path().join("backups");
    DirBuilder::new().mode(0o700).create(&to).expect("a directory");
    to
}

/// A copy as `--keep` made it on that day of January 2020.
fn older(log: &Log, to: &Path, day: u32) -> PathBuf {
    let path = to.join(format!("log-2020010{day}-000000"));
    backup(log.path(), &path).expect("a copy");
    std::fs::write(path.join(MARK), "").expect("the mark");
    path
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
    let to = place_for(&place);
    for day in 1..=3 {
        older(&log, &to, day);
        register(&log, &format!("urn:example:{day}"));
    }
    // Two runs that were killed: when it copied, and when it deleted.
    for name in ["log-20200104-000000.new", "log-20191231-000000.new"] {
        std::fs::create_dir(to.join(name)).expect("a directory");
    }
    for (file, text) in [("log.sqlite", "a part"), (MARK, "")] {
        std::fs::write(to.join("log-20200104-000000.new").join(file), text).expect("a file");
    }

    let (status, shown, errors) = keep(&log, &to, "3");
    assert_eq!((status, errors.as_str()), (Some(0), ""), "{shown}");
    let there = names(&to);
    assert_eq!(there[..2], ["log-20200102-000000", "log-20200103-000000"], "{there:?}");
    assert_eq!(there.len(), 3, "{there:?}");
    assert!(shown.contains(&there[2]), "{shown}");
    let deleted: Vec<_> = shown.lines().filter_map(|line| line.strip_prefix("deleted ")).collect();
    assert_eq!(deleted, [to.join("log-20200101-000000").to_str().expect("a text")]);
    assert_eq!(verify(&to.join(&there[2]), &[]).expect("a good log").size(), 5);

    assert_eq!(keep(&log, &to.join(&there[2]), "1").0, Some(1), "a copy is not the place");
    assert_eq!(names(&to), there);
}

/// A clock that was wrong gives a name that is no help.
#[test]
fn the_oldest_copy_is_the_one_with_the_fewest_entries() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let to = place_for(&place);
    older(&log, &to, 9);
    register(&log, "urn:example:1");
    older(&log, &to, 1);
    older(&log, &to, 2);
    assert_eq!(keep(&log, &to, "3").0, Some(0));
    let there = names(&to);
    assert_eq!(there[..2], ["log-20200101-000000", "log-20200102-000000"]);
    // Two in one second would have one name.
    std::fs::rename(to.join(&there[2]), to.join("log-20200103-000000")).expect("a name");
    assert_eq!(keep(&log, &to, "1").0, Some(0));
    assert_eq!(names(&to).len(), 1);
}

#[test]
fn what_the_new_copy_does_not_have_is_never_deleted() {
    let (log, other) = (Log::new(Algorithm::MlDsa65), Log::new(Algorithm::MlDsa65));
    let place = Directory::new();
    let to = place_for(&place);
    let old = older(&log, &to, 1);
    older(&other, &to, 2);
    // Somebody went on with a copy, or put the keys there.
    let used = older(&log, &to, 3);
    std::fs::write(used.join("receipt-key.pem"), "a key").expect("a file");
    // Made by hand, with a name that fits.
    backup(log.path(), &to.join("log-20200107-000000")).expect("a copy");
    let unfinished = to.join("log-20200108-000000.new");
    std::fs::create_dir(&unfinished).expect("a directory");
    std::fs::write(unfinished.join("log.sqlite"), "mine").expect("a file");
    // Another name keeps a copy, also one that `--keep` made.
    std::fs::rename(older(&log, &to, 9), to.join("log-20200109")).expect("a name");
    std::fs::create_dir(to.join("mine.new")).expect("a directory");
    register(&log, "urn:example:1");
    older(&log, &to, 4);
    backup(log.path(), &to.join("before-the-update")).expect("a copy with a name of its own");
    std::fs::create_dir(to.join("log-20200105-000000")).expect("a directory");
    backup(log.path(), &place.path().join("elsewhere")).expect("a copy");
    symlink("../elsewhere", to.join("log-20200106-000000")).expect("a link");
    let before = names(&to);

    // The log comes back from the first copy: the entry after it is lost.
    std::fs::copy(old.join("log.sqlite"), log.database()).expect("the old state");
    let (status, _, errors) = keep(&log, &to, "1");
    assert_eq!(status, Some(0), "{errors}");
    let left = |day| errors.contains(&format!("log-2020010{day}-000000 was not made with"));
    assert!([2, 3, 4, 5, 7].into_iter().all(left) && !left(1) && !left(6), "{errors}");
    assert!(errors.contains("log-20200108-000000.new was not made with"), "{errors}");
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
    let to = place_for(&place);
    older(&log, &to, 1);
    let db = Connection::open(log.database()).expect("the database");
    db.execute("UPDATE entry SET statement = x'00' WHERE number = 2", []).expect("damage");
    drop(db);
    let (status, shown, errors) = keep(&log, &to, "1");
    assert_eq!((status, shown.as_str()), (Some(1), ""), "{errors}");
    assert_eq!(names(&to), ["log-20200101-000000"]);
}

#[test]
fn a_file_that_cannot_be_deleted_is_named() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let to = place_for(&place);
    let unfinished = to.join("log-20200101-000000.new");
    let stays = unfinished.join("log.sqlite-shm");
    std::fs::create_dir_all(&stays).expect("a directory");
    std::fs::write(unfinished.join(MARK), "").expect("the mark");
    let (status, shown, errors) = keep(&log, &to, "1");
    assert_eq!((status, shown.as_str()), (Some(1), ""), "{errors}");
    assert!(errors.contains(stays.to_str().expect("a text")), "{errors}");
    assert_eq!(names(&to), ["log-20200101-000000.new"]);
}

#[test]
fn a_directory_that_others_write_to_or_that_is_in_use_is_refused() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let to = place_for(&place);
    older(&log, &to, 1);
    for mode in [0o770, 0o702] {
        std::fs::set_permissions(&to, Permissions::from_mode(mode)).expect("a mode");
        let (status, _, errors) = keep(&log, &to, "1");
        assert_eq!(status, Some(1), "{errors}");
        assert!(errors.contains("others can write in this directory"), "{errors}");
    }
    std::fs::set_permissions(&to, Permissions::from_mode(0o700)).expect("a mode");
    let lock = File::create(to.join("lock")).expect("a file");
    lock.lock().expect("the lock");
    let (status, _, errors) = keep(&log, &to, "1");
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("another backup is at work"), "{errors}");
    assert_eq!(names(&to), ["log-20200101-000000"]);
    drop(lock);
    // What a run makes has the mark: the next one can delete it.
    assert_eq!(keep(&log, &to, "1").0, Some(0));
    let [made] = &names(&to)[..] else { panic!("one copy") };
    assert!(to.join(made).join(MARK).exists(), "{made}");
}
