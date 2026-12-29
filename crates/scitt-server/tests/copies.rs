// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Copies of a log: `follow`, `search`, `export`, `verify --from`, `restore`.

mod common;

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Output;

use ciborium::Value;
use common::signed_again::{entries, sign_again};
use common::web::Web;
use common::{Directory, ISSUER, LOG, Log, Server, draft, program, sign};
use rusqlite::Connection;
use scitt::checkpoint::{KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt::statement::HashAlgorithm;
use scitt_server::{
    Change, ErrorKind, Followed, KeyChanges, PolicyChanges, PublicLog, Service, Watch,
    WitnessAccess, export, follow, make_key, next_keys, next_policy, read_private_key, restore,
    sign_change, verify, verify_public,
};

fn register(log: &Log, subjects: Range<u32>) {
    let service = Service::open(log.path()).expect("the log");
    assert_eq!(service.read_only(), None, "it takes statements");
    for number in subjects {
        service.register(&log.statement(&format!("urn:example:{number}"))).expect("registered");
    }
}

/// A log with so many entries, two of them its own.
fn filled(entries: u32) -> Log {
    let log = Log::new(Algorithm::MlDsa65);
    register(&log, 2..entries);
    log
}

fn copy_files(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for file in from.read_dir().expect("a directory") {
        let file = file.expect("a file");
        let to = to.join(file.file_name());
        if file.path().is_dir() {
            copy_files(&file.path(), &to);
        } else {
            std::fs::copy(file.path(), to).expect("a copy");
        }
    }
}

fn from(place: &Path) -> PublicLog {
    PublicLog::new(place.to_str().expect("a text"))
}

fn from_web(web: &Web) -> PublicLog {
    PublicLog::new(&web.url()).allow_http()
}

/// `follow` for nobody in particular.
fn follow_on(log: &PublicLog, copy: &Path) -> Result<Followed, scitt_server::Error> {
    follow(log, copy, &Watch::default(), |_| panic!("nothing is watched"))
}

fn newest(log: &Log) -> Vec<u8> {
    checkpoint(&log.database(), None).expect("a checkpoint")
}

fn checkpoint(database: &Path, size: Option<u64>) -> Option<Vec<u8>> {
    let db = Connection::open(database).expect("the database");
    let sql =
        "SELECT note FROM checkpoint WHERE ?1 IS NULL OR size = ?1 ORDER BY size DESC LIMIT 1";
    db.query_row(sql, [size], |row| row.get(0)).ok()
}

fn size_of(copy: &Path) -> u64 {
    let db = Connection::open(copy.join("copy.sqlite")).expect("the copy");
    db.query_row("SELECT max(size) FROM checkpoint", [], |row| row.get(0)).expect("a size")
}

/// Another log with the same keys and the same first entries, which has an
/// anchor file of its own.
fn second_version(log: &Log, name: &str) -> PathBuf {
    let data = log.beside(name);
    copy_files(log.path(), &data);
    let anchor = log.beside(&format!("{name}.anchor"));
    std::fs::copy(log.anchor(), &anchor).expect("a copy");
    let db = Connection::open(data.join("log.sqlite")).expect("the database");
    db.execute("UPDATE log SET anchor = ?1", [anchor.to_str()]).expect("another place");
    // The service would see that somebody else did this.
    db.execute("DELETE FROM state", []).expect("no record");
    data
}

/// The directory has only the other files.
fn lose_database(log: &Log) {
    std::fs::remove_file(log.database()).expect("the database is gone");
    for end in ["wal", "shm"] {
        std::fs::remove_file(log.path().join(format!("log.sqlite-{end}"))).ok();
    }
}

/// Returns the number of the new entry.
fn apply(log: &Log, change: Change, json: &str) -> u64 {
    let operator = read_private_key(&log.path().join("operator-key.pem")).expect("the key");
    let signed = sign_change(change, json.as_bytes(), &operator).expect("a signature");
    let access = WitnessAccess::default();
    let applied = scitt_server::apply(log.path(), None, &access, change, signed.statement());
    applied.expect("a change").entry()
}

/// From now on the log signs its checkpoints with Ed25519 too.
fn add_classical_key(log: &Log) -> u64 {
    let path = log.path().join("checkpoint-key-2.pem");
    make_key(&path, KeyType::Ed25519).expect("a key");
    let key = read_private_key(&path).expect("the key");
    let changes = KeyChanges::default().classical_checkpoint_key(key.public_key().clone());
    let keys = next_keys(log.path(), &changes).expect("the keys");
    apply(log, Change::Keys, keys.json())
}

fn flip(files: &Path, name: &str, at: usize) {
    let path = files.join("tlog/1").join(name);
    let mut bytes = std::fs::read(&path).expect("a file");
    bytes[at] ^= 1;
    std::fs::write(path, bytes).expect("a file");
}

fn register_in(data: &Path, log: &Log, subjects: Range<u32>) {
    let service = Service::open(data).expect("the log");
    for number in subjects {
        service.register(&log.statement(&format!("urn:other:{number}"))).expect("registered");
    }
}

fn run(arguments: &[&str], paths: &[(&str, &Path)]) -> Output {
    let mut command = program();
    command.args(arguments);
    for (option, path) in paths {
        command.arg(option).arg(path);
    }
    command.output().expect("it ends")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// SRV-720, SRV-725, SRV-736: from a service, a copy, an export, and a web server that has the
/// export.
#[test]
fn a_log_is_the_same_from_every_place() {
    let log = filled(300);
    let keys = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let keys = keys.expect("the keys");
    let server = log.start();
    let (copy, files) = (log.beside("copy"), log.beside("export"));
    let service = PublicLog::new(&format!("http://{}", server.address));
    let error = verify_public(&service, &[]).expect_err("plain HTTP was not named").to_string();
    assert!(error.contains("--allow-http-to-log "), "{error}");
    let service = service.allow_http();
    let done = follow_on(&service, &copy).expect("a copy");
    assert_eq!((done.before(), done.size(), done.reported()), (0, 300, 0));
    assert_eq!(export(log.path(), &files), Ok(300), "while the service runs");

    let expected = verify(log.path(), &[]).expect("a good log");
    let web = Web::new(&files);
    let known = [checkpoint(&log.database(), Some(150)).expect("a checkpoint"), newest(&log)];
    for (what, place) in [
        ("service", service),
        ("copy", from(&copy)),
        ("export", from(&files)),
        ("web server", from_web(&web)),
    ] {
        let place = place.checkpoint_keys(&keys).expect("the key");
        let found = verify_public(&place, &known).expect(what);
        assert_eq!((found.size(), found.root()), (300, expected.root()), "{what}");
        assert_eq!((found.name(), found.checkpoints()), (LOG, 1), "{what}");
    }

    // The files are the answers of the service.
    let mut count = 0;
    each_file(&files.join("tlog"), &mut |path| {
        let name = path.strip_prefix(&files).expect("a name").to_str().expect("a text");
        let file = std::fs::read(path).expect("a file");
        assert_eq!(server.get(&format!("/{name}")).body, file, "{name}");
        count += 1;
    });
    // The checkpoint, two bundles, two tiles of level 0, one of level 1, and two with entries.
    assert_eq!(count, 8, "all files");

    let again = log.beside("again");
    assert_eq!(export(&copy, &again), Ok(300), "the export of a copy");
    each_file(&files.join("tlog"), &mut |path| {
        let name = path.strip_prefix(&files).expect("a name");
        assert_eq!(std::fs::read(again.join(name)).ok(), std::fs::read(path).ok(), "{name:?}");
    });
}

fn each_file(directory: &Path, each: &mut impl FnMut(&Path)) {
    for file in directory.read_dir().expect("a directory") {
        let path = file.expect("a file").path();
        if path.is_dir() {
            each_file(&path, each);
        } else {
            each(&path);
        }
    }
}

/// Changes the entries of a bundle of an export.
fn edit(files: &Path, bundle: u32, change: impl FnOnce(&mut Vec<Value>)) {
    let path = files.join(format!("tlog/1/statements/{bundle}"));
    let bytes = std::fs::read(&path).expect("a bundle");
    let Ok(Value::Array(mut entries)) = ciborium::from_reader(bytes.as_slice()) else {
        panic!("a list")
    };
    change(&mut entries);
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Array(entries), &mut bytes).expect("CBOR");
    std::fs::write(path, bytes).expect("a bundle");
}

/// Changes something in an export.
type Edit = Box<dyn Fn(&Path)>;

fn part(entry: &mut Value, at: usize) -> &mut Value {
    &mut entry.as_array_mut().expect("a pair")[at]
}

/// SRV-220, SRV-725, SRV-726: one change in each kind of public data. `follow` and
/// `restore` read no tiles but those that show a fork.
#[test]
fn a_change_in_public_data_is_found() {
    let log = filled(300);
    let good = log.beside("export");
    export(log.path(), &good).expect("an export");
    let flip = |name: &'static str, at: usize| move |files: &Path| flip(files, name, at);
    let statement = |bundle, at: usize| -> Edit {
        Box::new(move |files| {
            edit(files, bundle, |entries| {
                let statement = part(&mut entries[at], 1).as_bytes_mut().expect("a statement");
                let middle = statement.len() / 2;
                statement[middle] ^= 1;
            });
        })
    };
    let time = |bundle, at: usize, time: u64| -> Edit {
        Box::new(move |files| {
            edit(files, bundle, |entries| *part(&mut entries[at], 0) = time.into());
        })
    };
    let cases: [(&str, Edit, &str); 13] = [
        ("the policy", statement(0, 0), "entry 0"),
        ("the keys", statement(0, 1), "entry 1"),
        ("a statement", statement(1, 20), "entry 276"),
        ("a time that goes back", time(1, 20, 1), "entry 276"),
        ("a time after the checkpoint", time(1, 43, 9_000_000_000), "entry 299"),
        (
            "two entries swapped",
            Box::new(|files| {
                edit(files, 1, |entries| {
                    // Their times stay in order.
                    let first = part(&mut entries[3], 1).clone();
                    let second = std::mem::replace(part(&mut entries[4], 1), first);
                    *part(&mut entries[3], 1) = second;
                });
            }),
            "root of the checkpoint|tile 1 of 0",
        ),
        (
            "an entry is gone",
            Box::new(|files| edit(files, 0, |entries| drop(entries.remove(9)))),
            "entry 255 is missing",
        ),
        (
            "a statement is gone",
            Box::new(|files| edit(files, 0, |entries| *part(&mut entries[9], 1) = Value::Null)),
            "entry 9",
        ),
        ("the checkpoint", Box::new(flip("checkpoint", 100)), "signature"),
        ("a tile", Box::new(flip("tile/0/000", 32)), "tile 0 of 0"),
        ("the last tile", Box::new(flip("tile/0/001.p/44", 32)), "tile 1 of 0"),
        ("a tile above", Box::new(flip("tile/1/000.p/1", 0)), "tile 0 of 1"),
        ("a tile with entries", Box::new(flip("tile/entries/000", 40)), "tile 0 of entries"),
    ];
    let says = |error: &scitt_server::Error, expected: &str| {
        expected.split('|').any(|expected| error.to_string().contains(expected))
    };
    for (at, (what, change, expected)) in cases.into_iter().enumerate() {
        let files = log.beside(&format!("export-{at}"));
        copy_files(&good, &files);
        change(&files);
        let web = Web::new(&files);
        for place in [from(&files), from_web(&web)] {
            let error = verify_public(&place, &[]).expect_err(what);
            assert_eq!(error.kind(), ErrorKind::Other, "{what}: {error}");
            assert!(says(&error, expected), "{what}: {error}");
        }
        if !expected.starts_with("tile") {
            let copy = log.beside(&format!("copy-{at}"));
            let error = follow_on(&from_web(&web), &copy).expect_err(what);
            assert!(says(&error, expected), "{what}, follow: {error}");
        }
    }
}

/// SRV-725: the policy before an entry decides, not the newest one.
#[test]
fn each_entry_is_judged_by_the_rules_before_it() {
    const OTHER: &str = "https://other.example";
    let other = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let log = Log::with(|setup| setup.issuer(OTHER, other.public_key().clone()));
    let post = |key: &SigningKey, issuer: &str| {
        let service = Service::open(log.path()).expect("the log");
        let statement = sign(key, draft(issuer, "urn:example:1").key(key.public_key()));
        service.register(&statement).expect("registered");
    };
    post(&other, OTHER);
    let policy = next_policy(log.path(), &PolicyChanges::default().without_issuer(OTHER));
    assert_eq!(apply(&log, Change::Policy, &policy.expect("a policy")), 3);
    assert_eq!(add_classical_key(&log), 4);
    post(&log.issuer, ISSUER);

    let (files, copy) = (log.beside("export"), log.beside("copy"));
    export(log.path(), &files).expect("an export");
    assert_eq!(verify_public(&from(&files), &[]).expect("a good log").size(), 6);
    follow_on(&from(&files), &copy).expect("a copy");
    lose_database(&log);
    restore(log.path(), &from(&copy), Some(LOG), None, &[]).expect("the log again");
    assert_eq!(verify(log.path(), &[]).expect("with all its rules").size(), 6);

    // The issuer comes after the policy that has it no more.
    edit(&files, 0, |entries| {
        entries.swap(2, 3);
        let time = part(&mut entries[4], 0).clone();
        for entry in &mut entries[2..] {
            *part(entry, 0) = time.clone();
        }
    });
    let error = verify_public(&from(&files), &[]).expect_err("not let in").to_string();
    assert!(error.contains("entry 3") && error.contains("issuer"), "{error}");
}

/// SRV-722: whoever answers in place of the log needs its key.
#[test]
fn another_log_is_found_only_with_the_key() {
    let (log, other) = (filled(3), filled(3));
    let keys = |log: &Log| log.path().join("checkpoint-public-keys.txt");
    let files = log.beside("export");
    export(other.path(), &files).expect("an export");
    let verify =
        |more: &[(&str, &Path)]| run(&["verify"], &[&[("--from", &*files)], more].concat());
    let output = verify(&[]);
    assert_eq!(output.status.code(), Some(0), "it agrees with itself");
    assert!(text(&output.stderr).contains("NO CHECKPOINT KEY"), "{output:?}");
    let output = verify(&[("--checkpoint-key", &keys(&other))]);
    assert_eq!((output.status.code(), text(&output.stderr)), (Some(0), String::new()));
    let output = verify(&[("--checkpoint-key", &keys(&log))]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // The answers of verify --checkpoint are those for a log in a directory.
    register(&other, 9..10);
    let kept = log.beside("kept");
    std::fs::write(&kept, newest(&other)).expect("a file");
    let output = verify(&[("--checkpoint", &kept)]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
}

/// SRV-728, SRV-729: only what is new is asked for.
#[test]
fn a_copy_grows_with_its_log() {
    let log = filled(300);
    let (copy, files) = (log.beside("copy"), log.beside("export"));
    export(log.path(), &files).expect("an export");
    let web = Web::new(&files);
    follow_on(&from_web(&web), &copy).expect("a copy");
    web.asked();
    let done = follow_on(&from_web(&web), &copy).expect("nothing new");
    assert_eq!((done.before(), done.size()), (300, 300));
    let checkpoint = ["tlog/1/checkpoint", "tlog/1/checkpoint/newest"];
    assert_eq!(web.asked(), checkpoint, "nothing else");

    register(&log, 300..520);
    export(log.path(), &files).expect("an export");
    let done = follow_on(&from_web(&web), &copy).expect("a longer copy");
    assert_eq!((done.before(), done.size()), (300, 520));
    let statements: Vec<_> =
        web.asked().into_iter().filter(|path| path.contains("statements")).collect();
    assert_eq!(statements, ["tlog/1/statements/1", "tlog/1/statements/2"]);
    assert_eq!(verify_public(&from(&copy), &[]).expect("a good copy").size(), 520);
}

/// SRV-721, SRV-737: a witness can sign after the log was copied.
#[test]
fn a_cosignature_that_comes_later_is_copied_too() {
    let log = filled(3);
    let (copy, files) = (log.beside("copy"), log.beside("export"));
    export(log.path(), &files).expect("an export");
    follow_on(&from(&files), &copy).expect("a copy");
    let mut note = newest(&log);
    // One of a witness that nobody here knows.
    note.extend("\u{2014} witness.example AAAAAAAAAAAAAAAA\n".as_bytes());
    let db = Connection::open(log.database()).expect("the database");
    db.execute("UPDATE checkpoint SET note = ?1 WHERE size = 3", [&note]).expect("a note");
    assert_eq!(export(log.path(), &files), Ok(3));
    assert_eq!(std::fs::read(files.join("tlog/1/checkpoint")).expect("a file"), note);
    follow_on(&from(&files), &copy).expect("nothing new");
    assert_eq!(checkpoint(&copy.join("copy.sqlite"), None), Some(note));
}

/// SRV-729: what no checkpoint covers is not shown, and goes if it is wrong.
#[test]
fn an_unfinished_copy_shows_what_is_finished() {
    let log = filled(270);
    let copy = log.beside("copy");
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    follow_on(&from(&files), &copy).expect("a copy");
    register(&log, 270..600);
    export(log.path(), &files).expect("an export");
    follow_on(&from(&files), &copy).expect("a copy");
    // As if the last run had ended before its checkpoint.
    let db = Connection::open(copy.join("copy.sqlite")).expect("the copy");
    db.execute("DELETE FROM checkpoint WHERE size = 600", []).expect("no checkpoint");
    assert_eq!(verify_public(&from(&copy), &[]).expect("a good copy").size(), 270);
    let out = log.beside("out");
    assert_eq!(export(&copy, &out), Ok(270), "and no more");
    let found = run(&["search", "--subject", "urn:example:599"], &[("--data", &copy)]);
    assert_eq!((found.status.code(), text(&found.stdout)), (Some(0), String::new()));

    // The next run asks for no entry again.
    let web = Web::new(&files);
    follow_on(&from_web(&web), &copy).expect("it goes on");
    let asked = web.asked();
    assert!(!asked.iter().any(|path| path.contains("statements")), "{asked:?}");
    assert_eq!(size_of(&copy), 600);
    db.execute("DELETE FROM checkpoint WHERE size = 600", []).expect("no checkpoint");

    // Something else was written past the checkpoint.
    db.execute("UPDATE tile SET hashes = zeroblob(length(hashes)) WHERE number = 2", [])
        .expect("another tile");
    follow_on(&from(&files), &copy).expect("it goes back to the checkpoint and on");
    assert_eq!(verify_public(&from(&copy), &[]).expect("a good copy").size(), 600);
    let tiles = |path: &Path| -> BTreeMap<(u8, u64), Vec<u8>> {
        let db = Connection::open(path).expect("a database");
        let mut query = db.prepare("SELECT level, number, hashes FROM tile").expect("a query");
        let row = |row: &rusqlite::Row<'_>| Ok(((row.get(0)?, row.get(1)?), row.get(2)?));
        query.query_map([], row).expect("tiles").collect::<Result<_, _>>().expect("tiles")
    };
    assert_eq!(tiles(&copy.join("copy.sqlite")), tiles(&log.database()), "the same tiles");
}

/// SRV-730, SRV-731: an older state is no fork, a wrong answer is none, and a
/// fork is kept for good.
#[test]
fn a_fork_is_told_from_an_older_state_and_from_a_wrong_answer() {
    // The size of the common part, of the copy, and of the other version.
    for (common, ours, theirs) in [(5, 9, 9), (5, 9, 7), (5, 9, 300), (260, 270, 530)] {
        let what = format!("{common} common, {ours} in the copy, {theirs} shown");
        let log = filled(common);
        let other = second_version(&log, "other");
        register(&log, common..ours);
        register_in(&other, &log, common..theirs);
        let (copy, good, forked) = (log.beside("copy"), log.beside("good"), log.beside("forked"));
        export(log.path(), &good).expect("an export");
        export(&other, &forked).expect("an export");
        follow_on(&from(&good), &copy).expect("a copy");

        if theirs > ours {
            // The tiles do not give the signed root: nobody signed that.
            let wrong = log.beside("wrong");
            copy_files(&forked, &wrong);
            flip(&wrong, &format!("tile/0/00{}.p/{}", theirs / 256, theirs % 256), 0);
            let error = follow_on(&from(&wrong), &copy).expect_err("a wrong tile");
            assert_eq!(error.kind(), ErrorKind::Other, "{what}: {error}");
        }

        let paths = [("--from", &*forked), ("--data", &*copy)];
        let output = run(&["follow"], &paths);
        assert_eq!(output.status.code(), Some(4), "{what}: {output:?}");
        assert!(text(&output.stderr).contains("FORK"), "{what}: {output:?}");
        assert_eq!(size_of(&copy), u64::from(ours), "{what}: the copy stays");
        let db = Connection::open(copy.join("copy.sqlite")).expect("the copy");
        let kept: (Vec<u8>, Vec<u8>) = db
            .query_row("SELECT first, second FROM fork", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("the evidence");
        let shown = checkpoint(&other.join("log.sqlite"), None).expect("a checkpoint");
        assert_eq!(kept, (newest(&log), shown), "{what}");
        let error = follow_on(&from(&good), &copy).expect_err("it does not go on");
        assert_eq!(error.kind(), ErrorKind::Fork, "{what}: {error}");
    }

    let log = filled(5);
    let (copy, old, new) = (log.beside("copy"), log.beside("old"), log.beside("new"));
    export(log.path(), &old).expect("an export");
    register(&log, 5..9);
    export(log.path(), &new).expect("an export");
    follow_on(&from(&new), &copy).expect("a copy");
    let output = run(&["follow"], &[("--from", &old), ("--data", &copy)]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    follow_on(&from(&new), &copy).expect("the older state changed nothing");
}

/// SRV-731: a wrong tile of a good log is no fork, also if it is one that only the
/// older tree needs.
#[test]
fn a_wrong_tile_below_the_copy_is_no_fork() {
    let log = filled(9);
    let (copy, files) = (log.beside("copy"), log.beside("export"));
    let old = Directory::new();
    copy_files(log.path(), old.path());
    export(log.path(), &files).expect("an export");
    follow_on(&from(&files), &copy).expect("a copy");
    register(&log, 9..300);
    export(log.path(), &files).expect("an export");
    std::fs::remove_dir_all(log.path()).expect("the log is gone");
    copy_files(old.path(), log.path());
    for at in [0, 8 * 32] {
        flip(&files, "tile/0/000", at);
        let error = follow_on(&from(&files), &copy).expect_err("a wrong tile");
        assert_eq!(error.kind(), ErrorKind::Other, "{at}: {error}");
        let error = restore(log.path(), &from(&files), None, None, &[]).expect_err("a wrong tile");
        assert_eq!(error.kind(), ErrorKind::Other, "{at}: {error}");
        flip(&files, "tile/0/000", at);
    }
    assert_eq!(follow_on(&from(&files), &copy).expect("a good log").size(), 300);
    assert_eq!(restore(log.path(), &from(&files), None, None, &[]).expect("a log").size(), 300);
}

/// SRV-743: a checkpoint that the next start refuses is not stored.
#[test]
fn a_checkpoint_without_all_signatures_of_the_log_is_not_restored() {
    let log = filled(3);
    assert_eq!(add_classical_key(&log), 3);
    let old = Directory::new();
    copy_files(log.path(), old.path());
    register(&log, 4..6);
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    std::fs::remove_dir_all(log.path()).expect("the log is gone");
    copy_files(old.path(), log.path());

    let path = files.join("tlog/1/checkpoint");
    let good = std::fs::read_to_string(&path).expect("the checkpoint");
    let classical = good.lines().filter(|line| line.starts_with('\u{2014}'));
    let classical = classical.min_by_key(|line| line.len()).expect("a line");
    let (name, _) = classical.rsplit_once(' ').expect("a name");
    for (what, note) in [
        ("without a line", good.replace(&format!("{classical}\n"), "")),
        ("with one more", format!("{good}{name} AAAAAAAAAAAAAAAA\n")),
    ] {
        std::fs::write(&path, note).expect("the checkpoint");
        let error = restore(log.path(), &from(&files), None, None, &[]).expect_err(what);
        assert_eq!(error.kind(), ErrorKind::Other, "{what}: {error}");
        assert_eq!(size_after(&log), 4, "{what}: nothing is changed");
        follow_on(&from(&files), &log.beside("copy")).expect_err(what);
        verify_public(&from(&files), &[]).expect_err(what);
    }
    std::fs::write(&path, &good).expect("the checkpoint");
    restore(log.path(), &from(&files), None, None, &[]).expect("the log again");
    register(&log, 6..7);
    assert_eq!(size_after(&log), 7);
}

/// SRV-737, SRV-720: the cosignatures count for the policy, and none is lost again.
#[test]
fn the_quorum_of_the_newest_checkpoint_is_checked() {
    let key = SigningKey::generate(KeyType::MlDsa44).expect("a key");
    let kind = SignatureType::MlDsa44Cosignature;
    let line = KeyLine::new("w.example", kind, key.public_key().clone()).expect("a key line");
    let policy = format!("witness w {line}\nquorum w\n");
    let log = Log::with(|setup| setup.witnesses(&policy));
    let (files, copy) = (log.beside("export"), log.beside("copy"));
    export(log.path(), &files).expect_err("no witness has signed yet");
    let old = newest(&log);
    let mut note = SignedCheckpoint::read(&old).expect("a checkpoint");
    let signature = key.sign(&note.checkpoint().to_be_signed(&line, 1_800_000_000));
    note.add_signature(&line, 1_800_000_000, &signature.expect("a signature")).expect("its own");
    let db = Connection::open(log.database()).expect("the database");
    let sql = "UPDATE checkpoint SET note = ?1";
    db.execute(sql, [note.to_string().as_bytes()]).expect("a change");
    let sql = "INSERT INTO cosigned (key, size) VALUES (?1, 2)";
    db.execute(sql, [line.to_string()]).expect("a row");
    assert_eq!(export(log.path(), &files), Ok(2));
    let shown = |place: &Path| {
        let output = run(&["verify"], &[("--from", place)]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        text(&output.stdout)
    };
    std::fs::write(files.join("tlog/1/checkpoint"), &old).expect("a file");
    let before = shown(&files);
    assert!(before.contains("NO QUORUM") && before.contains("newest checkpoint: "), "{before}");
    std::fs::write(files.join("tlog/1/checkpoint"), note.to_string()).expect("a file");
    follow_on(&from(&files), &copy).expect("a copy");
    let after = shown(&copy);
    assert!(!after.contains("NO QUORUM"), "{after}");
    assert!(after.contains("witness: w.example signed it at 1800000000"), "{after}");
    std::fs::write(files.join("tlog/1/checkpoint"), old).expect("a file");
    follow_on(&from(&files), &copy).expect("the same tree");
    assert_eq!(shown(&copy), after, "the copy keeps the signature");
    assert_eq!(export(&copy, &files), Ok(2));
    assert_eq!(shown(&files), after, "and the export gets it");
}

/// SRV-106, SRV-720: with the key of the log anything can be signed.
#[test]
fn an_entry_that_is_there_twice_is_found() {
    let log = filled(4);
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    let mut all = entries(&files);
    all.push(all[2].clone());
    let last = all.iter().map(|(time, _)| *time).max().expect("a time");
    all[4].0 = last;
    sign_again(&log, &files, &all, last);
    for found in [
        verify_public(&from(&files), &[]).map(|_| ()),
        follow_on(&from(&files), &log.beside("copy")).map(|_| ()),
    ] {
        let error = found.expect_err("twice").to_string();
        assert!(error.contains("entry 4: it has the identifier of entry 2"), "{error}");
    }
}

/// SRV-722: until somebody gives the key, each run says that nobody did.
#[test]
fn a_copy_says_that_nobody_gave_the_key() {
    let log = filled(3);
    let (files, copy) = (log.beside("export"), log.beside("copy"));
    export(log.path(), &files).expect("an export");
    let keys = log.path().join("checkpoint-public-keys.txt");
    let place = [("--from", &*files), ("--data", &*copy)];
    for (given, expected) in [(false, true), (false, true), (true, false), (false, false)] {
        let key: &[(&str, &Path)] = if given { &[("--checkpoint-key", &keys)] } else { &[] };
        let output = run(&["follow"], &[&place[..], key].concat());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(text(&output.stderr).contains("NO CHECKPOINT KEY"), expected, "{output:?}");
    }
}

/// SRV-732 to SRV-734.
#[test]
fn an_issuer_sees_what_is_logged_in_its_name() {
    const OTHER: &str = "https://other.example";
    let other = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let log = Log::with(|setup| setup.issuer(OTHER, other.public_key().clone()));
    let copy = log.beside("copy");
    let post = |server: &Server, issuer: &str, subject: &str| {
        let key = if issuer == OTHER { &other } else { &log.issuer };
        let statement = sign(key, draft(issuer, subject).key(key.public_key()));
        assert_eq!(server.post(&statement).status, 201, "{subject}");
    };
    let server = log.start();
    let address = format!("http://{}", server.address);
    let follow = |watch: &[&str]| {
        let follow = ["follow", "--allow-http-to-log", "--from", &address];
        let output = run(&[&follow, watch].concat(), &[("--data", &copy)]);
        (output.status.code(), text(&output.stdout), text(&output.stderr))
    };
    let subjects = |lines: &str| -> Vec<(u64, String)> {
        let read = |line: &str| {
            let line: serde_json::Value = serde_json::from_str(line).expect("a line of JSON");
            assert_eq!(line["entry"], log.entry(line["number"].as_u64().expect("a number")));
            assert!(line["time"].as_u64().is_some_and(|time| time > 1_700_000_000));
            let subject = line["subject"].as_str().expect("a subject").to_owned();
            (line["number"].as_u64().expect("a number"), subject)
        };
        lines.lines().map(read).collect()
    };
    post(&server, OTHER, "urn:first");
    let (status, lines, _) = follow(&[]);
    assert_eq!((status, lines.as_str()), (Some(0), ""), "nobody watches");

    let strange = "urn:a\u{202e}\u{2028}\u{1f600}é";
    post(&server, ISSUER, "urn:a");
    post(&server, OTHER, strange);
    post(&server, ISSUER, "urn:b:1");
    post(&server, ISSUER, "urn:b:2");
    let watch = ["--watch-issuer", OTHER, "--watch-subject", "urn:b*", "--watch-subject", "urn:c"];
    let (status, lines, errors) = follow(&watch);
    assert_eq!(status, Some(5), "{errors}");
    let expected = [(4, strange), (5, "urn:b:1"), (6, "urn:b:2")];
    let expected = expected.map(|(number, subject)| (number, subject.to_owned()));
    assert_eq!(subjects(&lines), expected);
    let is_plain = |c: char| c == '\n' || c.escape_debug().len() == 1 || c.is_ascii_graphic();
    assert!(lines.chars().all(is_plain), "{lines:?}");
    let (status, lines, _) = follow(&watch);
    assert_eq!((status, lines.as_str()), (Some(0), ""), "each once");

    // Its lines were not read: they come again.
    post(&server, OTHER, "urn:last");
    let mut command = program();
    command.args(["follow", "--allow-http-to-log", "--from", &address]).args(watch);
    command.arg("--data").arg(&copy);
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    assert_eq!(command.stdout(writer).status().expect("it ends").code(), Some(1));
    let (status, lines, _) = follow(&watch);
    assert_eq!((status, subjects(&lines)), (Some(5), vec![(7, "urn:last".to_owned())]));

    // The copy has it all without the service.
    drop(server);
    let id = log.entry(4);
    for (filter, numbers) in [
        (&["--issuer", OTHER][..], &[2, 4, 7][..]),
        (&["--subject", "urn:b:1"], &[5]),
        (&["--subject", "urn:b*"], &[5, 6]),
        (&["--subject", "urn:b*", "--issuer", OTHER], &[]),
        (&["--subject", "urn:b"], &[]),
        // In the order of the subjects.
        (&["--subject", "urn:*"], &[3, 4, 5, 6, 2, 7]),
        (&["--subject", "urn:*", "--issuer", OTHER], &[2, 4, 7]),
        (&["--subject", "*", "--issuer", OTHER], &[2, 4, 7]),
        (&["--entry", &id], &[4]),
        (&[], &[0, 1, 2, 3, 4, 5, 6, 7]),
    ] {
        let output = run(&[&["search"], filter].concat(), &[("--data", &copy)]);
        assert_eq!(output.status.code(), Some(0), "{filter:?}: {output:?}");
        let found: Vec<u64> =
            subjects(&text(&output.stdout)).into_iter().map(|(number, _)| number).collect();
        assert_eq!(found, numbers, "{filter:?}");
        assert!(text(&output.stderr).contains("searched 8 entries"), "{output:?}");
    }
}

/// SRV-734, SRV-741: a file is found by its digest, also in a copy of 0.3.0 once
/// `follow` has converted it.
#[test]
fn a_file_is_found_and_an_older_copy_is_converted_once() {
    let log = filled(6);
    let (files, copy) = (log.beside("export"), log.beside("copy"));
    export(log.path(), &files).expect("an export");
    follow_on(&from(&files), &copy).expect("a copy");
    // What `log.statement` says that it is about.
    let content = "urn:example:3";
    let (file, other) = (log.beside("file"), log.beside("other"));
    std::fs::write(&file, content).expect("a file");
    std::fs::write(&other, "something else").expect("a file");
    let digest = hex::encode(HashAlgorithm::Sha256.digest(content.as_bytes()));
    let search = |options: &[&str], paths: &[(&str, &Path)]| {
        let paths = [&[("--data", copy.as_path())], paths].concat();
        run(&[&["search"], options].concat(), &paths)
    };
    let numbers = |options: &[&str], paths: &[(&str, &Path)]| -> Vec<u64> {
        let output = search(options, paths);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let number = |line: &str| {
            let line: serde_json::Value = serde_json::from_str(line).expect("a line of JSON");
            line["number"].as_u64().expect("a number")
        };
        text(&output.stdout).lines().map(number).collect()
    };
    let by_file: [(&str, &Path); 1] = [("--file", &file)];
    let finds_it = || {
        assert_eq!(numbers(&[], &by_file), [3]);
        assert_eq!(numbers(&["--issuer", ISSUER], &by_file), [3]);
        assert_eq!(numbers(&["--subject", "urn:example:4"], &by_file), [0_u64; 0]);
        assert_eq!(numbers(&[], &[("--file", &other)]), [0_u64; 0]);
        for name in ["sha-256", "sha256"] {
            assert_eq!(numbers(&["--digest", &format!("{name}:{digest}")], &[]), [3]);
        }
    };
    finds_it();
    for wrong in [&digest, &format!("sha-512:{digest}"), &format!("sha-1:{digest}")] {
        assert_eq!(search(&["--digest", wrong], &[]).status.code(), Some(2), "{wrong}");
    }

    let database = || Connection::open(copy.join("copy.sqlite")).expect("the copy");
    let as_before = "DROP INDEX claim_digest; ALTER TABLE claim DROP COLUMN digest;
        PRAGMA user_version = 1;";
    database().execute_batch(as_before).expect("format 1");
    let output = search(&[], &by_file);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(text(&output.stderr).contains("run scitt-server follow once"), "{output:?}");
    // All else can be done without the digests.
    assert_eq!(numbers(&["--subject", content], &[]), [3]);
    verify_public(&from(&copy), &[]).expect("a good copy");

    let follow = || {
        let output = run(&["follow"], &[("--from", &files), ("--data", &copy)]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        text(&output.stderr)
    };
    register(&log, 6..8);
    export(log.path(), &files).expect("an export");
    let said = follow();
    assert!(said.contains("CONVERTED: the copy had format 1 and has 2 now"), "{said}");
    assert!(said.contains("0.3.0 cannot read it any more"), "{said}");
    let said = follow();
    assert!(!said.contains("CONVERTED"), "once: {said}");
    finds_it();
    std::fs::write(&other, "urn:example:7").expect("a file");
    assert_eq!(numbers(&[], &[("--file", &other)]), [7], "a new entry");
}

/// SRV-738.
#[test]
fn a_second_export_adds_what_is_new() {
    let log = filled(258);
    let files = log.beside("export");
    let time =
        |name: &str| files.join("tlog/1").join(name).metadata().and_then(|file| file.modified());
    export(log.path(), &files).expect("an export");
    let full = time("statements/0").expect("a file");
    register(&log, 258..262);
    let other = second_version(&log, "other");
    register(&log, 262..263);
    assert_eq!(export(log.path(), &files), Ok(263));
    assert_eq!(time("statements/0").ok(), Some(full), "a full bundle is not written again");
    assert_eq!(verify_public(&from(&files), &[]).expect("a good export").size(), 263);

    // Only one at a time.
    let lock = std::fs::File::create(files.join("lock")).expect("the lock");
    lock.try_lock().expect("nobody has it");
    let error = export(log.path(), &files).expect_err("another export runs").to_string();
    assert!(error.contains("another process"), "{error}");
    drop(lock);

    // One that was cut off has files of a larger size and the old checkpoint.
    let old = checkpoint(&log.database(), Some(258)).expect("a checkpoint");
    std::fs::write(files.join("tlog/1/checkpoint"), old).expect("a file");
    std::fs::write(files.join("tlog/1/statements/1.new"), "cut").expect("a file");
    assert_eq!(verify_public(&from(&files), &[]).expect("a good export").size(), 258);
    assert_eq!(export(log.path(), &files), Ok(263), "it goes on");
    assert_eq!(verify_public(&from(&files), &[]).expect("a good export").size(), 263);

    let before = std::fs::read(files.join("tlog/1/checkpoint")).expect("a file");
    register_in(&other, &log, 0..3);
    let error = export(&other, &files).expect_err("another version of the log");
    assert_eq!(error.kind(), ErrorKind::Fork, "{error}");
    let error = export(filled(3).path(), &files).expect_err("another log");
    assert_eq!(error.kind(), ErrorKind::Other, "{error}");
    let after = std::fs::read(files.join("tlog/1/checkpoint")).expect("a file");
    assert_eq!(before, after, "nothing is written");
    export(log.path(), log.path()).expect_err("a directory with other files");
}

/// SRV-706, SRV-739 to SRV-742.
#[test]
fn a_log_gets_its_lost_entries_back() {
    let log = filled(5);
    let old = Directory::new();
    copy_files(log.path(), old.path());
    let other = second_version(&log, "other");
    register(&log, 5..280);
    let (early, late) = (log.beside("early"), log.beside("late"));
    export(log.path(), &early).expect("an export");
    let at_early = log.beside("early.anchor");
    std::fs::copy(log.anchor(), &at_early).expect("a copy");
    register(&log, 280..290);
    follow_on(&from(log.beside("late").as_path()), &late).expect_err("there is no such place");
    std::fs::remove_dir_all(&late).ok();
    {
        let server = log.start();
        let address = format!("http://{}", server.address);
        follow_on(&PublicLog::new(&address).allow_http(), &late).expect("a copy");
    }
    let (whole, anchor) = (newest(&log), std::fs::read(log.anchor()).expect("the anchor file"));

    // The disk is lost, and an old backup comes back.
    let back = || {
        std::fs::remove_dir_all(log.path()).expect("the log is gone");
        copy_files(old.path(), log.path());
    };
    back();
    let read_only = || Service::open(log.path()).expect("the log opens").read_only();
    assert!(read_only().is_some_and(|why| why.contains("entries are lost")), "as always");

    // A fork of the log, which the operator's key signed.
    register_in(&other, &log, 0..300);
    let forked = log.beside("forked");
    export(&other, &forked).expect("an export");
    let error = restore(log.path(), &from(&forked), None, None, &[]).expect_err("a fork");
    assert_eq!(error.kind(), ErrorKind::Fork, "{error}");
    // Without the anchor file only a checkpoint that somebody kept shows it.
    let aside = log.beside("aside");
    std::fs::rename(log.anchor(), &aside).expect("the file is gone");
    let kept = [whole.clone()];
    let error = restore(log.path(), &from(&forked), None, None, &kept).expect_err("a fork");
    assert_eq!(error.kind(), ErrorKind::Fork, "{error}");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 5, "nothing is written");
    let error = restore(log.path(), &from(&early), None, None, &kept).expect_err("too few");
    assert_eq!(error.kind(), ErrorKind::EntriesLost, "{error}");
    std::fs::rename(&aside, log.anchor()).expect("the file is back");

    // The first source has not all of them, and the log says so.
    back();
    let output = run(&["restore"], &[("--data", log.path()), ("--from", &early)]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let shown = text(&output.stderr);
    assert!(shown.contains("280 entries") && shown.contains("290"), "{shown}");
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 280, "what came is kept");
    assert!(read_only().is_some_and(|why| why.contains("entries are lost")), "it does not go on");

    let output = run(&["restore"], &[("--data", log.path()), ("--from", &late)]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(text(&output.stdout).contains("the log can go on"), "{output:?}");
    assert_eq!(newest(&log), whole, "as it was signed");
    assert_eq!(std::fs::read(log.anchor()).expect("the anchor file"), anchor, "unchanged");
    let known: Vec<_> =
        [5, 280].iter().filter_map(|size| checkpoint(&log.database(), Some(*size))).collect();
    assert_eq!(verify(log.path(), &known).expect("the same log").size(), 290);
    let again = restore(log.path(), &from(&late), None, None, &kept).expect("nothing is missing");
    assert_eq!((again.before(), again.size(), again.is_known_to_anchor()), (290, 290, true));
    // The next start asks that file, which is not there.
    let elsewhere = log.beside("no.anchor");
    let again = restore(log.path(), &from(&late), None, Some(&elsewhere), &[]);
    assert!(!again.expect("nothing is missing").is_known_to_anchor(), "nothing knows it");
    register(&log, 290..291);
    assert_eq!(size_after(&log), 291, "it goes on");

    // Lines that a witness gave come in any order, and more than once.
    let lines = std::fs::read_to_string(log.anchor()).expect("the anchor file");
    let line = |size: &str| lines.lines().find(|line| line.starts_with(size)).expect("a line");
    let more = format!("{lines}{}\n{}\n", line("280 "), line("291 "));
    std::fs::write(log.anchor(), &more).expect("the anchor file");
    let again = restore(log.path(), &from(&late), None, None, &[]).expect("nothing is missing");
    assert!(again.is_known_to_anchor(), "{again:?}");
    let wrong = line("280 ").replacen("280", "279", 1);
    std::fs::write(log.anchor(), format!("{more}{wrong}\n")).expect("the anchor file");
    let error = restore(log.path(), &from(&late), None, None, &[]).expect_err("another root");
    assert_eq!(error.kind(), ErrorKind::Fork, "{error}");
}

/// SRV-741: an anchor file that came back from the same backup knows no more than
/// that backup.
#[test]
fn an_old_anchor_file_does_not_confirm_a_restored_log() {
    let log = filled(5);
    let (old, old_anchor) = (Directory::new(), log.beside("old.anchor"));
    copy_files(log.path(), old.path());
    std::fs::copy(log.anchor(), &old_anchor).expect("a copy");
    register(&log, 5..7);
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    // Nobody but a user knows of this one.
    register(&log, 7..8);
    std::fs::remove_dir_all(log.path()).expect("the log is gone");
    copy_files(old.path(), log.path());
    std::fs::copy(&old_anchor, log.anchor()).expect("a copy");
    let done = restore(log.path(), &from(&files), None, None, &[]).expect("restored");
    assert_eq!((done.before(), done.size(), done.is_known_to_anchor()), (5, 7, false));
    let service = Service::open(log.path()).expect("the log opens");
    assert!(service.read_only().is_some(), "somebody has to say that this is all");
    assert_eq!(std::fs::read(&old_anchor).ok(), std::fs::read(log.anchor()).ok(), "unchanged");
    let text = service.next_override().expect("an operator can");
    drop(service);
    let operator = read_private_key(&log.path().join("operator-key.pem")).expect("the key");
    let signed = sign_change(Change::Override, text.as_bytes(), &operator).expect("a signature");
    let access = WitnessAccess::default();
    scitt_server::apply(log.path(), None, &access, Change::Override, signed.statement())
        .expect("the operator says so");
    assert_eq!(size_after(&log), 8, "with the entry of the operator");
}

fn size_after(log: &Log) -> u64 {
    verify(log.path(), &[]).expect("a good log").size()
}

/// SRV-743, SRV-741: only the keys are left.
#[test]
fn a_log_is_made_again_from_a_copy() {
    let log = filled(300);
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    let whole = newest(&log);
    let gone = || lose_database(&log);
    let place = [("--data", log.path()), ("--from", files.as_path())];
    gone();
    // SQLite would add this one to the new database.
    let left = log.path().join("log.sqlite-wal");
    std::fs::write(&left, "entries").expect("a file");
    let output = run(&["restore", "--url", LOG], &place);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(text(&output.stderr).contains("log.sqlite-wal"), "{output:?}");
    std::fs::remove_file(left).expect("moved away");
    let output = run(&["restore"], &place);
    assert_eq!(output.status.code(), Some(1), "the address is needed: {output:?}");
    let output = run(&["restore", "--url", "https://other.example"], &place);
    assert_eq!(output.status.code(), Some(1), "that of the log: {output:?}");
    let output = run(&["restore", "--url", LOG], &place);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(newest(&log), whole, "the same checkpoint");
    assert!(!log.path().join("restore.sqlite").exists(), "nothing is left over");
    // As if the run had been killed before the file got its name.
    std::fs::rename(log.database(), log.path().join("restore.sqlite")).expect("the old name");
    let output = run(&["restore", "--url", LOG], &place);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(newest(&log), whole, "the same checkpoint");
    let output = run(&["restore", "--url", LOG], &place);
    assert_eq!(output.status.code(), Some(1), "there is a log now: {output:?}");
    register(&log, 300..301);
    assert_eq!(size_after(&log), 301, "the anchor file knows it");

    // Without the anchor file nobody knows whether it is the newest.
    gone();
    std::fs::remove_file(log.anchor()).expect("the anchor file is gone too");
    let output = run(&["restore", "--url", LOG], &place);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(text(&output.stderr).contains("NOT CONFIRMED"), "{output:?}");
    assert!(!log.anchor().exists(), "restore makes none");
    let service = Service::open(log.path()).expect("the log opens");
    assert!(service.read_only().is_some(), "and it does not go on by itself");
    drop(service);

    // The keys of another log.
    let other = filled(2);
    let database = other.database();
    std::fs::remove_file(&database).expect("the database is gone");
    let error = restore(other.path(), &from(&files), Some(LOG), None, &[]).expect_err("a key");
    assert!(error.to_string().contains("private key"), "{error}");
    assert!(!database.exists(), "no log");
}

/// SRV-723.
#[test]
fn a_service_that_answers_badly_is_no_log() {
    let log = filled(4);
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    let web = Web::new(&files);
    let keys = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let place = from_web(&web).checkpoint_keys(&keys.expect("the keys")).expect("the key");
    let busy = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n";
    web.instead(&[busy, "", "HTTP/1.1 503 -\r\nConnection: close\r\n\r\n"]);
    assert_eq!(verify_public(&place, &[]).expect("it asks again").size(), 4);

    // Whatever is written on the page of an error.
    let page = "a".repeat(100_000);
    let page = format!("HTTP/1.1 404 -\r\nContent-Length: 100000\r\n\r\n{page}");
    web.instead(&[&page]);
    assert_eq!(verify_public(&place, &[]).expect("the other checkpoint").size(), 4);

    let moved = "HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n";
    let endless = format!("HTTP/1.1 200 OK\r\n\r\n{}", "a".repeat(1 << 20));
    for (what, answer, expected) in [
        ("a redirect", moved, "302"),
        ("an answer without an end", &endless, "too long"),
        ("another status", "HTTP/1.1 500 -\r\nContent-Length: 0\r\n\r\n", "500"),
    ] {
        web.instead(&[answer]);
        let error = verify_public(&place, &[]).expect_err(what).to_string();
        assert!(error.contains(expected), "{what}: {error}");
    }
    for address in ["http://192.0.2.1", "http://log.example", "https://"] {
        let error = verify_public(&PublicLog::new(address).allow_http(), &[]).expect_err(address);
        assert_eq!(error.kind(), ErrorKind::Other, "{error}");
    }
}
