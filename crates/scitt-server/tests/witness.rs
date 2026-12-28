// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The program as a witness (section 21 of docs/spec.md). What needs a clock of
//! the test's own is in src/witness/tests.rs, with the vectors.

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use common::witness::{NAME, Pages, TestLog, TestWitness, answer, ask, last, metric, wait_until};
use common::{Directory, Log, Server, certificate, forged_certificate, mode, program};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use scitt::checkpoint::{KeyLine, SignedCheckpoint, add_checkpoint_request};
use scitt::key::{Algorithm, KeyType};
use scitt::tree;

const ORIGIN: &str = "log.example/1";

fn status(server: &Server, request: &str) -> u16 {
    ask(server.address, request).expect("an answer").status
}

fn not_signing(server: &Server, reason: &str) -> bool {
    let name = format!("scitt_witness_not_signing{{log=\"{ORIGIN}\",reason=\"{reason}\"}}");
    metric(server, &name) > 0.0
}

/// WIT-105: of two requests at once that extend the same state differently, one
/// is signed.
#[test]
fn of_two_requests_at_once_one_is_signed() {
    let mut log = TestLog::new(ORIGIN, 100);
    let witness = TestWitness::knowing(&[&log]);
    let server = witness.start();
    let address = server.address;
    let mut size = 0;
    for round in 0..40 {
        let versions = [log.clone(), log.other_from(usize::try_from(size).expect("a size"))];
        // The same new size in both, which is a fork, and another one.
        let sizes = [size + 1, size + 1 + round % 2];
        let barrier = Arc::new(Barrier::new(2));
        let threads = [0, 1].map(|n| {
            let request = versions[n].request(size, sizes[n]);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                ask(address, &request).expect("an answer")
            })
        });
        let replies = threads.map(|thread| thread.join().expect("no panic"));
        let signed = usize::from(replies[1].status == 200);
        let (yes, no) = (&replies[signed], &replies[1 - signed]);
        assert_eq!((yes.status, no.status), (200, 409), "round {round}, from {size}");
        size = sizes[signed];
        assert_eq!(no.body, format!("{size}\n").as_bytes(), "round {round}: the new size");
        log = versions[signed].clone();
        log.check_answer(size, &yes.body, &witness.keys);
        let (shown, _) = log.check_served(&last(address, &log).body, &witness.keys);
        assert_eq!(shown, size, "round {round}: the state is that of the answer");
    }
}

/// Ends the threads of a test, also if it fails.
struct End<'a>(&'a AtomicBool);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// WIT-109: anybody can send the public checkpoints of a log again. The log has
/// its answer all the same, whether it grows or not.
#[test]
fn a_log_has_its_answer_while_an_outsider_sends_old_requests() {
    let log = TestLog::new(ORIGIN, 40);
    let witness = TestWitness::knowing(&[&log]);
    let server = witness.start();
    let address = server.address;
    let first = log.request(0, 5);
    assert_eq!(status(&server, &first), 200, "the first checkpoint");
    let public = Mutex::new(vec![first.clone(), log.request(5, 5)]);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let known = public.lock().expect("a list").clone();
                    for request in known.iter().rev().take(3) {
                        let _ = ask(address, request);
                    }
                }
            });
        }
        let _end = End(&done);
        // The answer was lost, and the log has no new entry.
        let start = Instant::now();
        let mut last_time = 0;
        for _ in 0..50 {
            let reply = ask(address, &first).expect("an answer");
            assert_eq!((reply.status, reply.body.as_slice()), (409, &b"5\n"[..]), "the size");
            let reply = ask(address, &log.request(5, 5)).expect("an answer");
            assert_eq!(reply.status, 200, "an idle log");
            let time = log.check_answer(5, &reply.body, &witness.keys);
            assert!(time >= last_time, "the time does not go back");
            last_time = time;
        }
        // Each second has one signature at most, whoever asks.
        let signed = metric(&server, &format!("scitt_witness_signed_total{{log=\"{ORIGIN}\"}}"));
        let seconds = start.elapsed().as_secs_f64();
        assert!(signed <= seconds + 3.0, "{signed} signatures in {seconds} seconds");
        for size in 5..40 {
            let request = log.request(size, size + 1);
            let reply = ask(address, &request).expect("an answer");
            assert_eq!(reply.status, 200, "from {size}");
            log.check_answer(size + 1, &reply.body, &witness.keys);
            let again = log.request(size + 1, size + 1);
            public.lock().expect("a list").extend([request, again]);
        }
    });
}

/// A witness whose state is an older copy, and the checkpoint that shows it.
fn older_copy(log: &TestLog, case: &str) -> (TestWitness, SignedCheckpoint) {
    let witness = TestWitness::knowing(&[log]);
    let copy = witness.beside("copy");
    let other = log.other_from(0);
    let (before, after, then) = match case {
        "a larger size" => (Some(log.request(0, 5)), log.request(5, 8), None),
        "no state" => (None, log.request(0, 5), None),
        "a later time" => (Some(log.request(0, 5)), log.request(5, 5), None),
        // Both signed five entries, one after the other.
        "another root" => (None, log.request(0, 5), Some(other.request(0, 5))),
        _ => panic!("{case}"),
    };
    if let Some(before) = before {
        assert_eq!(status(&witness.start(), &before), 200, "{case}: before the copy");
    }
    witness.copy_to(&copy);
    std::thread::sleep(Duration::from_millis(1100));
    let server = witness.start();
    assert_eq!(status(&server, &after), 200, "{case}: after the copy");
    let shown = last(server.address, log);
    drop(server);
    witness.restore(&copy);
    if let Some(then) = then {
        assert_eq!(status(&witness.start(), &then), 200, "{case}: the second version");
    }
    (witness, SignedCheckpoint::read(&shown.body).expect("a checkpoint"))
}

/// WIT-107.
#[test]
fn an_older_copy_of_the_state_signs_no_more() {
    let log = TestLog::new(ORIGIN, 20);
    for (case, version, older, path) in [
        ("a larger size", log.clone(), 5, "/checkpoint"),
        ("a larger size", log.clone(), 5, "/checkpoint/newest"),
        ("no state", log.clone(), 0, "/checkpoint"),
        ("a later time", log.clone(), 5, "/checkpoint"),
        ("another root", log.other_from(0), 5, "/checkpoint"),
    ] {
        let (witness, newer) = older_copy(&log, case);
        let pages = Pages::new();
        pages.show("/checkpoint", 200, &log.note(4));
        pages.show(path, 200, &newer);
        witness.write_logs(&[(&log, Some(&pages.url()))]);
        let server = witness.start();
        wait_until("the log is asked", || not_signing(&server, "old-copy"));
        assert!(!not_signing(&server, "no-answer"), "{case}: it has answered");
        let reply = ask(server.address, &version.request(older, 10)).expect("an answer");
        assert_eq!(reply.status, 503, "{case}: {}", reply.head);
        drop(server);
        assert!(witness.errors().contains("OLD COPY: "), "{case}: {}", witness.errors());

        // For good: also if the log hides the checkpoint, or is not asked.
        pages.show(path, 200, &log.note(4));
        for url in [Some(pages.url()), None] {
            witness.write_logs(&[(&log, url.as_deref())]);
            let server = witness.start();
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(status(&server, &version.request(older, 10)), 503, "{case}: later");
            drop(server);
            assert!(witness.errors().contains("OLD COPY: "), "{case}: at each start");
        }
        let evidence = witness.evidence();
        assert!(evidence.contains("OLD COPY: "), "{case}: {evidence}");
        assert!(evidence.contains(&newer.to_string()), "{case}: {evidence}");
    }
}

/// WIT-107: before the log has shown what it has, nothing is signed for it. The
/// other logs do not wait.
#[test]
fn nothing_is_signed_for_a_log_that_does_not_answer() {
    let log = TestLog::new(ORIGIN, 20);
    let other = TestLog::new("log.example/2", 20);
    let witness = TestWitness::new();
    let pages = Pages::new();
    pages.show("/checkpoint", 500, "");
    let url = pages.url();
    witness.write_logs(&[(&log, Some(&url)), (&other, None)]);
    let server = witness.start();
    wait_until("it is reported", || witness.errors().contains("NO ANSWER: log.example/1"));
    let reply = ask(server.address, &log.request(0, 5)).expect("an answer");
    assert_eq!((reply.status, last(server.address, &log).status), (503, 404), "{}", reply.head);
    assert_eq!(status(&server, &other.request(0, 5)), 200, "another log");
    // The checks before the last one have their answers.
    assert_eq!(status(&server, &log.request(3, 5)), 409, "the size");

    // Whoever follows the redirect finds a good checkpoint. The reason tells
    // whether a text that is too long was read to its end.
    pages.show("/elsewhere", 200, &log.note(3));
    for (what, status_of_page, page, reason) in [
        ("no checkpoint", 200, "<html></html>".to_owned(), "what it serves cannot be used"),
        ("a redirect", 302, format!("{url}/elsewhere"), "/checkpoint: the status is 302"),
        ("that of another log", 200, other.note(3).to_string(), "what it serves cannot be used"),
        ("too long", 200, "a".repeat(300_000), "/checkpoint: length limit exceeded"),
    ] {
        let before = witness.errors().len();
        pages.show("/checkpoint", status_of_page, &page);
        wait_until(what, || witness.errors()[before..].contains("NO ANSWER: "));
        let errors = witness.errors();
        assert!(errors[before..].contains(reason), "{what}: {}", &errors[before..]);
        assert_eq!(status(&server, &log.request(0, 5)), 503, "{what}");
    }
    pages.show("/checkpoint", 200, &log.note(3));
    pages.show("/checkpoint/newest", 500, "");
    drop(server);

    let server = witness.start();
    wait_until("the second address", || witness.errors().contains("/checkpoint/newest: "));
    assert_eq!(status(&server, &log.request(0, 5)), 503, "one address is not enough");
    pages.show("/checkpoint/newest", 403, "");
    wait_until("the log has answered", || !not_signing(&server, "no-answer"));
    assert_eq!(status(&server, &log.request(0, 5)), 200, "it is signed now");
    let signed = last(server.address, &log).body;
    drop(server);
    assert!(!witness.errors().contains("NOT SHOWN: "), "nothing was signed before");

    // A log that shows its checkpoint without the signature of the witness.
    for (page, warnings) in
        [(log.note(5), 1), (SignedCheckpoint::read(&signed).expect("a checkpoint"), 0)]
    {
        pages.show("/checkpoint", 200, &page);
        let server = witness.start();
        wait_until("the log has answered", || !not_signing(&server, "no-answer"));
        assert_eq!(status(&server, &log.request(5, 5)), 200, "it is an answer");
        drop(server);
        let errors = witness.errors();
        assert_eq!(errors.matches("NOT SHOWN: log.example/1 ").count(), warnings, "{errors}");
    }

    // A log that the witness signed for must have something to show.
    pages.show("/checkpoint", 404, "");
    let server = witness.start();
    wait_until("it is reported", || witness.errors().contains("it shows no checkpoint"));
    assert_eq!(status(&server, &log.request(5, 8)), 503, "a wrong URL looks like this");
    drop(server);

    let new = TestWitness::new();
    new.write_logs(&[(&log, Some(&url))]);
    let server = new.start();
    wait_until("the log has answered", || !not_signing(&server, "no-answer"));
    assert_eq!(status(&server, &log.request(0, 5)), 200, "a new log can wait for this witness");
}

/// A state that cannot be read is not that of a log never seen: the start is
/// refused, and the state is there afterwards.
#[test]
fn a_damaged_state_stops_the_start() {
    let log = TestLog::new(ORIGIN, 20);
    let witness = TestWitness::knowing(&[&log]);
    assert_eq!(status(&witness.start(), &log.request(0, 5)), 200, "a state");
    let database = witness.data().join("witness.sqlite");
    let sql = |sql: &str| {
        let db = rusqlite::Connection::open(&database).expect("the database");
        db.execute_batch(sql).expect("a change");
    };
    // Everything in one file, which a test can then damage.
    sql("PRAGMA journal_mode = DELETE");
    let copy = witness.beside("copy");
    witness.copy_to(&copy);
    let overwrite = |from: usize| {
        let mut bytes = std::fs::read(&database).expect("the database");
        bytes[from..].fill(0xff);
        std::fs::write(&database, bytes).expect("a damaged file");
    };
    // The table is empty, and all that tells it is the rest of the file.
    let hide = || {
        let db = rusqlite::Connection::open(&database).expect("the database");
        let sql = "SELECT rootpage FROM sqlite_schema WHERE name = 'state'";
        let page: usize = db.query_row(sql, [], |row| row.get(0)).expect("a page");
        drop(db);
        let mut bytes = std::fs::read(&database).expect("the database");
        let page = &mut bytes[(page - 1) * 4096..][..4096];
        page.fill(0);
        // A leaf of a table without a cell: the content starts at the end.
        page[0] = 0x0d;
        page[5] = 0x10;
        std::fs::write(&database, bytes).expect("a damaged file");
        let db = rusqlite::Connection::open(&database).expect("the database");
        let count = db.query_row("SELECT count(note) FROM state", [], |row| row.get::<_, i64>(0));
        assert_eq!(count, Ok(0), "the row is hidden");
    };
    let signature = "UPDATE state SET note = replace(note, 'w.example ', 'v.example ')";
    let damages: [(&str, &dyn Fn(), &str); 9] = [
        ("no file", &|| std::fs::remove_file(&database).expect("no file"), "No such file"),
        (
            "an empty file",
            &|| std::fs::write(&database, "").expect("a file"),
            "the file is not the state of a witness",
        ),
        (
            "a directory",
            &|| {
                std::fs::remove_file(&database).expect("no file");
                std::fs::create_dir(&database).expect("a directory");
            },
            "it is not a file",
        ),
        (
            "a file that nobody can read",
            &|| mode(&database, 0),
            "with the mode 0000, and this runs",
        ),
        ("all pages but the first", &|| overwrite(4096), "the database is damaged: "),
        ("a hidden row", &hide, "the database is damaged: "),
        ("no table", &|| sql("DROP TABLE state"), "no such table: state"),
        (
            "no signature of the witness",
            &|| sql(signature),
            "signed for log.example/1 does not fit",
        ),
        (
            "no checkpoint",
            &|| sql("UPDATE state SET note = ''"),
            "signed for log.example/1 does not fit",
        ),
    ];
    for (what, damage, expected) in damages {
        damage();
        if what == "a file that nobody can read" && std::fs::File::open(&database).is_ok() {
            // Root can.
            mode(&database, 0o600);
            continue;
        }
        let refusal = witness.refusal(what);
        assert!(refusal.contains(expected), "{what}: {refusal}");
        std::fs::remove_dir_all(witness.data()).expect("the directory");
        witness_copy(&copy, &witness.data());
        let server = witness.start();
        let reply = ask(server.address, &log.request(0, 5)).expect("an answer");
        assert_eq!((reply.status, reply.body.as_slice()), (409, &b"5\n"[..]), "after {what}");
    }
}

fn witness_copy(from: &Path, to: &Path) {
    std::fs::create_dir(to).expect("a directory");
    for file in from.read_dir().expect("a directory") {
        let file = file.expect("a file");
        std::fs::copy(file.path(), to.join(file.file_name())).expect("a copy");
    }
}

/// WIT-102: another log must not go on under the name of the first, and a log
/// that is away for a while keeps its state.
#[test]
fn a_state_belongs_to_the_keys_of_its_log() {
    let log = TestLog::new(ORIGIN, 20);
    let other = TestLog::new("log.example/2", 20);
    let witness = TestWitness::knowing(&[&log, &other]);
    assert_eq!(status(&witness.start(), &log.request(0, 5)), 200, "a state");

    witness.write_logs(&[(&TestLog::new(ORIGIN, 1), None)]);
    let refusal = witness.refusal("another log with the same name");
    assert!(refusal.contains("does not fit") && refusal.contains(ORIGIN), "{refusal}");

    witness.write_logs(&[(&other, None)]);
    let server = witness.start();
    assert_eq!(status(&server, &log.request(5, 8)), 404, "it is not known now");
    let shown = last(server.address, &log);
    log.check_served(&shown.body, &witness.keys);
    drop(server);
    assert!(witness.errors().contains("NOT IN THE FILE: "), "{}", witness.errors());

    witness.write_logs(&[(&log, None), (&other, None)]);
    let server = witness.start();
    assert_eq!(status(&server, &log.request(0, 8)), 409, "the state is still there");
    assert_eq!(status(&server, &log.request(5, 8)), 200, "and goes on");
}

/// WIT-102, WIT-103, WIT-110, SRV-410.
#[test]
fn a_wrong_start_is_refused() {
    let log = TestLog::new(ORIGIN, 1);
    let witness = TestWitness::knowing(&[&log]);
    let server = witness.start();
    assert!(witness.refusal("two at once").contains("another process"), "two at once");
    drop(server);
    let own = &witness.keys[0];
    let (_, own_key) = own
        .to_string()
        .split_once('+')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .expect("a key line");
    let raw = own.key().clone();
    let same_key = KeyLine::new(ORIGIN, own.signature_type(), raw).expect("a key line");
    let same_name = TestLog::new(NAME, 1).line;
    let line = &log.line;
    let lines = |count: usize| -> String {
        let key = |number| TestLog::new(&format!("log.example/{number}"), 0).line;
        (0..count).map(|number| ["log ", &key(number).to_string(), "\n"].concat()).collect()
    };
    // With a quorum in it, the file could be cut without an error.
    let of_length = |length: usize| {
        let text = format!("quorum none\nlog {line}\n#");
        let rest = "x".repeat(length - text.len());
        text + &rest
    };
    for text in [lines(32), of_length(262_144)] {
        std::fs::write(witness.beside("logs"), text).expect("a file");
        drop(witness.start());
    }
    for (what, text, expected) in [
        ("33 logs", lines(33), "more than 32"),
        ("a file that is too long", of_length(262_145), "longer than 262144 bytes"),
        ("the witness itself", format!("log {NAME}+{own_key}\n"), "name or a key of the witness"),
        ("its key under another name", format!("log {same_key}\n"), "name or a key of the witness"),
        ("its name with another key", format!("log {same_name}\n"), "name or a key of the witness"),
        ("no log", "# nothing\n".to_owned(), "there is no log"),
        ("no key", "log log.example/1\n".to_owned(), "logs: "),
        ("a key twice", format!("log {line}\nlog {line}\n"), "twice"),
        ("http on a network", format!("log {line} http://log.example\n"), "not https"),
        ("no URL", format!("log {line} log.example\n"), "the URL of log.example/1"),
    ] {
        std::fs::write(witness.beside("logs"), text).expect("a file");
        let refusal = witness.refusal(what);
        assert!(refusal.contains(expected), "{what}: {refusal}");
    }
    witness.write_logs(&[(&log, None)]);
    for (listen, metrics, expected) in [
        ("0.0.0.0:0", "127.0.0.1:0", "is not a loopback address"),
        ("127.0.0.1:0", "0.0.0.0:0", "on a loopback address only"),
    ] {
        let mut command = program();
        command.args([
            "witness",
            "serve",
            "--plain-http",
            "--listen",
            listen,
            "--metrics",
            metrics,
        ]);
        command.arg("--data").arg(witness.data()).arg("--logs").arg(witness.beside("logs"));
        let output = command.output().expect("it ends");
        let refusal = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && refusal.contains(expected), "{refusal}");
    }
    // Without TLS on one side or the other, and nobody said so.
    witness.write_logs(&[(&log, Some("http://127.0.0.1:1/log"))]);
    for (option, expected) in
        [("--plain-http", "--allow-http-to-logs"), ("--allow-http-to-logs", "scitt-server cert")]
    {
        let mut command = program();
        command.args(["witness", "serve", option, "--listen", "127.0.0.1:0"]);
        command.arg("--data").arg(witness.data()).arg("--logs").arg(witness.beside("logs"));
        let output = command.output().expect("it ends");
        let refusal = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && refusal.contains(expected), "{refusal}");
    }
    drop(witness.start());
    let warned = witness.errors().contains("PLAIN HTTP TO A LOG: log.example/1 ");
    assert!(warned, "{}", witness.errors());
    witness.write_logs(&[(&log, None)]);

    let key = witness.data().join("witness-key.pem");
    mode(&key, 0o640);
    let refusal = witness.refusal("a key that others can read");
    assert!(refusal.contains("chmod 600"), "{refusal}");
    mode(&key, 0o600);
    std::fs::remove_file(&key).expect("the key");
    let refusal = witness.refusal("no key");
    assert!(refusal.contains("private key"), "{refusal}");
}

/// D19: every weaker choice is seen at each start. WIT-103: an Ed25519 key only
/// if somebody asked for it. WIT-102: a log can have no other.
#[test]
fn a_classical_key_is_asked_for_and_seen() {
    let place = Directory::new();
    for with_classical in [false, true] {
        let data = place.path().join(format!("witness-{with_classical}"));
        let mut command = program();
        command.args(["witness", "init", "--name", NAME, "--data"]).arg(&data);
        if with_classical {
            command.arg("--classical-witness-key");
        }
        let output = command.output().expect("it ends");
        let errors = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{errors}");
        assert_eq!(errors.contains("CLASSICAL WITNESS KEY: "), with_classical, "{errors}");
        let keys = std::fs::read_to_string(data.join("witness-public-keys.txt")).expect("the keys");
        let keys: Vec<KeyLine> = keys.lines().map(|key| key.parse().expect("a key line")).collect();
        let post_quantum: Vec<bool> =
            keys.iter().map(|key| key.signature_type().is_post_quantum()).collect();
        assert_eq!(post_quantum, [true, false][..=usize::from(with_classical)], "the keys");

        // And a log that has no other key than a classical one.
        let kind = if with_classical { KeyType::Ed25519 } else { KeyType::MlDsa44 };
        let log = TestLog::with_key(ORIGIN, 5, kind);
        let logs = place.path().join("logs");
        std::fs::write(&logs, format!("log {}\n", log.line)).expect("a file");
        let errors = place.path().join("errors");
        for _ in 0..2 {
            let mut command = program();
            command
                .args(["witness", "serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"])
                .arg(&data);
            command.arg("--logs").arg(&logs);
            let file = std::fs::File::create(&errors).expect("a file");
            let server = Server::run_with(command, file.into()).expect("it starts");
            let page = server.get("/");
            let page = String::from_utf8(page.body).expect("a text");
            assert!(page.contains("only if that extends"), "{page}");
            assert!(keys.iter().all(|key| page.contains(&key.to_string())), "{page}");
            let reply = last(server.address, &log);
            let older = if reply.status == 200 { 5 } else { 0 };
            let reply = ask(server.address, &log.request(older, 5)).expect("an answer");
            log.check_answer(5, &reply.body, &keys);
            assert_eq!(server.send("GET", "/add-checkpoint", &[], b"").status, 405, "the method");
            assert_eq!(server.send("POST", "/sign-subtree", &[], b"").status, 404, "WIT-101");
            drop(server);
            let errors = std::fs::read_to_string(&errors).expect("the output");
            for warning in ["CLASSICAL WITNESS KEY: ", "CLASSICAL LOG: log.example/1 "] {
                assert_eq!(errors.contains(warning), with_classical, "{warning}{errors}");
            }
            assert!(errors.contains("Plain HTTP: "), "{errors}");
        }
    }
}

/// A log of this project over TLS: the witness asks it, and signs its
/// checkpoints.
#[test]
fn a_log_of_scitt_server_is_asked_and_signed_for() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = Directory::new();
    certificate(files.path());
    let tls = |command: &mut std::process::Command| {
        command.arg("--tls-cert").arg(files.path().join("cert.pem"));
        command.arg("--tls-key").arg(files.path().join("key.pem"));
    };
    let mut command = program();
    command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    tls(&mut command);
    let service = Server::run(command).expect("it starts");

    let keys = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let keys = keys.expect("the keys of the log");
    let key: KeyLine = keys.trim().parse().expect("a key line");
    let origin = key.name().to_owned();
    let witness = TestWitness::new();
    let line = format!("log {key} https://{}/tlog/1\n", service.address);
    std::fs::write(witness.beside("logs"), line).expect("a file");
    let mut command = witness.command_for_tls();
    command.arg("--ca").arg(files.path().join("cert.pem"));
    // This witness speaks TLS too.
    tls(&mut command);
    let server = witness.start_with(command);
    let name = format!("scitt_witness_not_signing{{log=\"{origin}\",reason=\"no-answer\"}}");
    wait_until("the log is asked", || metric(&server, &name) < 1.0);
    assert!(!witness.errors().contains("Plain HTTP"), "{}", witness.errors());
    drop(server);
    drop(service);

    // Over plain HTTP, with a file that does not ask the log.
    std::fs::write(witness.beside("logs"), format!("log {key}\n")).expect("a file");
    let server = witness.start();
    let service = log.start();
    let checkpoint = || {
        let note = service.get("/tlog/1/checkpoint").body;
        SignedCheckpoint::read(&note).expect("a checkpoint")
    };
    let mut older = 0;
    for number in 0..3 {
        let note = checkpoint();
        let size = note.checkpoint().size();
        let leaf = |index| {
            let id = hex::decode(log.entry(index)).expect("an identifier");
            tree::leaf_hash(&id)
        };
        let leaves: Vec<_> = (0..size).map(leaf).collect();
        let path = tree::consistency_proof(older, size, tree::from_leaves(&leaves));
        let request = add_checkpoint_request(older, &path.expect("a proof"), &note);
        let reply = ask(server.address, &request.expect("a request")).expect("an answer");
        assert_eq!(reply.status, 200, "{size} entries: {}", reply.head);
        let mut note = note;
        assert_eq!(note.add_witness_answer(&reply.body, &witness.keys), Ok(1), "a cosignature");
        older = size;
        let statement = log.statement(&format!("urn:example:{number}"));
        assert_eq!(service.post(&statement).status, 201, "one more entry");
    }
}

/// SRV-418: the witness takes the log with the certificate of `cert create`, and
/// not one with a certificate that its stolen key signed.
#[test]
fn a_stolen_key_makes_no_other_log() {
    let log = Log::new(Algorithm::MlDsa65);
    let made = log.beside("tls");
    let both = scitt_server::MadeCertificates::Both;
    scitt_server::make_certificate(&made, &["127.0.0.1".to_owned()], 90, both)
        .expect("a certificate");
    let forged = Directory::new();
    forged_certificate(forged.path(), &made);
    let keys = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let keys = keys.expect("the keys of the log");
    let key: KeyLine = keys.trim().parse().expect("a key line");
    let name = format!("scitt_witness_not_signing{{log=\"{}\",reason=\"no-answer\"}}", key.name());
    let witness = TestWitness::new();
    for (files, is_good) in [(forged.path(), false), (made.as_path(), true)] {
        let tls = |command: &mut std::process::Command| {
            command.arg("--tls-cert").arg(files.join("cert.pem"));
            command.arg("--tls-key").arg(files.join("key.pem"));
        };
        let mut command = program();
        command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
        tls(&mut command);
        let service = Server::run(command).expect("it starts");
        let line = format!("log {key} https://{}/tlog/1\n", service.address);
        std::fs::write(witness.beside("logs"), line).expect("a file");
        let mut command = witness.command_for_tls();
        command.arg("--ca").arg(made.join("ca.pem"));
        tls(&mut command);
        let server = witness.start_with(command);
        if is_good {
            wait_until("the log is asked", || metric(&server, &name) < 1.0);
        } else {
            wait_until("it is refused", || witness.errors().contains("NO ANSWER: "));
            assert!(witness.errors().contains("certificate"), "{}", witness.errors());
            assert!(metric(&server, &name) > 0.0, "nothing is signed");
        }
    }
}

/// WIT-110: a log that has no ML-KEM is asked only if an option says so.
#[test]
fn a_log_without_ml_kem_needs_an_option() {
    let files = Directory::new();
    certificate(files.path());
    let certificates = CertificateDer::pem_file_iter(files.path().join("cert.pem"))
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .expect("a certificate");
    let key = PrivateKeyDer::from_pem_file(files.path().join("key.pem")).expect("a key");
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::SECP256R1];
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("the versions")
        .with_no_client_auth()
        .with_single_cert(certificates, key);
    let config = Arc::new(config.expect("a configuration"));
    let pages = Pages::serving(move |stream, pages| {
        let mut connection = rustls::ServerConnection::new(Arc::clone(&config)).expect("a server");
        let mut stream = rustls::Stream::new(&mut connection, stream);
        let _ = answer(&mut stream, pages);
    });
    let log = TestLog::new(ORIGIN, 5);
    pages.show("/checkpoint", 200, &log.note(3));
    let witness = TestWitness::new();
    witness.write_logs(&[(&log, Some(&pages.url().replace("http:", "https:")))]);
    let command = || {
        let mut command = witness.command();
        command.arg("--ca").arg(files.path().join("cert.pem"));
        command
    };
    let server = witness.start_with(command());
    wait_until("it is reported", || witness.errors().contains("NO ANSWER: "));
    assert_eq!(status(&server, &log.request(0, 5)), 503, "nothing is signed");
    drop(server);
    let errors = witness.errors();
    assert!(errors.contains("--allow-classical-tls-to-logs"), "the way out: {errors}");

    let mut command = command();
    command.arg("--allow-classical-tls-to-logs");
    let server = witness.start_with(command);
    wait_until("the log has answered", || !not_signing(&server, "no-answer"));
    assert_eq!(status(&server, &log.request(0, 5)), 200, "it is signed");
    drop(server);
    assert!(witness.errors().contains("CLASSICAL TLS TO LOGS ALLOWED: "), "it is seen");
}

/// WIT-108, and what the operator sees of a log.
#[test]
fn a_fork_is_counted_and_printed() {
    let log = TestLog::new(ORIGIN, 20);
    let other = log.other_from(0);
    let witness = TestWitness::knowing(&[&log]);
    assert_eq!(witness.evidence(), "nothing is kept\n");
    let server = witness.start();
    assert_eq!(status(&server, &log.request(0, 5)), 200, "the first version");
    assert_eq!(status(&server, &other.request(5, 5)), 422, "the second one");
    assert_eq!(status(&server, &other.request(5, 5)), 422, "again");
    assert_eq!(status(&server, &other.request(5, 7)), 422, "a wrong proof");
    assert_eq!(status(&server, "old 0\n"), 400, "no checkpoint");
    let of_log = |name: &str| metric(&server, &format!("scitt_witness_{name}{{log=\"{ORIGIN}\"}}"));
    for (name, value) in [
        ("size", 5.0),
        ("signed_total", 1.0),
        ("forks_total", 2.0),
        ("fork_kept", 1.0),
        ("suspects", 1.0),
    ] {
        assert!((of_log(name) - value).abs() < 0.5, "{name} is {}", of_log(name));
    }
    let (_, time) = log.check_served(&last(server.address, &log).body, &witness.keys);
    let seconds = format!("scitt_witness_last_signature_seconds{{log=\"{ORIGIN}\"}} {time}\n");
    let reply = common::send(server.metrics.expect("an address"), "GET", "/metrics", &[], b"");
    let text = String::from_utf8(reply.expect("the metrics").body).expect("a text");
    assert!(text.contains(&seconds), "{seconds} in\n{text}");
    assert!(text.contains("scitt_refusals_total{reason=\"fork\"} 2\n"), "{text}");
    assert!(!text.contains("127.0.0.1"), "no address: {text}");
    let names = |start: &str| text.lines().filter(|line| line.starts_with(start)).count();
    assert_eq!(names("# HELP scitt_"), names("# TYPE scitt_"), "{text}");

    // While the witness runs.
    let evidence = witness.evidence();
    let (fork, rest) = evidence.split_once("NO PROOF: ").expect("both kinds");
    assert!(fork.starts_with("FORK: log.example/1 "), "{evidence}");
    let first = String::from_utf8(last(server.address, &log).body).expect("a text");
    assert!(fork.contains(&first) && fork.contains(&other.note(5).to_string()[..40]), "{fork}");
    assert!(rest.starts_with("log.example/1 ") && !rest.contains("FORK"), "{rest}");
    drop(server);
    assert!(witness.errors().contains("FORK: log.example/1 "), "{}", witness.errors());
    drop(witness.start());
    assert!(witness.errors().contains("FORK: log.example/1 "), "at each start");
}
