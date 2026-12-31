// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! SRV-314 and SRV-315: what the service does while its clock is far ahead of the log,
//! or behind it. The entries are made older or newer here, which is the same for the
//! service.

mod common;

use std::fs::File;

use common::witness::wait_until;
use common::{Log, Server, program, send};
use rusqlite::Connection;
use scitt::key::Algorithm;
use scitt_server::{Change, PolicyChanges, WitnessAccess, next_policy, read_private_key};

const DAY: u64 = 86_400;

/// Makes every entry of the log older by so many seconds. The next start then reads
/// all of it, as that of a backup does.
fn make_older(log: &Log, seconds: u64) {
    let db = Connection::open(log.database()).expect("the database");
    db.execute("UPDATE entry SET time = time - ?1", [seconds]).expect("a change");
    db.execute("DELETE FROM state", []).expect("a change");
}

/// The service, which writes its messages to the file `messages`.
fn start(log: &Log, options: &[&str]) -> Server {
    let mut command = program();
    command.args(["serve", "--plain-http", "--listen", "127.0.0.1:0"]);
    command.args(["--metrics", "127.0.0.1:0", "--data"]).arg(log.path()).args(options);
    let errors = File::create(log.beside("messages")).expect("a file");
    let server = Server::run_with(command, errors.into());
    server.unwrap_or_else(|error| panic!("{error}: {}", messages(log)))
}

fn messages(log: &Log) -> String {
    std::fs::read_to_string(log.beside("messages")).expect("the messages")
}

/// Whether the service takes a new statement.
fn takes(log: &Log, server: &Server, subject: &str) -> bool {
    let reply = server.post(&log.statement(subject));
    if reply.status == 201 {
        return true;
    }
    assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"), "{subject}");
    assert_eq!(reply.header("retry-after"), Some("60"), "somebody has to do something first");
    let told = String::from_utf8_lossy(&reply.body);
    assert!(told.contains("the clock of the service is wrong, or "), "{told}");
    false
}

fn metric(server: &Server) -> bool {
    let address = server.metrics.expect("an address");
    let reply = send(address, "GET", "/metrics", &[], b"").expect("the metrics");
    let text = String::from_utf8(reply.body).expect("a text");
    let line = |value| text.contains(&format!("scitt_read_only{{reason=\"clock\"}} {value}\n"));
    assert!(line(0) || line(1), "{text}");
    line(1)
}

#[test]
fn a_clock_far_ahead_registers_nothing_until_it_is_confirmed() {
    let log = Log::new(Algorithm::MlDsa65);
    let known = log.statement("urn:example:known");
    let server = start(&log, &[]);
    assert_eq!(server.post(&known).status, 201);
    assert!(!metric(&server));
    let file = log.path().join("clock");
    wait_until("the service writes down the time", || file.exists());
    drop(server);
    // It was switched off for 40 days, and lost the time that it wrote down.
    make_older(&log, 40 * DAY);
    std::fs::remove_file(file).expect("the file with the last good time");

    let server = start(&log, &[]);
    assert!(!takes(&log, &server, "urn:example:1"), "a new statement");
    assert!(server.post(&known).status < 300, "a known statement gets its receipt");
    let id = log.entry(2);
    assert_eq!(server.get(&format!("/entries/{id}")).status, 200, "a receipt");
    assert!(metric(&server));
    wait_until("the operator hears of it", || messages(&log).contains("--confirm-clock"));
    let told = messages(&log);
    assert_eq!(told.matches("READ-ONLY: the clock of this machine says ").count(), 1, "{told}");
    drop(server);

    // The commands that write to the log hold to it too.
    let policy = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = scitt_server::sign_change(Change::Policy, policy.as_bytes(), &key);
    let signed = signed.expect("a signature");
    let apply = || {
        let access = WitnessAccess::default();
        scitt_server::apply(log.path(), None, &access, Change::Policy, signed.statement())
    };
    let error = apply().expect_err("no new entry").to_string();
    assert!(error.contains("the clock of this machine says "), "{error}");

    let server = start(&log, &["--confirm-clock"]);
    assert!(messages(&log).contains("CLOCK CONFIRMED: "), "{}", messages(&log));
    assert!(!metric(&server));
    drop(server);
    let server = start(&log, &["--confirm-clock"]);
    assert!(messages(&log).contains("NOT NEEDED: --confirm-clock"), "{}", messages(&log));
    drop(server);
    // Once is enough, also without a new entry.
    apply().expect("a new policy");
    let server = start(&log, &[]);
    assert!(takes(&log, &server, "urn:example:2"));
    assert!(!messages(&log).contains("CLOCK CONFIRMED: "), "{}", messages(&log));
}

/// A log that is quiet for long while the service runs needs no operator.
#[test]
fn the_time_that_the_service_wrote_down_counts() {
    let log = Log::new(Algorithm::MlDsa65);
    drop(start(&log, &["--confirm-clock"]));
    make_older(&log, 400 * DAY);
    let server = start(&log, &[]);
    assert!(takes(&log, &server, "urn:example:1"));
}

#[test]
fn a_log_that_was_silent_for_almost_31_days_goes_on() {
    let log = Log::new(Algorithm::MlDsa65);
    make_older(&log, 31 * DAY - 600);
    let server = start(&log, &[]);
    assert!(takes(&log, &server, "urn:example:1"));
    drop(server);
}

/// SRV-315: one of the two is wrong, the clock or the newest entry.
#[test]
fn a_log_with_an_entry_from_the_future_waits_for_the_operator() {
    let log = Log::new(Algorithm::MlDsa65);
    let known = log.statement("urn:example:known");
    let server = start(&log, &["--allow-wrong-times"]);
    assert!(messages(&log).contains("NOT NEEDED: --allow-wrong-times"), "{}", messages(&log));
    assert_eq!(server.post(&known).status, 201);
    drop(server);
    let newer = |seconds: u64| {
        let db = Connection::open(log.database()).expect("the database");
        db.execute("UPDATE entry SET time = time + ?1", [seconds]).expect("a change");
        db.execute("DELETE FROM state", []).expect("a change");
    };
    newer(3000);
    let server = start(&log, &[]);
    assert!(takes(&log, &server, "urn:example:1"), "less than an hour");
    assert!(!messages(&log).contains("NOT NEEDED"), "nobody gave the option");
    drop(server);
    newer(400 * DAY);

    let server = start(&log, &["--confirm-clock"]);
    assert!(!takes(&log, &server, "urn:example:2"), "a new statement");
    assert!(server.post(&known).status < 300, "a known statement gets its receipt");
    assert!(metric(&server));
    wait_until("the operator hears of it", || messages(&log).contains("READ-ONLY: the clock"));
    let told = messages(&log);
    assert!(told.contains("NO EFFECT: --confirm-clock: the clock of this machine "), "{told}");
    assert!(told.contains("CLOCK: ") && told.contains("--allow-wrong-times"), "{told}");
    drop(server);

    let policy = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = scitt_server::sign_change(Change::Policy, policy.as_bytes(), &key);
    let file = log.beside("policy.cose");
    std::fs::write(&file, signed.expect("a signature").statement()).expect("a file");
    let apply = |options: &[&str]| {
        let mut command = program();
        command.args(["policy", "apply", "--data"]).arg(log.path()).args(options).arg(&file);
        command.output().expect("it ends")
    };
    let output = apply(&[]);
    let told = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && told.contains("--allow-wrong-times"), "{told}");
    let output = apply(&["--allow-wrong-times"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let server = start(&log, &["--allow-wrong-times"]);
    assert!(takes(&log, &server, "urn:example:2"));
    assert!(!metric(&server));
    assert!(messages(&log).contains("WRONG TIMES ALLOWED: "), "{}", messages(&log));
}
