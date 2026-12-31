// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the operator sees of a running service.

mod common;

use common::signed_again::{entries, sign_again};
use common::{ISSUER, Log, Server, program, send};
use scitt::key::Algorithm;

fn start(log: &Log, options: &[&str]) -> Server {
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
    command.arg(log.path()).args(options);
    Server::run(command).expect("it starts")
}

/// The metrics as text, and a function for the value of a line.
fn metrics(server: &Server) -> (String, impl Fn(&str) -> Option<f64> + use<>) {
    let address = server.metrics.expect("an address");
    let reply = send(address, "GET", "/metrics", &[], b"").expect("the metrics");
    assert_eq!(reply.status, 200, "{}", reply.head);
    let text = String::from_utf8(reply.body).expect("a text");
    let lines = text.clone();
    let value = move |name: &str| {
        lines.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
    };
    (text, value)
}

/// SRV-904, SRV-903.
#[test]
fn the_numbers_are_right_and_name_nobody() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = start(&log, &[]);
    for number in 0..3 {
        assert_eq!(server.post(&log.statement(&format!("urn:alice:{number}"))).status, 201);
    }
    assert_eq!(server.post(b"nothing").status, 400);
    assert_eq!(server.post(b"nothing").status, 400);
    assert_eq!(server.get("/entries/1").status, 400);
    let (text, value) = metrics(&server);
    for (name, expected) in [
        ("scitt_entries", 5.0),
        ("scitt_commit_seconds_count", 3.0),
        ("scitt_commit_seconds_bucket{le=\"+Inf\"}", 3.0),
        ("scitt_refusals_total{reason=\"encoding\"}", 2.0),
        ("scitt_refusals_total{reason=\"locator\"}", 1.0),
        ("scitt_queue", 0.0),
        ("scitt_long_answers_refused_total", 0.0),
        ("scitt_read_only{reason=\"disk\"}", 0.0),
    ] {
        assert_eq!(value(name), Some(expected), "{name} in\n{text}");
    }
    assert!(value("scitt_commit_seconds_sum").is_some_and(|sum| sum > 0.0), "{text}");
    assert!(value("scitt_disk_free_bytes{disk=\"log\"}").is_some_and(|free| free > 0.0), "{text}");
    assert!(value("scitt_disk_free_bytes{disk=\"anchor\"}").is_some(), "{text}");
    // It has no certificate.
    for name in ["alice", ISSUER, "127.0.0.1", "scitt_tls_certificate_end_timestamp_seconds"] {
        assert!(!text.contains(name), "{name} in\n{text}");
    }
    // One line of help and one of type before the lines of each metric.
    let names = |start: &str| text.lines().filter(|line| line.starts_with(start)).count();
    assert_eq!(names("# HELP scitt_"), names("# TYPE scitt_"), "{text}");
}

#[test]
fn the_metrics_have_an_address_of_their_own() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = start(&log, &[]);
    assert_eq!(server.get("/metrics").status, 404, "not for everybody");
    let address = server.metrics.expect("an address");
    let reply = send(address, "GET", "/.well-known/scitt-keys", &[], b"").expect("an answer");
    assert_eq!(reply.status, 404, "nothing else there");
    drop(server);
    let mut command = program();
    command.args([
        "serve",
        "--plain-http",
        "--listen",
        "127.0.0.1:0",
        "--metrics",
        "0.0.0.0:0",
        "--data",
    ]);
    let output = command.arg(log.path()).output().expect("it ends");
    assert!(!output.status.success(), "on a loopback address only");
}

/// SRV-315. The time in checkpoints never goes back, also if the clock was wrong once.
#[test]
fn a_clock_behind_the_log_is_reported() {
    let log = Log::new(Algorithm::MlDsa65);
    let ahead = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let ahead = ahead.expect("a time").as_secs() + 4000;
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    db.execute("UPDATE entry SET time = ?1 WHERE number = 1", [ahead]).expect("another time");
    drop(db);
    let place = common::Directory::new();
    let errors = place.path().join("errors");
    let mut command = program();
    command.args([
        "serve",
        "--plain-http",
        "--listen",
        "127.0.0.1:0",
        "--metrics",
        "127.0.0.1:0",
        "--allow-wrong-times",
        "--data",
    ]);
    command.arg(log.path());
    let file = std::fs::File::create(&errors).expect("a file");
    let server = Server::run_with(command, file.into()).expect("it starts");
    let reply = server.post(&log.statement("urn:example:1"));
    let receipt = scitt::receipt::Receipt::read(&reply.body).expect("a receipt");
    let key = scitt_server::read_private_key(&log.path().join("receipt-key.pem")).expect("a key");
    let trusted = scitt::receipt::TrustedLog::with_key(key.public_key().clone());
    let id = hex::decode(log.entry(2)).expect("an identifier");
    let time = receipt.verify(&id, &trusted).expect("a valid receipt").registered_at();
    assert_eq!(time, Some(ahead), "not before the newest entry");
    let (text, value) = metrics(&server);
    let behind = value("scitt_clock_behind_seconds").expect("a number");
    assert!((3900.0..=4000.0).contains(&behind), "{text}");
    drop(server);
    let errors = std::fs::read_to_string(&errors).expect("the output");
    let told = errors.matches("CLOCK: the newest entry").count();
    assert_eq!(told, 1, "at the start, and again a day later: {errors}");
    assert!(errors.contains("WRONG TIMES ALLOWED: "), "more than an hour: {errors}");
    let told = program().args(["verify", "--data"]).arg(log.path()).output().expect("it runs");
    let said = String::from_utf8_lossy(&told.stdout);
    assert!(told.status.success(), "it is not damaged: {said}");
    assert!(said.contains("TIMES: 2 entries from number 1 on are more than an hour"), "{said}");

    // The same for somebody who sees only what is public.
    let files = log.beside("export");
    scitt_server::export(log.path(), &files).expect("an export");
    let mut all = entries(&files);
    all[2].0 = ahead + 1000;
    sign_again(&log, &files, &all, ahead + 1000);
    let from = scitt_server::PublicLog::new(files.to_str().expect("a text"));
    let found = scitt_server::verify_public(&from, &[]).expect("a good log");
    assert_eq!(found.ahead_of_clock(), Some((1, 2)));
}

/// The operator hears of it as long as it lasts.
#[test]
fn a_clock_behind_the_log_is_told_again_and_again() {
    let log = Log::new(Algorithm::MlDsa65);
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    db.execute("UPDATE entry SET time = time + 4000", []).expect("another time");
    drop(db);
    let mut command = program();
    command.args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    command.env("SCITT_SERVER_TEST_WARN_MS", "100");
    let errors = log.beside("errors");
    let file = std::fs::File::create(&errors).expect("a file");
    let _server = Server::run_with(command, file.into()).expect("it starts");
    let said = || std::fs::read_to_string(&errors).expect("the output");
    let count = || said().matches("CLOCK: the newest entry").count();
    common::witness::wait_until("the third warning", || count() >= 3);
}

/// SRV-317: the operator reads which partner is refused and why, and no name that
/// the policy does not have.
#[test]
fn the_operator_hears_of_refusals_of_a_known_issuer() {
    let log = Log::new(Algorithm::MlDsa65);
    let mut command = program();
    command.args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    let errors = log.beside("errors");
    let file = std::fs::File::create(&errors).expect("a file");
    let server = Server::run_with(command, file.into()).expect("it starts");
    let stranger = scitt::signer::SigningKey::generate(scitt::key::KeyType::MlDsa65);
    let stranger = stranger.expect("a key");
    let sent = |issuer| {
        let draft = common::draft(issuer, "urn:secret").key(stranger.public_key());
        server.post(&common::sign(&stranger, draft)).word()
    };
    assert_eq!(sent("https://unknown.example"), "issuer");
    assert_eq!(sent(ISSUER), "key");
    let said = || std::fs::read_to_string(&errors).expect("the output");
    common::witness::wait_until("the operator hears of it", || said().contains("REFUSED: "));
    let (said, name) = (said(), format!("REFUSED: 1 statement in the name of {ISSUER:?}. "));
    assert!(said.contains(&name), "{said}");
    assert!(said.contains("The reason: key: ") && said.contains("RFC 9679"), "{said}");
    assert!(!said.contains("unknown.example") && !said.contains("urn:secret"), "{said}");
}

/// SRV-307.
#[test]
fn with_little_free_disk_the_log_is_read_only() {
    let log = Log::new(Algorithm::MlDsa65);
    let statement = log.statement("urn:example:1");
    let server = start(&log, &[]);
    let reply = server.post(&statement);
    let location = reply.header("location").expect("a location").to_owned();
    drop(server);
    // 4 PiB.
    let mut command = program();
    command.args(["serve", "--plain-http", "--listen", "127.0.0.1:0"]);
    command.args(["--metrics", "127.0.0.1:0", "--data"]).arg(log.path());
    command.args(["--min-free-disk", &u32::MAX.to_string()]);
    let errors = log.beside("errors");
    let file = std::fs::File::create(&errors).expect("a file");
    let server = Server::run_with(command, file.into()).expect("it starts");
    common::witness::wait_until("the operator hears why", || {
        let told = std::fs::read_to_string(&errors).expect("the output");
        told.contains("\nREAD-ONLY: the disk of the log, at ")
    });
    let reply = server.post(&log.statement("urn:example:2"));
    assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"), "a new statement");
    assert!(reply.header("retry-after").is_some(), "later");
    let path = location.strip_prefix(common::LOG).expect("a location in the log");
    assert_eq!(server.get(path).status, 200, "a receipt");
    let (text, value) = metrics(&server);
    assert_eq!(value("scitt_read_only{reason=\"disk\"}"), Some(1.0), "{text}");
    assert_eq!(value("scitt_entries"), Some(3.0), "nothing new");
}
