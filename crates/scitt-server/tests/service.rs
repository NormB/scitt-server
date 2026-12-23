// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The running program, used with the client of the library `scitt`.

mod common;

use std::collections::HashSet;
use std::fs::Permissions;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{Directory, ISSUER, LOG, Log, Server, draft, program, sign};
use scitt::client::{
    Action, Event, FetchedKeys, Method, Now, Options, Outcome, Registration, Response, ServiceUrl,
};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{Receipt, SubjectMatch, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, Statement};

/// Runs a registration of the library's client against `server`.
fn run(mut registration: Registration, server: &Server) -> Outcome {
    let start = Instant::now();
    let now = || Now {
        elapsed: start.elapsed(),
        unix_time: SystemTime::now().duration_since(UNIX_EPOCH).expect("a time"),
        random: 0,
    };
    let mut action = registration.handle(Event::Start, now());
    loop {
        action = match action {
            Action::Send(request) => {
                let path = request.url.strip_prefix(LOG).expect("a URL of the log");
                let method = if request.method == Method::Post { "POST" } else { "GET" };
                let reply = server.send(method, path, request.headers, request.body);
                let response = Response::new(reply.status, &reply.body)
                    .location(reply.header("location"))
                    .retry_after(reply.header("retry-after"))
                    .content_type(reply.header("content-type"));
                registration.handle(Event::Response(response), now())
            }
            Action::Wait(time) => {
                std::thread::sleep(time);
                registration.handle(Event::Timer, now())
            }
            Action::End(outcome) => return outcome,
        };
    }
}

fn registers_and_verifies(algorithm: Algorithm) {
    let log = Log::new(algorithm);
    let mut server = log.start();
    let service = ServiceUrl::new(LOG).expect("a URL");
    let bytes = log.statement("urn:example:1");
    let registration = Registration::new(&service, bytes.clone(), Options::default());
    let outcome = run(registration.expect("a registration"), &server);
    let Outcome::Registered { receipt, location: Some(location) } = outcome else {
        panic!("{outcome:?}")
    };

    // The key that the service sends is the one in its key file.
    let request = service.keys_request();
    let path = request.url.strip_prefix(LOG).expect("a URL of the log");
    let keys = server.send("GET", path, request.headers, b"");
    assert_eq!(keys.header("content-type"), Some("application/cbor"), "a key set");
    let keys = FetchedKeys::read(&keys.body).expect("a key set").into_trusted();
    let pem = std::fs::read_to_string(log.path().join("receipt-key.pem")).expect("the key file");
    let key = SigningKey::from_pkcs8_pem(&pem).expect("the receipt key");
    assert_eq!(keys, [key.public_key().clone()], "the receipt key");
    assert_eq!(key.public_key().key_type(), algorithm.key_type(), "the algorithm");
    let request = service.key_request(&key.public_key().thumbprint());
    let one = server.get(request.url.strip_prefix(LOG).expect("a URL of the log"));
    let one = FetchedKeys::read_one(&one.body).expect("a key").into_trusted();
    assert_eq!(one, keys, "the key by its identifier");

    let trusted = TrustedLog::with_keys(keys).named(LOG);
    let statement = Statement::read(&bytes).expect("a statement");
    let verified = statement.verify(log.issuer.public_key()).expect("the signature");
    let receipt = receipt.read().expect("a receipt");
    let registered = receipt.verify_statement(&verified, &trusted).expect("the receipt");
    assert_eq!(registered.subject_match(), SubjectMatch::Same, "the subject");
    let time = registered.receipt().registered_at().expect("a time");
    assert_eq!(registered.receipt().unproven_position().leaf_index, 2, "the first after two");
    assert_eq!(
        location,
        format!("{LOG}/entries/{}", hex::encode(verified.entry())),
        "the location"
    );

    // A fresh receipt after more entries and a restart, of the same time.
    for number in 0..5 {
        assert_eq!(server.post(&log.statement(&format!("urn:more:{number}"))).status, 201);
    }
    let stop = Command::new("kill").arg(server.child.id().to_string()).status();
    assert!(stop.expect("a signal").success(), "a signal");
    assert!(server.child.wait().expect("an end").success(), "it stops when told");
    let server = log.start();
    let resumed = Registration::resume(&service, &location, Options::default());
    let outcome = run(resumed.expect("a location"), &server);
    let Outcome::Registered { receipt, .. } = outcome else { panic!("{outcome:?}") };
    let receipt = receipt.read().expect("a receipt");
    let registered = receipt.verify_statement(&verified, &trusted).expect("the fresh receipt");
    assert_eq!(registered.receipt().registered_at(), Some(time), "the same time");
    assert_eq!(registered.receipt().unproven_position().tree_size, 8, "the size of now");
}

#[test]
fn a_client_registers_with_ml_dsa_87_receipts() {
    registers_and_verifies(Algorithm::MlDsa87);
}

#[test]
fn a_client_registers_with_ml_dsa_65_receipts() {
    registers_and_verifies(Algorithm::MlDsa65);
}

/// SRV-101: each request breaks one rule and, as far as that is possible, all
/// that are checked after it. SRV-107: none changes the log.
#[test]
fn the_first_broken_rule_gives_the_answer() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let stranger = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let classical = SigningKey::generate(KeyType::Ed25519).expect("a key");
    // One that the policy lets nobody sign with, by a key that nobody knows.
    let strange = |draft: Draft| sign(&classical, draft.key(classical.public_key()));
    let certified = |draft: Draft| draft.certificates(vec![b"no certificate".to_vec()]);
    let content = Draft::with_content("urn:x", "urn:y", "text/plain", b"text".to_vec());
    let content = strange(certified(content.expect("a statement")));
    let whole = strange(certified(draft("urn:x", "urn:y")));
    let digest =
        Statement::read(&whole).expect("a statement").cose().payload().expect("a digest").to_vec();
    let at = whole.windows(32).position(|part| part == digest).expect("the payload");
    let detached = [&whole[..at - 2], &[0xf6], &whole[at + 32..]].concat();
    let mut bad_signature = log.statement("urn:example:1");
    *bad_signature.last_mut().expect("a byte") ^= 1;

    let cose = "application/cose";
    for (word, status, kind, body) in [
        ("length", 413, "text/plain", vec![0; 65_537]),
        ("media-type", 415, "text/plain", vec![0; 65_536]),
        ("encoding", 400, cose, vec![0; 65_536]),
        ("header", 400, cose, b"\xd2\x84\x40\xa0\x40\x40".to_vec()),
        ("content-payload", 400, cose, content),
        ("payload-missing", 400, cose, detached),
        ("header-not-allowed", 400, cose, {
            strange(certified(draft("urn:x", "urn:y")).payload_location("urn:z"))
        }),
        ("issuer", 400, cose, whole),
        ("chain", 400, cose, strange(certified(draft(ISSUER, "urn:y")))),
        ("algorithm", 400, cose, strange(draft(ISSUER, "urn:y"))),
        ("key", 400, cose, sign(&stranger, draft(ISSUER, "urn:y").key(stranger.public_key()))),
        ("signature", 400, "application/scitt-statement+cose; a=b", bad_signature),
    ] {
        let reply = server.send("POST", "/entries", &[("Content-Type", kind)], &body);
        assert_eq!((reply.word().as_str(), reply.status), (word, status), "{word}");
    }
    assert_eq!(scitt_server::verify(log.path(), &[]).expect("a good log").size(), 2, "unchanged");
}

#[test]
fn other_requests_get_a_problem() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let id = "ab".repeat(32);
    for (method, path, status, word) in [
        ("GET", format!("/entries/{id}"), 404, "entry"),
        ("GET", format!("/entries/{}", id.to_uppercase()), 400, "locator"),
        ("GET", "/entries/1".to_owned(), 400, "locator"),
        ("GET", "/.well-known/scitt-keys/1".to_owned(), 404, "key"),
        ("GET", "/entries".to_owned(), 405, "method"),
        ("POST", "/.well-known/scitt-keys".to_owned(), 405, "method"),
        ("DELETE", format!("/entries/{id}"), 405, "method"),
        ("GET", "/nothing".to_owned(), 404, "path"),
        ("GET", "/tlog/2/checkpoint".to_owned(), 404, "path"),
        ("GET", format!("/entries/{id}/statement"), 404, "entry"),
        ("GET", "/entries/1/statement".to_owned(), 400, "locator"),
        ("GET", "/tlog/1/checkpoint/1".to_owned(), 404, "checkpoint"),
        ("GET", "/tlog/1/checkpoint/02".to_owned(), 404, "checkpoint"),
        ("GET", "/tlog/1/tile/0/000".to_owned(), 404, "tile"),
        ("GET", "/tlog/1/tile/0/000.p/3".to_owned(), 404, "tile"),
        ("GET", "/tlog/1/tile/entries/000.p/3".to_owned(), 404, "tile"),
        ("GET", "/tlog/1/statements/1".to_owned(), 404, "statements"),
        ("GET", format!("/tlog/1/statements/{}", u64::MAX), 404, "statements"),
        ("GET", "/.well-known/scitt-keysx".to_owned(), 404, "path"),
    ] {
        let reply = server.send(method, &path, &[], b"");
        assert_eq!((reply.status, reply.word().as_str()), (status, word), "{method} {path}");
        assert_eq!(reply.header("allow").is_some(), status == 405, "{method} {path}");
    }
    let page = server.get("/");
    assert!(String::from_utf8_lossy(&page.body).contains("rely on the operator"), "the start page");
}

/// SRV-512, SRV-513, for a service with one key.
#[test]
fn a_receipt_can_be_asked_for_by_its_algorithm() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let headers = [("Content-Type", "application/cose")];
    let statement = log.statement("urn:example:1");
    let reply = server.send("POST", "/entries?alg=-7", &headers, &statement);
    assert_eq!(reply.status, 201, "a registration does not read it");
    let location = reply.header("location").expect("a location");
    let path = location.strip_prefix(LOG).expect("a location in the log");
    assert!(!path.contains('?'), "{path}");
    for (query, status, word) in [
        ("?alg=-49", 200, ""),
        ("?other=1&algx=2", 200, ""),
        ("?alg=-7", 404, "algorithm"),
        ("?alg=ES256", 400, "query"),
        ("?alg=", 400, "query"),
        ("?alg=+49", 400, "query"),
        ("?alg=-49&alg=-49", 400, "query"),
    ] {
        let reply = server.get(&format!("{path}{query}"));
        assert_eq!(reply.status, status, "{query}");
        if status != 200 {
            assert_eq!(reply.word(), word, "{query}");
        }
    }
    let unknown = server.get(&format!("/entries/{}?alg=1&alg=x", "ab".repeat(32)));
    assert_eq!((unknown.status, unknown.word().as_str()), (404, "entry"), "in every case");
}

/// The numbers at which a type, a database or a float ends.
const NUMBERS: [&str; 12] = [
    "0",
    "1",
    "9007199254740992",
    "9223372036854775807",
    "9223372036854775808",
    "18446744073709551615",
    "18446744073709551616",
    "340282366920938463463374607431768211456",
    "-1",
    "-9223372036854775808",
    "-9223372036854775809",
    "",
];

/// No address can stop the service, whatever number is in it.
#[test]
fn every_number_in_every_address_gets_an_answer() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let entry = server.post(&log.statement("urn:example:1"));
    let entry = entry.header("location").and_then(|location| location.strip_prefix(LOG));
    let entry = entry.expect("a location in the log");
    let addresses = [
        "/entries/{}".to_owned(),
        "/entries/{}/statement".to_owned(),
        format!("{entry}?alg={{}}"),
        format!("{entry}/{{}}"),
        "/.well-known/scitt-keys/{}".to_owned(),
        "/tlog/{}/checkpoint".to_owned(),
        "/tlog/1/checkpoint/{}".to_owned(),
        "/tlog/1/statements/{}".to_owned(),
        "/tlog/1/tile/{}/000".to_owned(),
        "/tlog/1/tile/0/{}".to_owned(),
        "/tlog/1/tile/7/{}".to_owned(),
        "/tlog/1/tile/entries/{}".to_owned(),
        "/tlog/1/tile/0/000.p/{}".to_owned(),
        "/tlog/1/tile/entries/{}.p/1".to_owned(),
    ];
    for address in &addresses {
        for number in NUMBERS {
            // As it is, and as a tile path has it.
            for number in [number.to_owned(), tile_number(number)] {
                let path = address.replace("{}", &number);
                let reply = server.get(&path);
                assert!(reply.status < 500, "{path}: {}", reply.head);
            }
        }
    }
    assert_eq!(server.post(&log.statement("urn:example:2")).status, 201, "it still works");
}

/// A number as tlog-tiles writes it, `x001/234` for 1234. Others stay.
fn tile_number(number: &str) -> String {
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return number.to_owned();
    }
    let padded = format!("{}{number}", "0".repeat((3 - number.len() % 3) % 3));
    let groups: Vec<&str> = padded
        .as_bytes()
        .chunks(3)
        .map(|part| std::str::from_utf8(part).expect("digits"))
        .collect();
    let (last, first) = groups.split_last().expect("a group");
    first.iter().map(|group| format!("x{group}/")).chain([(*last).to_owned()]).collect()
}

/// SRV-404.
#[test]
fn the_location_does_not_come_from_the_request() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let headers = [("Content-Type", "application/cose"), ("Host", "evil.example")];
    let reply = server.send("POST", "/entries", &headers, &log.statement("urn:example:1"));
    let location = reply.header("location").expect("a location");
    assert!(location.starts_with("https://log.example/entries/"), "{location}");
}

/// SRV-106.
#[test]
fn a_statement_is_registered_once() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let bytes = log.statement("urn:example:1");
    // Receipts are not a part of what is registered.
    let read = Statement::read(&bytes).expect("a statement");
    let with_receipt = read.cose().with_receipts(&[&b"any"[..]]).expect("a statement");
    let (server, log, id) = (&server, &log, &read.cose().entry());
    let seen: HashSet<(String, u64)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..50)
            .map(|number| if number % 2 == 0 { &bytes } else { &with_receipt })
            .map(|bytes| {
                scope.spawn(move || {
                    let reply = server.post(bytes);
                    assert_eq!(reply.status, 201, "{}", reply.head);
                    let receipt = Receipt::read(&reply.body).expect("a receipt");
                    let key = trusted(log);
                    let verified = receipt.verify(id, &key).expect("valid");
                    let index = verified.unproven_position().leaf_index;
                    (reply.header("location").expect("a location").to_owned(), index)
                })
            })
            .collect();
        threads.into_iter().map(|thread| thread.join().expect("a reply")).collect()
    });
    assert_eq!(seen.len(), 1, "one entry: {seen:?}");
    assert_eq!(scitt_server::verify(log.path(), &[]).expect("a good log").size(), 3, "one entry");
}

fn trusted(log: &Log) -> TrustedLog {
    let pem = std::fs::read_to_string(log.path().join("receipt-key.pem")).expect("the key file");
    let key = SigningKey::from_pkcs8_pem(&pem).expect("the receipt key");
    TrustedLog::with_key(key.public_key().clone())
}

/// SRV-203: the service's own statements come in by `init` only.
#[test]
fn a_statement_of_the_service_is_not_taken_from_outside() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    let sql = "SELECT statement FROM entry WHERE number = 0";
    let policy: Vec<u8> = db.query_row(sql, [], |row| row.get(0)).expect("the policy");
    drop(db);
    assert_eq!(server.post(&policy).status, 201, "it is in the log already");

    let pem = std::fs::read_to_string(log.path().join("operator-key.pem")).expect("the key file");
    let operator = SigningKey::from_pkcs8_pem(&pem).expect("the operator key");
    let old = Statement::read(&policy).expect("the policy");
    let json = old.cose().payload().expect("JSON").to_vec();
    let again = Draft::with_content(old.issuer(), old.subject(), "application/json", json);
    let again = again.expect("a statement").key(operator.public_key()).issued_at(1);
    let unsigned = again.prepare(Algorithm::MlDsa65).expect("a statement");
    let again = unsigned.sign(&operator).expect("a signature");
    assert_eq!(server.post(&again).word(), "content-payload", "a new one");
}

/// SRV-411.
#[test]
fn a_slow_sender_is_cut_off() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let answer = |start: &[u8]| {
        let mut stream = TcpStream::connect(server.address).expect("a connection");
        stream.set_read_timeout(Some(Duration::from_secs(30))).expect("a timeout");
        stream.write_all(start).expect("a part of a request");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("an end");
        String::from_utf8_lossy(&answer).into_owned()
    };
    std::thread::scope(|scope| {
        let head = scope.spawn(|| answer(b"POST /entries HTTP/1.1\r\nHost: log"));
        let body = scope.spawn(|| {
            answer(
                b"POST /entries HTTP/1.1\r\nHost: log.example\r\nContent-Length: 9\r\n\
                  Content-Type: application/cose\r\n\r\n1234",
            )
        });
        let body = body.join().expect("an answer");
        assert!(body.starts_with("HTTP/1.1 408 "), "a slow body: {body}");
        head.join().expect("the connection is closed");
    });
}

/// The standard error of a start that must fail.
fn refused(log: &Log, options: &[&str]) -> String {
    let mut command = program();
    command.arg("serve").arg("--data").arg(log.path()).args(options);
    let output = command.output().expect("it ends");
    assert!(!output.status.success(), "it must not start");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// SRV-410.
#[test]
fn plain_http_stays_on_this_machine_unless_the_risk_is_named() {
    let log = Log::new(Algorithm::MlDsa65);
    let error = refused(&log, &["--listen", "0.0.0.0:0"]);
    assert!(error.contains("not a loopback address"), "{error}");
    let mut command = program();
    command.arg("serve").arg("--data").arg(log.path());
    // An address of documentation: it is allowed, and then cannot be had.
    command.args(["--listen", "192.0.2.1:0", "--insecure-plain-http-on-network"]);
    let output = command.output().expect("it ends");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("INSECURE"), "{error}");
    assert!(!error.contains("not a loopback address"), "{error}");
}

/// SRV-305.
#[test]
fn a_second_process_does_not_start() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let error = refused(&log, &["--listen", "127.0.0.1:0"]);
    assert!(error.contains("another process"), "{error}");
    drop(server);
    log.start();
}

/// SRV-508, SRV-232.
#[test]
fn the_key_file_must_be_private_and_the_right_one() {
    let log = Log::new(Algorithm::MlDsa65);
    let path = log.path().join("receipt-key.pem");
    let mode = |mode| std::fs::set_permissions(&path, Permissions::from_mode(mode)).expect("mode");
    for open in [0o640, 0o604, 0o620, 0o644] {
        mode(open);
        let error = refused(&log, &["--listen", "127.0.0.1:0"]);
        assert!(error.contains("chmod 600"), "{open:o}: {error}");
    }
    mode(0o600);
    std::fs::copy(log.path().join("operator-key.pem"), &path).expect("another key");
    let error = refused(&log, &["--listen", "127.0.0.1:0"]);
    assert!(error.contains("the private key of") && error.contains("is missing"), "{error}");
}

/// SRV-306, with a file system that stops taking data: the files may not grow
/// over a size.
#[test]
fn a_failed_write_ends_the_service() {
    let log = Log::new(Algorithm::MlDsa65);
    let mut command = Command::new("sh");
    // 512 or 1024 bytes a block, whichever shell it is.
    let script =
        "trap '' XFSZ; ulimit -f 400; exec \"$0\" serve --data \"$1\" --listen 127.0.0.1:0";
    command.args(["-c", script, env!("CARGO_BIN_EXE_scitt-server")]).arg(log.path());
    let mut server = Server::run(command).expect("it starts");
    let mut acknowledged = 0;
    let failed = loop {
        let reply = server.post(&log.statement(&format!("urn:example:{acknowledged}")));
        if reply.status != 201 {
            break reply;
        }
        acknowledged += 1;
        assert!(acknowledged < 5_000, "the limit has no effect");
    };
    assert_eq!((failed.status, failed.word().as_str()), (500, "storage"), "not known");
    assert!(!server.child.wait().expect("an end").success(), "it ends with an error");
    let size = scitt_server::verify(log.path(), &[]).expect("a good log").size();
    // The last one can be there or not.
    assert!((2..=3).contains(&(size - acknowledged)), "{acknowledged} of {size}");
    log.start();
}

/// SRV-908, and what `init` says to do next.
#[test]
fn the_program_says_what_it_is() {
    for (arguments, words) in [
        (&["--help"][..], "sends no checkpoints of its log to witnesses"),
        (&["init", "--help"], "This version cannot remove any"),
    ] {
        let help = program().args(arguments).output().expect("help").stdout;
        let help = String::from_utf8(help).expect("a text");
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(words), "{arguments:?}: {help}");
    }
    let directory = Directory::new();
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let file = directory.path().join("issuer.pem");
    std::fs::write(&file, key.public_key().to_pem()).expect("a key file");
    let data = directory.path().join("log");
    let init = || {
        let mut command = program();
        command.args(["init", "--url", "http://127.0.0.1:8080", "--name", "https://log.example"]);
        command.args(["--issuer", ISSUER]).arg(&file);
        command.arg("--data").arg(&data).output().expect("it ends")
    };
    let output = init();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(text.contains("operator-key.pem"), "{text}");
    let warnings = String::from_utf8_lossy(&output.stderr);
    assert!(warnings.contains("same file system"), "the default is beside the log: {warnings}");
    for (name, expected) in [("", 0o700), ("receipt-key.pem", 0o600), ("operator-key.pem", 0o600)] {
        let mode = data.join(name).metadata().expect("a file").permissions().mode();
        assert_eq!(mode & 0o777, expected, "the mode of {name}");
    }
    let read = |name| std::fs::read_to_string(data.join(name)).expect("a key file");
    let private = SigningKey::from_pkcs8_pem(&read("receipt-key.pem")).expect("the receipt key");
    let public = PublicKey::from_pem(&read("receipt-public-key.pem")).expect("its public key");
    assert_eq!(private.public_key(), &public, "one belongs to the other");
    let before = std::fs::read(data.join("receipt-key.pem")).expect("a key");
    assert!(!init().status.success(), "a log is not written over");
    assert_eq!(std::fs::read(data.join("receipt-key.pem")).expect("a key"), before, "unchanged");
    let verify = program().args(["verify", "--data"]).arg(&data).output().expect("it ends");
    let text = String::from_utf8_lossy(&verify.stdout);
    assert!(text.starts_with("ok: https://log.example, 2 entries"), "{text}");
}
