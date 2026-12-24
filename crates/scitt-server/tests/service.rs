// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The running program, used with the client of the library `scitt`.

mod common;

use std::collections::HashSet;
use std::fs::Permissions;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ciborium::Value;
use common::{Directory, ISSUER, LOG, Log, Server, draft, program, sign};
use scitt::client::{
    Action, Event, FetchedKeys, Method, Now, Options, Outcome, Registration, Response, ServiceUrl,
};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{Receipt, SubjectMatch, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm, Statement};
use scitt_server::{
    Change, PolicyChanges, Service, Setup, WitnessAccess, init, next_policy, read_private_key,
    serve, sign_change,
};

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

/// Lets the issuer of `log` use subjects with this start only. That is entry 2.
fn limit_subjects(log: &Log, prefix: &str) {
    let json = next_policy(log.path(), &PolicyChanges::default()).expect("the policy");
    let mut policy: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    policy["issuers"][0]["sub_prefixes"] = serde_json::json!([prefix]);
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = sign_change(Change::Policy, policy.to_string().as_bytes(), &key);
    let signed = signed.expect("a policy");
    scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        Change::Policy,
        signed.statement(),
    )
    .expect("an entry");
}

/// SRV-101: each request breaks one rule and, as far as that is possible, all
/// that are checked after it. SRV-107: none changes the log.
#[test]
fn the_first_broken_rule_gives_the_answer() {
    let log = Log::new(Algorithm::MlDsa65);
    limit_subjects(&log, "urn:");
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
        ("subject", 400, cose, strange(certified(draft(ISSUER, "other:y")))),
        ("chain", 400, cose, strange(certified(draft(ISSUER, "urn:y")))),
        ("algorithm", 400, cose, strange(draft(ISSUER, "urn:y"))),
        ("key", 400, cose, sign(&stranger, draft(ISSUER, "urn:y").key(stranger.public_key()))),
        ("signature", 400, "application/scitt-statement+cose; a=b", bad_signature),
    ] {
        let reply = server.send("POST", "/entries", &[("Content-Type", kind)], &body);
        assert_eq!((reply.word().as_str(), reply.status), (word, status), "{word}");
    }
    assert_eq!(scitt_server::verify(log.path(), &[]).expect("a good log").size(), 3, "unchanged");
}

/// A statement of the issuer of `log` with one more protected header. The
/// library writes no such statement, so it is put together here.
fn with_header(log: &Log, label: i64, value: Value) -> Vec<u8> {
    let read = |bytes: &[u8]| ciborium::from_reader::<Value, _>(bytes).expect("CBOR");
    let write = |value: &Value| {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).expect("CBOR");
        bytes
    };
    let Value::Tag(18, message) = read(&log.statement("urn:example:1")) else { panic!("a tag") };
    let Ok([protected, unprotected, payload, _]) =
        <[Value; 4]>::try_from(message.into_array().expect("an array"))
    else {
        panic!("four parts")
    };
    let mut headers = read(protected.as_bytes().expect("the headers"));
    headers.as_map_mut().expect("a map").push((label.into(), value));
    let protected = Value::Bytes(write(&headers));
    let signed = ["Signature1".into(), protected.clone(), Value::Bytes(vec![]), payload.clone()];
    let signature = log.issuer.sign(&write(&Value::Array(signed.into()))).expect("a signature");
    let message = vec![protected, unprotected, payload, Value::Bytes(signature)];
    write(&Value::Tag(18, Box::new(Value::Array(message))))
}

/// SRV-211, SRV-213: with a key that the policy names, no root and a good signature,
/// only the certificate is the reason.
#[test]
fn a_statement_that_names_a_certificate_is_refused() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let hash = Value::Array(vec![(-16).into(), Value::Bytes(vec![7; 32])]);
    for (what, label, value) in
        [("x5t alone", 34, hash), ("x5chain", 33, Value::Bytes(b"a certificate".to_vec()))]
    {
        let statement = with_header(&log, label, value);
        let read = Statement::read(&statement).expect(what);
        let _verified = read.verify(log.issuer.public_key()).expect("a good signature");
        let reply = server.post(&statement);
        assert_eq!((reply.status, reply.word().as_str()), (400, "chain"), "{what}");
    }
    let known = with_header(&log, 16, "a type".into());
    assert_eq!(server.post(&known).status, 201, "another header is no reason");
}

/// SRV-104: what comes with a statement does not decide.
#[test]
fn headers_of_the_request_do_not_decide() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let stranger = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let refused = sign(&stranger, draft(ISSUER, "urn:y").key(stranger.public_key()));
    for (number, header) in [
        None,
        Some(("Authorization", "Bearer secret")),
        Some(("Authorization", "Basic b3BlcmF0b3I6")),
        Some(("Cookie", "session=1")),
        Some(("X-Api-Key", "secret")),
        Some(("X-Forwarded-For", "127.0.0.1")),
        Some(("Forwarded", "for=192.0.2.1;proto=http")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut headers = vec![("Content-Type", "application/cose")];
        headers.extend(header);
        let good = log.statement(&format!("urn:example:{number}"));
        let reply = server.send("POST", "/entries", &headers, &good);
        assert_eq!(reply.status, 201, "a good statement with {header:?}");
        let reply = server.send("POST", "/entries", &headers, &refused);
        assert_eq!((reply.status, reply.word().as_str()), (400, "key"), "with {header:?}");
    }
}

/// SRV-215: whatever address a statement names, the service does not go there.
#[test]
fn nothing_is_fetched_to_decide_on_a_statement() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    listener.set_nonblocking(true).expect("a setting");
    let address = listener.local_addr().expect("an address");
    let names = ["http", "https"].map(|scheme| format!("{scheme}://{address}/issuer"));
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let log = Log::with(|setup| {
        names.iter().fold(setup, |setup, name| setup.issuer(name, issuer.public_key().clone()))
    });
    let server = log.start();
    let stranger = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    for name in &names {
        let subject = format!("{name}/subject");
        let known = sign(&issuer, draft(name, &subject).key(issuer.public_key()));
        assert_eq!(server.post(&known).status, 201, "{name}");
        let key = sign(&stranger, draft(name, &subject).key(stranger.public_key()));
        assert_eq!(server.post(&key).word(), "key", "{name}");
        let other = format!("{name}/other");
        let unknown = sign(&stranger, draft(&other, &subject).key(stranger.public_key()));
        assert_eq!(server.post(&unknown).word(), "issuer", "{other}");
        // `x5u`, the address of a certificate, and that of the payload.
        for label in [35, 260] {
            let reply = server.post(&with_header(&log, label, name.as_str().into()));
            assert_eq!(reply.word(), "header-not-allowed", "{label}: {name}");
        }
    }
    let visit = listener.accept().expect_err("nobody has connected");
    assert_eq!(visit.kind(), std::io::ErrorKind::WouldBlock, "{visit}");
}

/// SRV-412: without these headers a browser does not send a statement for a
/// page of another origin. The one kind that it sends without asking first has
/// another media type.
#[test]
fn a_page_of_another_origin_cannot_register() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let statement = log.statement("urn:example:1");
    let origin = ("Origin", "https://evil.example");
    let asked = [
        origin,
        ("Access-Control-Request-Method", "POST"),
        ("Access-Control-Request-Headers", "content-type"),
    ];
    for (what, status, reply) in [
        ("asking first", 405, server.send("OPTIONS", "/entries", &asked, b"")),
        ("a form", 415, {
            server.send("POST", "/entries", &[origin, ("Content-Type", "text/plain")], &statement)
        }),
        ("a statement", 201, {
            let kind = ("Content-Type", "application/cose");
            server.send("POST", "/entries", &[origin, kind], &statement)
        }),
    ] {
        assert_eq!(reply.status, status, "{what}");
        let head = reply.head.to_ascii_lowercase();
        assert!(!head.contains("access-control-"), "{what}: {head}");
    }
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
        let threads: Vec<_> = (0..100)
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
    for listen in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0"] {
        let error = refused(&log, &["--listen", listen]);
        for way in ["scitt-server cert create", "--tls-cert ./tls/cert.pem"] {
            assert!(error.contains(way), "{listen}: {error}");
        }
        // The way for a proxy is one that this address can go.
        let is_network = listen.starts_with("0.0.0.0");
        let here = "  --plain-http --listen 127.0.0.1:8080";
        assert_eq!(error.contains(here), !is_network, "{listen}: {error}");
        let elsewhere = "  --insecure-plain-http-on-network";
        assert_eq!(error.contains(elsewhere), is_network, "{listen}: {error}");
    }
    let error = refused(&log, &["--listen", "0.0.0.0:0", "--plain-http"]);
    assert!(error.contains("not a loopback address"), "{error}");
    let both = ["--plain-http", "--tls-cert", "cert.pem", "--tls-key", "key.pem"];
    assert!(refused(&log, &both).contains("cannot be used with"));
    let mut command = program();
    command.arg("serve").arg("--data").arg(log.path());
    // An address of documentation: it is allowed, and then cannot be had.
    command.args(["--listen", "192.0.2.1:0", "--insecure-plain-http-on-network"]);
    let output = command.output().expect("it ends");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("INSECURE"), "{error}");
    assert!(!error.contains("not a loopback address"), "{error}");
}

/// SRV-410, for a program that uses the library.
#[test]
fn the_library_serves_plain_http_only_if_it_is_named() {
    let log = Log::new(Algorithm::MlDsa65);
    let plain = || scitt_server::Options::default().plain_http();
    let refused = |address: &str, options: scitt_server::Options| {
        let service = Service::open(log.path()).expect("a service");
        let listener = TcpListener::bind(address).expect("a port");
        // One that starts all the same is not waited for.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(serve(service, listener, options)));
        let ended = receiver.recv_timeout(Duration::from_secs(20)).expect("it ends");
        ended.expect_err("no start").to_string()
    };
    let error = refused("127.0.0.1:0", scitt_server::Options::default());
    assert!(error.contains("no certificate"), "{error}");
    let error = refused("0.0.0.0:0", plain());
    assert!(error.contains("loopback address only"), "{error}");
    let metrics = TcpListener::bind("0.0.0.0:0").expect("a port");
    let error = refused("127.0.0.1:0", plain().metrics(metrics));
    assert!(error.contains("metrics are served on a loopback address"), "{error}");
}

/// SRV-902.
#[test]
fn a_wrong_setting_stops_the_start() {
    let log = Log::new(Algorithm::MlDsa65);
    let start = |options: &[&str]| {
        let errors = log.beside("errors");
        let mut command = program();
        command
            .args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"])
            .arg(log.path())
            .args(options);
        let file = std::fs::File::create(&errors).expect("a file");
        // One that starts all the same is stopped, and not waited for.
        let started = Server::run_with(command, file.into()).is_ok();
        (started, std::fs::read_to_string(&errors).expect("the output"))
    };
    let (started, errors) = start(&["--min-free-disk", "1", "--metrics", "127.0.0.1:0"]);
    assert!(started, "the right settings: {errors}");
    for (options, named) in [
        (&["--no-such-setting"][..], "--no-such-setting"),
        (&["--min-free-disc", "1"], "--min-free-disc"),
        (&["--min-free-disk", "much"], "--min-free-disk"),
        (&["--min-free-disk", "0.5"], "--min-free-disk"),
        (&["--min-free-disk", "4294967296"], "--min-free-disk"),
        (&["--min-free-disk"], "--min-free-disk"),
        (&["--min-free-disk", "1", "--min-free-disk", "2"], "--min-free-disk"),
        (&["--metrics", "9090"], "--metrics"),
        (&["--insecure-plain-http-on-network=maybe"], "--insecure-plain-http-on-network"),
        (&["--allow-classical-tls"], "--tls-cert"),
        (&["something"], "unexpected argument"),
    ] {
        let (started, errors) = start(options);
        assert!(!started, "{options:?}");
        assert!(errors.contains(named), "{options:?}: {errors}");
    }
}

/// SRV-305.
#[test]
fn a_second_process_does_not_start() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let error = refused(&log, &["--plain-http", "--listen", "127.0.0.1:0"]);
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
        let error = refused(&log, &["--plain-http", "--listen", "127.0.0.1:0"]);
        assert!(error.contains("chmod 600"), "{open:o}: {error}");
    }
    mode(0o600);
    std::fs::copy(log.path().join("operator-key.pem"), &path).expect("another key");
    let error = refused(&log, &["--plain-http", "--listen", "127.0.0.1:0"]);
    assert!(error.contains("the private key of") && error.contains("is missing"), "{error}");
}

/// SRV-306, with a file system that stops taking data: the files may not grow
/// over a size.
#[test]
fn a_failed_write_ends_the_service() {
    let log = Log::new(Algorithm::MlDsa65);
    let mut command = Command::new("sh");
    // 512 or 1024 bytes a block, whichever shell it is.
    let script = "trap '' XFSZ; ulimit -f 400; exec \"$0\" serve --data \"$1\" --plain-http --listen 127.0.0.1:0";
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
        (&["--help"][..], "has no witnesses unless its policy names them"),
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
        command.args(["init", "--url", "https://localhost:8443", "--name", "https://log.example"]);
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

/// As many issuers as fit into one policy: each start and each statement finds
/// the one it needs.
#[test]
fn a_policy_can_have_a_thousand_issuers() {
    let directory = Directory::new();
    let data = directory.path().join("log");
    let keys: Vec<SigningKey> =
        (0..1000).map(|_| SigningKey::generate(KeyType::MlDsa65).expect("a key")).collect();
    let name = |number: usize| format!("https://issuer-{number}.example");
    let setup = keys.iter().enumerate().fold(Setup::new(LOG), |setup, (number, key)| {
        setup.issuer(&name(number), key.public_key().clone())
    });
    init(&data, &setup).expect("a log");
    let service = Service::open(&data).expect("the log");
    let statement = |number: usize, key: &SigningKey| {
        let digest = HashAlgorithm::Sha256.digest(b"content");
        let draft = Draft::hash_envelope(&name(number), "urn:x", HashAlgorithm::Sha256, &digest);
        let unsigned = draft.expect("a statement").key(key.public_key());
        unsigned.prepare(Algorithm::MlDsa65).expect("a statement").sign(key).expect("a signature")
    };
    for number in [0, 500, 999] {
        service.register(&statement(number, &keys[number])).expect("a listed issuer");
    }
    let error = service.register(&statement(1, &keys[2])).expect_err("the key of another");
    assert!(error.to_string().contains("key: "), "{error}");
    let error = service.register(&statement(1000, &keys[2])).expect_err("not listed");
    assert!(error.to_string().contains("issuer: "), "{error}");
}
