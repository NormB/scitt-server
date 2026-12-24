// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A log and the witnesses that its policy names: those of this program, and one
//! that does what no witness should.

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ciborium::Value;
use common::witness::{TestWitness, metric, wait_until};
use common::{Directory, Log, Server, certificate, program};
use rusqlite::OptionalExtension as _;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::KeyType;
use scitt::log_proof::LogProof;
use scitt::policy::Policy;
use scitt::signer::SigningKey;
use scitt::statement::CoseStatement;
use scitt::tree;
use scitt_server::{
    Change, PolicyChanges, Service, WitnessAccess, next_policy, read_private_key, sign_change,
};

const STUB: &str = "s.example";
/// The witnesses here have no TLS, unless a test says so.
const PLAIN: &str = "--allow-http-to-witnesses";
const ORIGIN: &str = "log.example/tlog/1";

/// How a stub answers a request for its signature.
#[derive(Clone, Copy)]
enum Mode {
    /// As it should.
    Sign,
    /// With a time that is so many seconds from now.
    SignAt(i64),
    /// With a good signature on another root.
    OtherRoot,
    /// With a signature that does not verify.
    Forged,
    /// Not at all.
    Silent,
    /// With this status and body.
    Status(u16, &'static str),
}

struct State {
    mode: Mode,
    /// What it shows of the log.
    shown: Option<String>,
    /// It has no address where it shows anything.
    hides: bool,
    /// How often somebody asked for what it shows.
    questions: u32,
    /// The bodies that it got.
    requests: Vec<String>,
}

/// A witness of which the test says what it does.
struct Stub {
    address: SocketAddr,
    is_tls: bool,
    line: KeyLine,
    key: Arc<SigningKey>,
    state: Arc<Mutex<State>>,
}

fn seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock").as_secs()
}

/// `note` with a signature by `key`, and that line alone.
fn cosign(
    note: &SignedCheckpoint,
    line: &KeyLine,
    key: &SigningKey,
    time: u64,
) -> (SignedCheckpoint, String) {
    let signature = key.sign(&note.checkpoint().to_be_signed(line, time)).expect("a signature");
    let mut signed = note.clone();
    signed.add_signature(line, time, &signature).expect("a line");
    let text = signed.to_string();
    let last = text.trim_end().rsplit('\n').next().expect("a line");
    (signed, format!("{last}\n"))
}

impl Stub {
    fn new(mode: Mode) -> Self {
        Self::with(mode, KeyType::MlDsa44, None)
    }

    fn with(mode: Mode, key_type: KeyType, tls: Option<Arc<rustls::ServerConfig>>) -> Self {
        Self::named(STUB, mode, key_type, tls)
    }

    fn named(
        name: &str,
        mode: Mode,
        key_type: KeyType,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        let kind = match key_type {
            KeyType::MlDsa44 => SignatureType::MlDsa44Cosignature,
            _ => SignatureType::Ed25519Cosignature,
        };
        let key = Arc::new(SigningKey::generate(key_type).expect("a key"));
        let line = KeyLine::new(name, kind, key.public_key().clone()).expect("a key line");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let state = Arc::new(Mutex::new(State {
            mode,
            shown: None,
            hides: false,
            questions: 0,
            requests: Vec::new(),
        }));
        let stub = Self {
            address,
            is_tls: tls.is_some(),
            line: line.clone(),
            key: Arc::clone(&key),
            state,
        };
        let state = Arc::clone(&stub.state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("a connection");
                let (state, line) = (Arc::clone(&state), line.clone());
                let (key, tls) = (Arc::clone(&key), tls.clone());
                std::thread::spawn(move || {
                    // The log can close the connection at any time.
                    let _ = match tls {
                        None => serve(&mut stream, &state, &line, &key),
                        Some(tls) => {
                            let mut tls = rustls::ServerConnection::new(tls).expect("a server");
                            let mut stream = rustls::Stream::new(&mut tls, &mut stream);
                            serve(&mut stream, &state, &line, &key)
                        }
                    };
                });
            }
        });
        stub
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("the state")
    }

    fn url(&self) -> String {
        format!("{}://{}/sub", if self.is_tls { "https" } else { "http" }, self.address)
    }

    /// The policy with this witness alone.
    fn policy(&self) -> String {
        format!("witness s {} {}\nquorum s\n", self.line, self.url())
    }

    /// The log signs its checkpoints with this.
    fn log(&self) -> Log {
        Log::with(|setup| setup.witnesses(&self.policy()))
    }

    /// The checkpoint with its signature.
    fn sign(&self, note: &SignedCheckpoint) -> String {
        cosign(note, &self.line, &self.key, seconds()).0.to_string()
    }

    /// The size of the checkpoint that it shows.
    fn shown_size(&self) -> u64 {
        let state = self.state();
        state.shown.as_ref().map_or(0, |note| read(note.as_bytes()).checkpoint().size())
    }
}

fn read(note: &[u8]) -> SignedCheckpoint {
    SignedCheckpoint::read(note).expect("a checkpoint")
}

fn serve(
    stream: &mut (impl Read + Write),
    state: &Mutex<State>,
    line: &KeyLine,
    key: &SigningKey,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_lowercase();
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")?.parse().ok());
    let mut body = vec![0; length.unwrap_or(0)];
    stream.read_exact(&mut body)?;
    let mut state = state.lock().expect("the state");
    let (status, answer) = if matches!(state.mode, Mode::Silent) {
        drop(state);
        std::thread::sleep(Duration::from_secs(120));
        return Ok(());
    } else if head.starts_with("get ") {
        let path = scitt::witness::monitoring_path(ORIGIN);
        state.questions += 1;
        let hides = state.hides;
        let known = state
            .shown
            .clone()
            .filter(|_| !hides)
            .filter(|_| head.starts_with(&format!("get /sub{path} ")));
        known.map_or_else(|| (404, String::new()), |note| (200, note))
    } else {
        assert!(head.starts_with("post /sub/add-checkpoint "), "{head}");
        let body = String::from_utf8(body).expect("a text");
        let (_, note) = body.split_once("\n\n").expect("a proof and a note");
        let note = read(note.as_bytes());
        state.requests.push(body);
        let time = seconds();
        match state.mode {
            Mode::Sign => {
                let (signed, line) = cosign(&note, line, key, time);
                state.shown = Some(signed.to_string());
                (200, line)
            }
            Mode::SignAt(offset) => {
                (200, cosign(&note, line, key, time.saturating_add_signed(offset)).1)
            }
            Mode::OtherRoot => {
                let size = note.checkpoint().size();
                let other = Checkpoint::new(ORIGIN, size, [7; 32]).expect("a checkpoint");
                (200, cosign(&SignedCheckpoint::new(other), line, key, time).1)
            }
            Mode::Forged => {
                let (_, line) = cosign(&note, line, key, time);
                let at = line.len() - 20;
                let other = if line.as_bytes()[at] == b'A' { "B" } else { "A" };
                (200, [&line[..at], other, &line[at + 1..]].concat())
            }
            Mode::Status(status, body) => (status, body.to_owned()),
            Mode::Silent => return Ok(()),
        }
    };
    let length = answer.len();
    let more = "Location: https://other.example/\r\nConnection: close";
    write!(stream, "HTTP/1.1 {status} X\r\n{more}\r\nContent-Length: {length}\r\n\r\n{answer}")?;
    stream.flush()
}

/// An address that leads to a program that can start later, and again: a free
/// port could be taken by somebody else before that.
struct Door {
    address: SocketAddr,
    behind: Arc<Mutex<Option<SocketAddr>>>,
}

impl Door {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let behind = Arc::new(Mutex::new(None));
        let door = Self { address, behind: Arc::clone(&behind) };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("a connection");
                let to = *behind.lock().expect("the address");
                // Without a program behind it, the connection just ends.
                let Some(Ok(other)) = to.map(TcpStream::connect) else { continue };
                for (from, to) in [(&stream, &other), (&other, &stream)] {
                    let from = from.try_clone().expect("the connection");
                    let to = to.try_clone().expect("the connection");
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut &from, &mut &to);
                        let _ = to.shutdown(Shutdown::Write);
                    });
                }
            }
        });
        door
    }

    fn lead_to(&self, server: &Server) {
        *self.behind.lock().expect("the address") = Some(server.address);
    }
}

/// A witness of this program at an address of its own.
struct Real {
    witness: TestWitness,
    door: Door,
}

impl Real {
    fn new(name: &str) -> Self {
        Self { witness: TestWitness::named(name), door: Door::new() }
    }

    /// The line of a policy.
    fn line(&self, name: &str) -> String {
        format!("witness {name} {} http://{}\n", self.witness.keys[0], self.door.address)
    }

    /// Lets it know the log, at this URL.
    fn know(&self, log: &Log, url: &str) {
        let line = format!("log {} {url}\n", keys_of(log)[0]);
        std::fs::write(self.witness.beside("logs"), line).expect("a file");
    }

    fn start(&self) -> Server {
        let mut command = program();
        command.args([
            "witness",
            "serve",
            "--plain-http",
            "--allow-http-to-logs",
            "--listen",
            "127.0.0.1:0",
            "--data",
        ]);
        command.arg(self.witness.data()).args(["--metrics", "127.0.0.1:0", "--logs"]);
        command.arg(self.witness.beside("logs"));
        let server = self.witness.start_with(command);
        self.door.lead_to(&server);
        server
    }
}

fn keys_of(log: &Log) -> Vec<KeyLine> {
    let keys = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    keys.expect("the keys").lines().map(|line| line.parse().expect("a key line")).collect()
}

fn serving(log: &Log, options: &[&str]) -> Command {
    let mut command = program();
    command.args(["serve", "--metrics", "127.0.0.1:0", "--witness-interval", "1", "--data"]);
    command.arg(log.path());
    if !options.contains(&"--witness-ca") {
        command.arg(PLAIN);
    }
    command.args(["--plain-http", "--listen", "127.0.0.1:0"]);
    command.args(options);
    command
}

/// Starts the log. What it says is in a file beside it.
fn start(log: &Log, options: &[&str]) -> Server {
    let errors = std::fs::File::create(log.beside("errors")).expect("a file");
    let started = Server::run_with(serving(log, options), errors.into());
    started.unwrap_or_else(|error| panic!("{error}: {}", said(log)))
}

fn said(log: &Log) -> String {
    std::fs::read_to_string(log.beside("errors")).expect("the output")
}

/// Registers one more statement, and waits for the witnesses to be asked first.
/// Returns the size that the receipt proves.
fn register(log: &Log, server: &Server, subject: &str) -> u64 {
    send(log, server, &log.statement(subject))
}

fn send(log: &Log, server: &Server, statement: &[u8]) -> u64 {
    let mut reply = server.post(statement);
    let begin = Instant::now();
    while reply.status == 503 && begin.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
        reply = server.post(statement);
    }
    assert_eq!(reply.status, 201, "{}{}", reply.head, said(log));
    tree_size(&reply.body)
}

fn tree_size(receipt: &[u8]) -> u64 {
    let receipt: Value = ciborium::from_reader(receipt).expect("a receipt");
    let member = |map: &Value, label: i64| {
        let found = map.as_map().expect("a map").iter().find(|(key, _)| *key == label.into());
        found.expect("the label").1.clone()
    };
    let parts = receipt.as_tag().expect("a tag").1.as_array().expect("COSE_Sign1").clone();
    let proofs = member(&member(&parts[1], 396), -1);
    let proof = proofs.as_array().expect("proofs")[0].as_bytes().expect("a proof").clone();
    let proof: Value = ciborium::from_reader(proof.as_slice()).expect("a proof");
    let size = proof.as_array().expect("a proof")[0].as_integer().expect("a size");
    size.try_into().expect("a size")
}

/// The size of a checkpoint that the log serves, and who has signed it.
fn served(server: &Server, name: &str) -> Option<(u64, Vec<String>)> {
    let reply = server.get(&format!("/tlog/1/checkpoint{name}"));
    if reply.status == 404 {
        assert_eq!(reply.word(), "checkpoint");
        return None;
    }
    let text = String::from_utf8(reply.body).expect("a text");
    let lines = text.lines().filter_map(|line| line.strip_prefix("\u{2014} "));
    let names = lines.map(|line| line.split(' ').next().unwrap_or_default().to_owned()).collect();
    Some((read(text.as_bytes()).checkpoint().size(), names))
}

fn of_witness(server: &Server, metric_name: &str, key: &KeyLine) -> f64 {
    let line = key.to_string();
    let id = line.split('+').nth(1).expect("an id");
    metric(server, &format!("scitt_{metric_name}{{witness=\"{}\",key=\"{id}\"}}", key.name()))
}

fn is(value: f64, expected: f64) -> bool {
    (value - expected).abs() < 0.5
}

fn read_only(server: &Server, reason: &str) -> bool {
    is(metric(server, &format!("scitt_read_only{{reason=\"{reason}\"}}")), 1.0)
}

/// SRV-502, SRV-602, SRV-606, SRV-608, SRV-609: two witnesses of this program,
/// which both have to sign.
#[test]
fn a_quorum_is_reached_lost_and_reached_again() {
    let (one, two) = (Real::new("w.example"), Real::new("v.example"));
    let policy = format!("{}{}group both all w v\nquorum both\n", one.line("w"), two.line("v"));
    let log = Log::with(|setup| setup.witnesses(&policy));
    one.know(&log, "");
    two.know(&log, "");
    let first = one.start();
    let server = start(&log, &["--quorum-warning", "1"]);
    let statement = log.statement("urn:example:1");
    assert_eq!(send(&log, &server, &statement), 3, "no quorum yet: the newest");
    wait_until("one signs", || {
        served(&server, "/newest").is_some_and(|(_, names)| names == [ORIGIN, "w.example"])
    });
    assert_eq!(served(&server, ""), None, "one is not enough");
    wait_until("the operator hears it", || said(&log).contains("NO QUORUM: "));

    let second = two.start();
    let both = [ORIGIN, "w.example", "v.example"].map(str::to_owned).to_vec();
    wait_until("both sign", || served(&server, "") == Some((3, both.clone())));
    wait_until("and that", || said(&log).contains("QUORUM: enough witnesses sign again"));
    assert_eq!(served(&server, "/3"), served(&server, ""), "the same");
    assert!(served(&server, "/2").is_some(), "the older one is kept");

    drop(second);
    assert_eq!(register(&log, &server, "urn:example:2"), 4, "nothing else covers it");
    wait_until("one signs", || {
        served(&server, "/newest").is_some_and(|(size, names)| size == 4 && names.len() == 2)
    });
    assert_eq!(served(&server, "").map(|found| found.0), Some(3), "the newest with a quorum");
    let receipt = |entry| server.get(&format!("/entries/{}", log.entry(entry))).body;
    assert_eq!((tree_size(&receipt(2)), tree_size(&receipt(3))), (3, 4), "SRV-502");
    let again = send(&log, &server, &statement);
    assert_eq!(again, 3, "the same for a statement that comes again");
    let key = &one.witness.keys[0];
    assert!(is(of_witness(&server, "cosignature_size", key), 4.0));
    let key = &two.witness.keys[0];
    assert!(is(of_witness(&server, "cosignature_size", key), 3.0));
    assert!(of_witness(&server, "cosignature_failures_total", key) >= 1.0);
    // An `f64` holds the seconds exactly.
    let now = Duration::from_secs(seconds()).as_secs_f64();
    assert!(
        (now - of_witness(&server, "cosignature_timestamp_seconds", key)).abs() < 60.0,
        "a time"
    );
    assert!(is(metric(&server, "scitt_quorum_size"), 3.0));

    // All of that is on the disk.
    drop(server);
    let server = start(&log, &[]);
    assert_eq!(served(&server, "").map(|found| found.0), Some(3), "after a restart");
    let _second = two.start();
    wait_until("both sign", || served(&server, "") == Some((4, both.clone())));
    drop((server, first));
    assert_eq!(scitt_server::verify(log.path(), &[]).expect("a good log").size(), 4);
}

/// SRV-431.
#[test]
fn a_proof_is_for_the_checkpoint_that_enough_witnesses_signed() {
    let stub = Stub::new(Mode::Sign);
    let log = stub.log();
    let server = start(&log, &[]);
    let trusted = format!("log {}\n{}", keys_of(&log)[0], stub.policy());
    let trusted = Policy::read(trusted.as_bytes()).expect("a policy");
    let proof = |number: u64| server.get(&format!("/entries/{}/tlog-proof", log.entry(number)));
    assert_eq!(register(&log, &server, "urn:example:1"), 3);
    let check = |number: u64, size: u64| {
        let reply = proof(number);
        assert_eq!(reply.status, 200, "{}", reply.head);
        assert_eq!(reply.header("content-type"), Some("text/plain; charset=utf-8"));
        let read = LogProof::read(&reply.body).expect("a proof");
        assert_eq!(read.unverified_extra(), None);
        let statement = server.get(&format!("/entries/{}/statement", log.entry(number))).body;
        let entry = CoseStatement::read(&statement).expect("a statement").entry();
        let proven = read.verify(&entry, &trusted).expect("it verifies");
        assert_eq!(proven.leaf_index, Some(number));
        assert_eq!(proven.checkpoint.verified().checkpoint().size(), size);
    };
    wait_until("the witness signs", || served(&server, "").is_some_and(|(size, _)| size == 3));
    // Those of the service itself, too.
    (0..3).for_each(|number| check(number, 3));

    stub.state().mode = Mode::Silent;
    assert_eq!(register(&log, &server, "urn:example:2"), 4);
    let reply = proof(3);
    assert_eq!((reply.status, reply.body.len()), (204, 0), "{}", reply.head);
    assert_eq!(reply.header("retry-after"), Some("10"));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    check(2, 3);
    stub.state().mode = Mode::Sign;
    wait_until("the witness signs", || served(&server, "").is_some_and(|(size, _)| size == 4));
    (0..4).for_each(|number| check(number, 4));

    for (path, status, word) in [
        (format!("/entries/{}/tlog-proof", "0".repeat(64)), 404, "entry"),
        ("/entries/0/tlog-proof".to_owned(), 400, "locator"),
        (format!("/entries/{}/tlog-proof/", log.entry(2)), 400, "locator"),
        (format!("/entries/{}/tlog-proof/statement", log.entry(2)), 400, "locator"),
    ] {
        let reply = server.get(&path);
        assert_eq!((reply.status, reply.word().as_str()), (status, word), "{path}");
    }
}

/// SRV-431: a checkpoint that is gone does not end the service.
#[test]
fn a_missing_checkpoint_costs_the_proofs_only() {
    for (damage, what) in [
        ("DELETE FROM checkpoint", "is missing"),
        ("UPDATE checkpoint SET note = x'78'", "the checkpoint of size"),
    ] {
        let log = Log::with(|setup| setup);
        let server = start(&log, &[]);
        let database = rusqlite::Connection::open(log.database()).expect("the database");
        database.execute(damage, []).expect("the damage");
        drop(database);
        for _ in 0..3 {
            let reply = server.get(&format!("/entries/{}/tlog-proof", log.entry(1)));
            assert_eq!((reply.status, reply.word().as_str()), (500, "damaged"), "{}", reply.head);
        }
        let entry = server.get(&format!("/entries/{}/statement", log.entry(1)));
        assert_eq!(entry.status, 200, "the service goes on");
        assert!(is(metric(&server, "scitt_refusals_total{reason=\"damaged\"}"), 3.0));
        let said = said(&log);
        assert_eq!(said.matches("DAMAGED DATABASE").count(), 1, "{said}");
        assert!(said.contains(what), "{said}");
    }
}

/// SRV-603, SRV-605, SRV-606: what a witness cannot do.
#[test]
fn a_wrong_answer_is_not_stored_and_stops_nothing() {
    let far = "9000000000000000000\n";
    let oversized: &'static str = Box::leak("x".repeat(300_000).into_boxed_str());
    let cases = [
        ("an error", Mode::Status(500, ""), "the status is 500"),
        ("an unknown log", Mode::Status(404, ""), "the status is 404"),
        ("a refusal", Mode::Status(403, ""), "the status is 403"),
        ("a redirect", Mode::Status(302, ""), "the status is 302"),
        ("another root", Mode::OtherRoot, "its signature cannot be used"),
        ("a forged signature", Mode::Forged, "its signature cannot be used"),
        ("nothing", Mode::Status(200, ""), "the last line has no end"),
        ("too much", Mode::Status(200, oversized), "length limit exceeded"),
        ("no signature line", Mode::Status(200, "nothing\n"), "its signature cannot be used"),
        ("an old time", Mode::SignAt(-2 * 3600), "the time in its signature is more"),
        ("a time to come", Mode::SignAt(2 * 3600), "the time in its signature is more"),
        ("an invented size", Mode::Status(409, far), "goes on unless it shows them"),
        ("no size", Mode::Status(409, "x"), "409 without a size"),
        ("409 for ever", Mode::Status(409, "1\n"), "409 again"),
        ("another tree", Mode::Status(422, ""), "it refuses the proof"),
    ];
    std::thread::scope(|threads| {
        for (what, mode, expected) in cases {
            threads.spawn(move || {
                let stub = Stub::new(mode);
                let log = stub.log();
                let server = start(&log, &[]);
                register(&log, &server, "urn:example:1");
                wait_until(what, || said(&log).contains(expected));
                register(&log, &server, "urn:example:2");
                assert_eq!(served(&server, ""), None, "{what}");
                let (size, names) = served(&server, "/newest").expect("a checkpoint");
                assert_eq!((size, names.len()), (4, 1), "{what}: only the log has signed");
                assert!(
                    of_witness(&server, "cosignature_failures_total", &stub.line) >= 1.0,
                    "{what}"
                );

                stub.state().mode = Mode::Sign;
                wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 4));
                wait_until("it is seen", || said(&log).contains("s.example is well again"));
            });
        }
    });
}

/// SRV-612: whatever a witness answers, at the start, after 409 and 422, and
/// where the log expects a signature, people can go on registering.
#[test]
fn no_answer_stops_the_log() {
    let thief = SigningKey::generate(KeyType::MlDsa44).expect("a key");
    let line = |name: &str| {
        let key = thief.public_key().clone();
        KeyLine::new(name, SignatureType::MlDsa44Cosignature, key).expect("a key line")
    };
    let signed_as = |origin: &str| {
        let other = Checkpoint::new(origin, 1000, [7; 32]).expect("a checkpoint");
        cosign(&SignedCheckpoint::new(other), &line(origin), &thief, seconds()).0.to_string()
    };
    let wrong_key = signed_as(ORIGIN);
    let cases = [
        ("a page", "<!DOCTYPE html>\n<html>\n\n<p>Hello</p>\n</html>\n".to_owned()),
        ("nothing", String::new()),
        ("a letter", "x\n".to_owned()),
        ("a cut checkpoint", wrong_key[..wrong_key.len() / 2].to_owned()),
        ("too much", "x".repeat(300_000)),
        ("another log", signed_as("log.example/2")),
        ("another key", wrong_key),
        ("only empty lines", "\n\n\n\n".to_owned()),
        ("a later time", String::new()),
    ];
    std::thread::scope(|threads| {
        // Once from the start on, and once from a witness that began well.
        let cases = cases.into_iter().flat_map(|case| [(true, case.clone()), (false, case)]);
        for (at_start, (what, page)) in cases {
            threads.spawn(move || {
                let stub = Stub::new(Mode::Sign);
                stub.state().shown = at_start.then(|| page.clone());
                let log = stub.log();
                let server = start(&log, &[]);
                let mut number = 0;
                let mut go_on = |state: &str| {
                    let asked = stub.state().questions;
                    number += 1;
                    let size = register(&log, &server, &format!("urn:example:{number}"));
                    assert!(size >= 3, "{what}, {state}");
                    asked
                };
                go_on("at the start");
                wait_until("it signs", || served(&server, "").is_some());

                let newest = || server.get("/tlog/1/checkpoint/newest").body;
                let later = |note: &[u8]| {
                    let time = seconds() + 1800;
                    let own = scitt_note_of_log(note);
                    cosign(&own, &stub.line, &stub.key, time)
                };
                let is_later = what == "a later time";
                for (state, mode) in [
                    ("after 409", Mode::Status(409, "1000\n")),
                    ("after 422", Mode::Status(422, "")),
                ] {
                    {
                        let shown =
                            if is_later { later(&newest()).0.to_string() } else { page.clone() };
                        let mut stub = stub.state();
                        stub.mode = mode;
                        stub.shown = Some(shown);
                    }
                    let asked = go_on(state);
                    wait_until(state, || stub.state().questions > asked + 1);
                    go_on(state);
                }
                let body = if is_later { later(&newest()).1 } else { page.clone() };
                let count = stub.state().requests.len();
                stub.state().mode = Mode::Status(200, Box::leak(body.into_boxed_str()));
                go_on("in place of a signature");
                wait_until("two requests", || stub.state().requests.len() > count + 1);
                go_on("in place of a signature");
                assert_eq!(server.get("/tlog/1/checkpoint/newest").status, 200, "{what}");
                assert!(!said(&log).contains("READ-ONLY"), "{what}: {}", said(&log));

                // Its time does not go back.
                stub.state().mode = Mode::SignAt(if is_later { 1900 } else { 0 });
                let size = register(&log, &server, "urn:example:last");
                wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 >= size));
            });
        }
    });
}

/// A checkpoint with the first signature alone: that of the log.
fn scitt_note_of_log(note: &[u8]) -> SignedCheckpoint {
    let text = std::str::from_utf8(note).expect("a text");
    let (body, lines) = text.split_once("\n\n").expect("signatures");
    let first = lines.split_inclusive('\n').next().expect("a line");
    read(format!("{body}\n\n{first}").as_bytes())
}

/// Some witnesses show no checkpoints. That is no failure once they sign.
#[test]
fn a_witness_that_shows_nothing_can_sign() {
    let stub = Stub::new(Mode::Sign);
    let log = stub.log();
    stub.state().hides = true;
    for size in [3, 4] {
        let server = start(&log, &[]);
        register(&log, &server, &format!("urn:example:{size}"));
        wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == size));
        // It has signed before, so the start asks again until it has a new
        // signature, and not after that.
        std::thread::sleep(Duration::from_secs(2));
        let asked = stub.state().questions;
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(stub.state().questions, asked, "nothing is asked any more");
        assert!(is(of_witness(&server, "cosignature_failures_total", &stub.line), 0.0));
        drop(server);
    }
    // Also without a new entry, and with the newest checkpoint signed already.
    let server = start(&log, &[]);
    wait_until("it is well", || said(&log).contains("s.example is well again"));
    assert!(is(of_witness(&server, "cosignature_failures_total", &stub.line), 0.0));
}

/// A start looks only where the witnesses signed last. It would find this line,
/// which is no signature, if it read all checkpoints.
#[test]
fn a_start_does_not_read_every_checkpoint() {
    let sql = |log: &Log, sql: &str| {
        let db = rusqlite::Connection::open(log.database()).expect("the database");
        db.query_row(sql, [], |row| row.get::<_, i64>(0)).optional().expect("the database")
    };
    let stub = Stub::new(Mode::Status(500, ""));
    let log = stub.log();
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    drop(server);
    let line = "UPDATE checkpoint SET note = CAST(note || ? AS BLOB) WHERE size = 2 RETURNING size";
    let line = line.replace('?', "'\u{2014} s.example AAAA' || char(10)");
    assert_eq!(sql(&log, &line), Some(2), "a line that is no signature");
    let server = start(&log, &[]);
    stub.state().mode = Mode::Sign;
    register(&log, &server, "urn:example:2");
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 4));
    drop(server);
}

/// The table says where the last signatures are. A wrong row is found by
/// `verify`, and a start goes on without it and writes it again.
#[test]
fn a_wrong_row_about_a_witness_is_ignored_and_written_again() {
    for damage in [
        "UPDATE cosigned SET size = 2; UPDATE quorum SET size = 2",
        "PRAGMA foreign_keys = OFF; UPDATE cosigned SET size = 99; UPDATE quorum SET size = 99",
        "DELETE FROM cosigned; DELETE FROM quorum",
    ] {
        let stub = Stub::new(Mode::Status(500, ""));
        let log = stub.log();
        let server = start(&log, &[]);
        register(&log, &server, "urn:example:1");
        // Checkpoint 2 must get no signature, so its request has to be over.
        wait_until("it is asked for the next one", || {
            let size = |body: &String| {
                let (_, note) = body.split_once("\n\n").expect("a proof and a note");
                read(note.as_bytes()).checkpoint().size()
            };
            stub.state().requests.iter().any(|body| size(body) == 3)
        });
        stub.state().mode = Mode::Sign;
        wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
        drop(server);
        scitt_server::verify(log.path(), &[]).expect("a good log");
        let db = || rusqlite::Connection::open(log.database()).expect("the database");
        db().execute_batch(damage).expect("a wrong row");
        let is_wrong = !damage.starts_with("DELETE");
        if is_wrong {
            let error = scitt_server::verify(log.path(), &[]).expect_err(damage).to_string();
            assert!(error.contains("the tables of the witnesses are wrong"), "{error}");
        }

        let server = start(&log, &[]);
        assert!(said(&log).contains("WITNESS TABLE: "), "{}", said(&log));
        // Without a new entry: the witness shows its signature.
        wait_until("it is written", || served(&server, "").is_some_and(|found| found.0 == 3));
        assert_eq!(register(&log, &server, "urn:example:2"), 4);
        wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 4));
        drop(server);
        scitt_server::verify(log.path(), &[]).expect("a good log again");
        let size = |sql| db().query_row(sql, [], |row| row.get::<_, i64>(0)).expect("a row");
        assert_eq!(size("SELECT size FROM cosigned"), 4, "{damage}");
        assert_eq!(size("SELECT size FROM quorum"), 4, "{damage}");
    }
}

/// SRV-704: with `quorum none`, a witness that shows nothing can know more than
/// an older copy of the log, which was made before it first signed.
#[test]
fn a_witness_that_shows_nothing_confirms_nothing() {
    let first = Stub::new(Mode::Sign);
    let other = Stub::named("t.example", Mode::Status(500, ""), KeyType::MlDsa44, None);
    let lines = [("s", &first), ("t", &other)]
        .map(|(name, stub)| format!("witness {name} {} {}\n", stub.line, stub.url()));
    let policy = lines.concat() + "quorum none\n";
    let log = Log::with(|setup| setup.witnesses(&policy));
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    let signed = |server: &Server, size: u64, count: usize| {
        served(server, "/newest").is_some_and(|found| found.0 == size && found.1.len() == count)
    };
    wait_until("one signs", || signed(&server, 3, 2));
    let old = Directory::new();
    copy(log.path(), old.path());
    first.state().mode = Mode::Status(500, "");
    other.state().mode = Mode::Sign;
    register(&log, &server, "urn:example:2");
    wait_until("the other one signs", || signed(&server, 4, 2));
    drop(server);
    for file in log.path().read_dir().expect("a directory") {
        std::fs::remove_file(file.expect("a file").path()).expect("removed");
    }
    copy(old.path(), log.path());
    std::fs::remove_file(log.anchor()).expect("the anchor file");

    let shown = other.state().shown.take();
    let server = start(&log, &[]);
    wait_until("the start is over", || said(&log).contains("READ-ONLY: "));
    let missing = "showed an older checkpoint, or none: t.example. ";
    assert!(said(&log).contains(missing), "{}", said(&log));
    assert_eq!(server.post(&log.statement("urn:example:3")).status, 503);
    other.state().shown = shown;
    drop(server);
    let server = start(&log, &[]);
    wait_until("it is found", || read_only(&server, "witness"));
}

/// SRV-704: one witness that is as old as the copy does not confirm it while
/// another one, which knows more, says nothing.
#[test]
fn a_slow_witness_does_not_confirm_an_older_copy() {
    for quorum in ["both", "none"] {
        let slow = Stub::new(Mode::Sign);
        let other = Stub::named("t.example", Mode::Sign, KeyType::MlDsa44, None);
        let policy = format!(
            "witness s {} {}\nwitness t {} {}\ngroup both all s t\nquorum {quorum}\n",
            slow.line,
            slow.url(),
            other.line,
            other.url()
        );
        let log = Log::with(|setup| setup.witnesses(&policy));
        let server = start(&log, &[]);
        register(&log, &server, "urn:example:1");
        let signed = |size: u64, count: usize| {
            served(&server, "/newest")
                .is_some_and(|found| found.0 == size && found.1.len() == count)
        };
        wait_until("both sign", || signed(3, 3));
        // The copy is made while nothing is written.
        let old = Directory::new();
        copy(log.path(), old.path());
        slow.state().mode = Mode::Status(500, "");
        register(&log, &server, "urn:example:2");
        wait_until("one signs", || signed(4, 2));
        drop(server);
        for file in log.path().read_dir().expect("a directory") {
            std::fs::remove_file(file.expect("a file").path()).expect("removed");
        }
        copy(old.path(), log.path());
        std::fs::remove_file(log.anchor()).expect("the anchor file");

        let mode = std::mem::replace(&mut other.state().mode, Mode::Silent);
        let server = start(&log, &[]);
        wait_until("the start is over", || said(&log).contains("READ-ONLY: "));
        let errors = said(&log);
        let missing = "gave no answer that can be used: t.example. ";
        assert!(errors.contains(missing) && errors.contains("override next"), "{errors}");
        assert_eq!(server.post(&log.statement("urn:example:3")).status, 503, "{quorum}");
        assert!(!log.anchor().exists(), "no new anchor file");
        let id = log.entry(2);
        assert_eq!(server.get(&format!("/entries/{id}")).status, 200, "receipts are given");
        // And as soon as it answers, nobody can go on.
        other.state().mode = mode;
        wait_until("it is found", || read_only(&server, "witness"));
        wait_until("the anchor file knows it", || said(&log).contains("which is evidence"));
        drop(server);

        // If it knows nothing newer, both together confirm it.
        copy(old.path(), log.path());
        std::fs::remove_file(log.anchor()).expect("the anchor file");
        other.state().shown.clone_from(&slow.state().shown);
        let note = slow.state().shown.clone().expect("a checkpoint");
        let own = scitt_note_of_log(note.as_bytes());
        other.state().shown = Some(other.sign(&own));
        let server = start(&log, &[]);
        assert_eq!(register(&log, &server, "urn:example:4"), 4);
    }
}

/// A time that goes back while the log grows, and one that jumps ahead of what
/// the log allows.
#[test]
fn the_time_of_a_witness_does_not_go_back() {
    let stub = Stub::new(Mode::SignAt(1800));
    let log = stub.log();
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
    stub.state().mode = Mode::SignAt(0);
    register(&log, &server, "urn:example:2");
    wait_until("it is refused", || said(&log).contains("goes back"));
    assert_eq!(served(&server, "").map(|found| found.0), Some(3), "not this one");
    stub.state().mode = Mode::SignAt(1900);
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 4));
}

/// SRV-602, SRV-604: the proof begins where the witness is, and no other
/// signature than that of the log is sent.
#[test]
fn a_proof_begins_where_the_witness_is() {
    let stub = Stub::new(Mode::Status(409, "2\n"));
    let log = Log::with(|setup| setup.classical_checkpoint_key().witnesses(&stub.policy()));
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    wait_until("two requests", || stub.state().requests.iter().any(|one| one.contains("\n3\n")));
    stub.state().mode = Mode::Sign;
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
    register(&log, &server, "urn:example:2");
    wait_until("it signs again", || served(&server, "").is_some_and(|found| found.0 == 4));

    let requests = std::mem::take(&mut stub.state().requests);
    let leaves: Vec<_> = (0..4)
        .map(|entry| tree::leaf_hash(&hex::decode(log.entry(entry)).expect("an identifier")))
        .collect();
    let mut sizes = Vec::new();
    for request in &requests {
        let (proof, note) = request.split_once("\n\n").expect("a proof and a note");
        let note = read(note.as_bytes());
        let size = note.checkpoint().size();
        let mut proof = proof.lines();
        let older = proof.next().and_then(|line| line.strip_prefix("old ")).expect("a size");
        let older: u64 = older.parse().expect("a size");
        let path = tree::consistency_proof(older, size, tree::from_leaves(&leaves));
        assert_eq!(proof.count(), path.expect("a proof").len(), "the proof from {older}");
        let lines = note.to_string().lines().filter(|line| line.starts_with('\u{2014}')).count();
        assert_eq!(lines, 2, "both keys of the log, and no witness: {note}");
        sizes.push((older, size));
    }
    assert!(sizes.contains(&(0, 2)) || sizes.contains(&(0, 3)), "nothing is known: {sizes:?}");
    assert!(sizes.contains(&(2, 3)), "after 409: {sizes:?}");
    assert_eq!(sizes.last(), Some(&(3, 4)), "from the last: {sizes:?}");
}

/// SRV-606: a witness that does not answer holds nobody up, neither who
/// registers nor another witness.
#[test]
fn a_silent_witness_delays_nothing() {
    let real = Real::new("w.example");
    let stub = Stub::new(Mode::Silent);
    let policy = format!(
        "{}witness s {} {}\ngroup one any w s\nquorum one\n",
        real.line("w"),
        stub.line,
        stub.url()
    );
    let log = Log::with(|setup| setup.witnesses(&policy));
    real.know(&log, "");
    let _witness = real.start();
    let server = start(&log, &[]);
    let begin = Instant::now();
    assert_eq!(server.post(&log.statement("urn:example:0")).status, 503, "SRV-703: not yet asked");
    assert!(read_only(&server, "witnesses-unasked") && !read_only(&server, "witness"));
    register(&log, &server, "urn:example:1");
    assert!(begin.elapsed() < Duration::from_secs(15), "the start waits for one answer");
    assert!(!read_only(&server, "witnesses-unasked"));
    assert!(said(&log).contains("WITNESS: s.example: it has not shown what it signed"));
    let begin = Instant::now();
    for number in 2..12 {
        register(&log, &server, &format!("urn:example:{number}"));
    }
    assert!(begin.elapsed() < Duration::from_secs(8), "ten entries: {:?}", begin.elapsed());
    let begin = Instant::now();
    wait_until("the other one signs", || served(&server, "").is_some_and(|found| found.0 == 13));
    assert!(begin.elapsed() < Duration::from_secs(16), "one answer, and the interval");
}

/// Copies the files of `from` over those of `to`.
fn copy(from: &Path, to: &Path) {
    for file in from.read_dir().expect("a directory") {
        let file = file.expect("a file");
        std::fs::copy(file.path(), to.join(file.file_name())).expect("a copy");
    }
}

/// SRV-703: the log and its anchor file are both an older copy, and only a
/// witness knows that.
#[test]
fn a_witness_finds_an_older_copy() {
    let real = Real::new("w.example");
    let log = Log::with(|setup| setup.witnesses(&format!("{}quorum w\n", real.line("w"))));
    real.know(&log, "");
    let witness = real.start();
    let old = Directory::new();
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    drop(server);
    copy(log.path(), old.path());
    let anchor = std::fs::read(log.anchor()).expect("the anchor file");
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:2");
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 4));
    drop(server);

    let restore = || {
        for file in log.path().read_dir().expect("a directory") {
            std::fs::remove_file(file.expect("a file").path()).expect("removed");
        }
        copy(old.path(), log.path());
        std::fs::write(log.anchor(), &anchor).expect("the older file");
    };
    restore();
    let server = start(&log, &[]);
    wait_until("it is found", || read_only(&server, "witness"));
    let reply = server.post(&log.statement("urn:example:3"));
    assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"));
    let id = log.entry(2);
    assert_eq!(server.get(&format!("/entries/{id}")).status, 200, "receipts are given");
    wait_until("the evidence", || said(&log).contains("which is evidence"));
    drop(server);
    let errors = said(&log);
    assert!(errors.contains("shows a checkpoint of 4 entries that this log signed"), "{errors}");
    assert!(errors.contains("\nlog.example/tlog/1\n4\n"), "the evidence: {errors}");

    // The operator cannot go on, with or without the witness.
    let overriding = |options: &[&str]| {
        let mut command = program();
        command.args(["override", "next", "--data"]).arg(log.path()).arg(PLAIN).args(options);
        let output = command.output().expect("it ends");
        assert!(!output.status.success(), "no override");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(overriding(&[]).contains("entries are lost"));
    drop(witness);
    assert!(overriding(&[]).contains("entries are lost"), "the anchor file knows it now");

    // `apply` asks too.
    restore();
    let _witness = real.start();
    let policy = next_policy(log.path(), &PolicyChanges::default()).expect("a policy");
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = sign_change(Change::Policy, policy.as_bytes(), &key).expect("a signature");
    let access = WitnessAccess::default().allow_http();
    let applied =
        scitt_server::apply(log.path(), None, &access, Change::Policy, signed.statement());
    let error = applied.expect_err("an older copy").to_string();
    assert!(error.contains("entries are lost"), "{error}");
}

/// The key of the log, which a thief could have, or a copy of the log.
fn key_of(log: &Log, file: &str) -> SigningKey {
    let pem = std::fs::read_to_string(log.path().join(file)).expect("a key");
    SigningKey::from_pkcs8_pem(&pem).expect("a key")
}

/// SRV-605: another version of the log stops it while it runs. If the key that
/// never changes signed it, that holds for good.
#[test]
fn another_version_of_the_log_stops_it() {
    for (file, with, holds) in
        [("checkpoint-key.pem", 0, true), ("checkpoint-key-ed25519.pem", 1, false)]
    {
        let stub = Stub::new(Mode::Sign);
        let log = Log::with(|setup| setup.classical_checkpoint_key().witnesses(&stub.policy()));
        let server = start(&log, &[]);
        register(&log, &server, "urn:example:1");
        wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));

        let other = Checkpoint::new(ORIGIN, 3, [7; 32]).expect("a checkpoint");
        let (other, _) =
            cosign(&SignedCheckpoint::new(other), &keys_of(&log)[with], &key_of(&log, file), 1);
        let text = other.to_string();
        {
            let mut state = stub.state();
            state.shown = Some(text.clone());
            state.mode = Mode::Status(409, "1000\n");
        }
        register(&log, &server, "urn:example:2");
        wait_until("it stops", || read_only(&server, "witness"));
        let reply = server.post(&log.statement("urn:example:3"));
        assert_eq!((reply.status, reply.word().as_str()), (503, "read-only"), "{file}");
        wait_until("the evidence", || said(&log).contains(&text));
        drop(server);

        stub.state().shown = None;
        stub.state().mode = Mode::Status(500, "");
        let server = start(&log, &[]);
        wait_until("it has asked", || !read_only(&server, "witnesses-unasked"));
        assert_eq!(read_only(&server, "anchor"), holds, "{file}: {}", said(&log));
        let status = server.post(&log.statement("urn:example:4")).status;
        assert_eq!(status, if holds { 503 } else { 201 }, "{file}");
    }
}

/// SRV-605: nobody else can stop the log.
#[test]
fn a_checkpoint_that_the_log_did_not_sign_stops_nothing() {
    let stub = Stub::new(Mode::Sign);
    let log = stub.log();
    let thief = SigningKey::generate(KeyType::MlDsa44).expect("a key");
    let line = KeyLine::new(ORIGIN, SignatureType::MlDsa44Cosignature, thief.public_key().clone())
        .expect("a key line");
    let other = Checkpoint::new(ORIGIN, 1000, [7; 32]).expect("a checkpoint");
    let (other, _) = cosign(&SignedCheckpoint::new(other), &line, &thief, seconds());
    stub.state().shown = Some(other.to_string());
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    wait_until("it is said", || said(&log).contains("is not signed by a key of this log"));
    stub.state().shown = None;
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
}

/// SRV-704: without an anchor file, the log goes on if a witness signed its
/// newest checkpoint last, and not if that is an older one.
#[test]
fn a_witness_confirms_the_newest_state_only() {
    let stub = Stub::new(Mode::Sign);
    let log = stub.log();
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    wait_until("it signs", || stub.shown_size() == 3);
    wait_until("that is stored", || served(&server, "").is_some());
    drop(server);
    std::fs::remove_file(log.anchor()).expect("the file");
    let server = start(&log, &[]);
    assert_eq!(register(&log, &server, "urn:example:2"), 4, "it goes on");
    wait_until("it signs", || stub.shown_size() == 4);
    stub.state().mode = Mode::Status(500, "");
    register(&log, &server, "urn:example:3");
    drop(server);
    let anchor = std::fs::read_to_string(log.anchor()).expect("a new file");
    assert!(anchor.starts_with("3 ") && anchor.lines().count() == 3, "{anchor}");

    std::fs::remove_file(log.anchor()).expect("the file");
    let service = Service::open(log.path()).expect("the log");
    let access = WitnessAccess::default().allow_http();
    let service = service.witness_access(&access).expect("the options");
    assert!(service.next_override().is_err(), "the witnesses have not been asked");
    assert!(service.waits_for_witnesses() && service.read_only().is_some());
    service.ask_witnesses().expect("they are asked");
    let why = service.read_only().expect("one entry is known to nobody");
    assert!(why.contains("there is no anchor file"), "{why}");
    assert!(service.next_override().is_ok(), "the operator can go on");
    drop(service);
    assert!(!log.anchor().exists(), "nothing is written");

    // A witness that is late confirms it too.
    stub.state().mode = Mode::Silent;
    let server = start(&log, &[]);
    wait_until("the start is over", || said(&log).contains("READ-ONLY: "));
    assert_eq!(served(&server, "/newest").map(|found| found.0), Some(5));
    stub.state().mode = Mode::Status(500, "");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(server.post(&log.statement("urn:example:4")).status, 503, "it is not signed");
    let newest = String::from_utf8(server.get("/tlog/1/checkpoint/newest").body).expect("a text");
    stub.state().shown = Some(stub.sign(&read(newest.as_bytes())));
    register(&log, &server, "urn:example:5");
    assert!(said(&log).contains("CONFIRMED: "), "{}", said(&log));
}

/// The witness has signed, and the log did not get the answer: it takes the
/// signature from what the witness shows.
#[test]
fn a_lost_answer_is_found_at_the_start() {
    let stub = Stub::new(Mode::Sign);
    let log = stub.log();
    let server = start(&log, &[]);
    register(&log, &server, "urn:example:1");
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
    drop(server);
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    let note: Vec<u8> = db
        .query_row("SELECT note FROM checkpoint WHERE size = 3", [], |row| row.get(0))
        .expect("the checkpoint");
    let text = String::from_utf8(note).expect("a text");
    let (own, _) = text.split_once("\u{2014} s.example").expect("a cosignature");
    db.execute("UPDATE checkpoint SET note = ?1 WHERE size = 3", [own.as_bytes()]).expect("lost");
    db.execute("DELETE FROM cosigned", []).expect("lost too");
    drop(db);
    stub.state().mode = Mode::Status(500, "");
    stub.state().requests.clear();
    let server = start(&log, &[]);
    wait_until("it is there", || served(&server, "").is_some_and(|found| found.0 == 3));
    assert!(stub.state().requests.is_empty(), "nothing was sent");
}

/// A process that ends at any moment leaves a log that verifies, with the
/// cosignatures that it has served.
#[test]
fn a_kill_loses_no_cosignature() {
    let real = Real::new("w.example");
    let log = Log::with(|setup| setup.witnesses(&format!("{}quorum w\n", real.line("w"))));
    real.know(&log, "");
    let _witness = real.start();
    let mut last = 0;
    for round in 0..4 {
        let mut server = start(&log, &[]);
        let found = served(&server, "").map_or(0, |found| found.0);
        assert!(found >= last, "{found} after {last}");
        for number in 0..=round {
            register(&log, &server, &format!("urn:example:{round}:{number}"));
        }
        let begin = Instant::now();
        while begin.elapsed() < Duration::from_millis(400 * (round + 1)) {
            last = served(&server, "").map_or(0, |found| found.0);
        }
        server.child.kill().expect("killed");
        server.child.wait().expect("ended");
        scitt_server::verify(log.path(), &[]).expect("a good log");
    }
    assert!(last > 0, "something was signed");
}

/// Two operators, each with a log and a witness for the log of the other.
#[test]
fn two_logs_witness_each_other() {
    let sides: Vec<_> = ["w.example", "v.example"]
        .map(|name| {
            let witness = Real::new(name);
            let policy = format!("{}quorum w\n", witness.line("w"));
            (Log::with(|setup| setup.witnesses(&policy)), witness, Door::new())
        })
        .into_iter()
        .collect();
    for (log, witness, door) in &sides {
        witness.know(log, &format!("http://{}/tlog/1", door.address));
    }
    // The second round begins with what the first one left.
    for size in [3, 4] {
        let witnesses: Vec<_> = sides.iter().map(|(_, witness, _)| witness.start()).collect();
        let run = |(log, _, door): &(Log, Real, Door)| {
            let server = start(log, &[]);
            door.lead_to(&server);
            server
        };
        let servers: Vec<_> = sides.iter().map(run).collect();
        for ((log, ..), server) in sides.iter().zip(&servers) {
            assert_eq!(register(log, server, &format!("urn:example:{size}")), size);
        }
        for server in &servers {
            wait_until("both are signed", || {
                served(server, "").is_some_and(|(found, names)| found == size && names.len() == 2)
            });
        }
        drop((servers, witnesses));
    }
}

/// SRV-429: a witness that shows a classical certificate gets no checkpoint, although
/// its authority is trusted.
#[test]
fn a_witness_with_ml_dsa_in_its_certificate_can_be_demanded() {
    const REQUIRE: &str = "--require-post-quantum-certificate-of-witnesses";
    let files = Directory::new();
    let made = files.path().join("tls");
    let names = ["127.0.0.1".to_owned()];
    let both = scitt_server::MadeCertificates::Both;
    scitt_server::make_certificate(&made, &names, 90, both).expect("certificates");
    let ca = made.join("ca.pem");
    let options = ["--witness-ca", ca.to_str().expect("a path"), REQUIRE];
    for (name, is_good) in [("cert.pem", false), ("ml-dsa-cert.pem", true)] {
        let certificate = CertificateDer::from_pem_file(made.join(name)).expect("a certificate");
        let key = made.join(name.replace("cert", "key"));
        let key = PrivateKeyDer::from_pem_file(key).expect("a key");
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("a configuration");
        let stub = Stub::with(Mode::Sign, KeyType::MlDsa44, Some(Arc::new(config)));
        let log = stub.log();
        let server = start(&log, &options);
        register(&log, &server, "urn:example:1");
        if is_good {
            wait_until("it signs", || served(&server, "").is_some());
        } else {
            wait_until("the reason", || said(&log).contains(REQUIRE));
            assert_eq!(stub.state().requests.len(), 0, "nothing is sent");
        }
    }

    let stub = Stub::new(Mode::Sign);
    let output = serving(&stub.log(), &[REQUIRE]).output().expect("it ends");
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && refusal.contains("is http, so nobody"), "{refusal}");
}

/// SRV-410, SRV-414, SRV-610, D19: each weaker choice needs an option, and is
/// seen at each start.
#[test]
fn a_weaker_choice_is_asked_for_and_seen() {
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
        .with_single_cert(certificates, key)
        .expect("a configuration");
    let stub = Stub::with(Mode::Sign, KeyType::Ed25519, Some(Arc::new(config)));
    let (log, classical) = (stub.log(), stub.policy());
    let ca = files.path().join("cert.pem");
    let ca = ["--witness-ca", ca.to_str().expect("a path")];

    let server = start(&log, &ca);
    register(&log, &server, "urn:example:1");
    wait_until("the way out", || said(&log).contains("--allow-classical-tls-to-witnesses"));
    assert_eq!((served(&server, ""), stub.state().requests.len()), (None, 0), "nothing is sent");
    drop(server);
    assert!(said(&log).contains("CLASSICAL QUORUM: "), "{}", said(&log));

    let option = [&ca[..], &["--allow-classical-tls-to-witnesses"]].concat();
    let server = start(&log, &option);
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
    drop(server);
    assert!(said(&log).contains("CLASSICAL TLS TO WITNESSES ALLOWED: "), "{}", said(&log));

    let stub = Stub::new(Mode::Sign);
    let log = stub.log();
    let mut command = program();
    command.args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    let refusal = command.output().expect("it ends");
    let refusal = String::from_utf8_lossy(&refusal.stderr);
    assert!(refusal.contains("s.example is not https: ") && refusal.contains(PLAIN), "{refusal}");
    drop(start(&log, &[]));
    assert!(said(&log).contains("HTTP TO WITNESSES ALLOWED: "), "{}", said(&log));

    // Before the operator signs.
    let witnesses = files.path().join("witnesses");
    std::fs::write(&witnesses, classical).expect("a file");
    let mut command = program();
    command.args(["policy", "next", "--data"]).arg(log.path()).arg("--witnesses").arg(&witnesses);
    let output = command.output().expect("it ends");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let policy = files.path().join("policy.json");
    std::fs::write(&policy, output.stdout).expect("a file");
    let mut command = program();
    command.args(["policy", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
    command.arg("--out").arg(files.path().join("policy.cose")).arg(&policy);
    let output = command.output().expect("it ends");
    let shown = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("CLASSICAL QUORUM: ") && shown.contains("\"quorum s\""), "{shown}");
}

/// SRV-602: the monitoring address can be another one.
#[test]
fn a_witness_can_show_its_checkpoints_elsewhere() {
    let (stub, other) = (Stub::new(Mode::Sign), Stub::new(Mode::Sign));
    let log = stub.log();
    let server = start(&log, &["--witness-monitoring", &stub.url(), &other.url()]);
    register(&log, &server, "urn:example:1");
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 3));
    drop(server);
    assert!(said(&log).contains("MONITORING ADDRESS: s.example "), "{}", said(&log));

    // It is the one that is asked at the start.
    let newer = Checkpoint::new(ORIGIN, 9, [7; 32]).expect("a checkpoint");
    let key = key_of(&log, "checkpoint-key.pem");
    let (newer, _) = cosign(&SignedCheckpoint::new(newer), &keys_of(&log)[0], &key, 1);
    other.state().shown = Some(newer.to_string());
    let server = start(&log, &["--witness-monitoring", &stub.url(), &other.url()]);
    wait_until("it is found", || read_only(&server, "witness"));
    drop(server);

    let unknown = ["--witness-monitoring", "https://unknown.example", "https://m.example"];
    let output = serving(&log, &unknown).output().expect("it ends");
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("no witness with the URL"), "{errors}");
}

/// The number of a header that says when to ask again.
fn retry_after(reply: &common::Reply) -> u64 {
    reply.header("retry-after").expect("a time").parse().expect("seconds")
}

/// Registers one more statement, whose receipt has to wait. Returns its path.
fn wait_for_receipt(log: &Log, server: &Server, statement: &[u8]) -> String {
    let mut reply = server.post(statement);
    let begin = Instant::now();
    while reply.status == 503 && begin.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
        reply = server.post(statement);
    }
    assert_eq!((reply.status, reply.body.len()), (202, 0), "{}{}", reply.head, said(log));
    assert!((1..=60).contains(&retry_after(&reply)), "{}", reply.head);
    let location = reply.header("location").expect("a location");
    location[location.find("/entries/").expect("a path")..].to_owned()
}

/// SRV-507, SRV-516: whether a statement comes once, again, or after a kill, there
/// is one entry, and no receipt before the quorum.
#[test]
fn a_receipt_waits_for_the_quorum() {
    let stub = Stub::new(Mode::Status(500, ""));
    let log = Log::with(|setup| setup.witnesses(&stub.policy()).receipt_after_quorum());
    let server = start(&log, &["--quorum-warning", "1"]);
    assert!(said(&log).contains("RECEIPTS WAIT FOR WITNESSES: "), "{}", said(&log));
    let page = String::from_utf8(server.get("/").body).expect("a text");
    assert!(page.contains("No receipt is given before"), "{page}");
    let statement = log.statement("urn:example:1");
    let path = wait_for_receipt(&log, &server, &statement);
    assert_eq!(path, format!("/entries/{}", log.entry(2)));
    let waits = |server: &Server| {
        let reply = server.get(&path);
        assert_eq!((reply.status, reply.body.len()), (204, 0), "{}", reply.head);
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert!((1..=60).contains(&retry_after(&reply)), "{}", reply.head);
    };
    waits(&server);
    let status = |path: String| server.get(&path).status;
    assert_eq!(status(format!("{path}?alg=-49")), 204, "with an algorithm too");
    assert_eq!(status(format!("{path}?alg=-7")), 404, "no such key, and no need to wait");
    assert_eq!(status(format!("{path}?alg=x")), 400);
    assert_eq!(status(format!("/entries/{}", "0".repeat(64))), 404, "no such entry");
    assert_eq!(status(format!("{path}/statement")), 200);
    assert_eq!(status(format!("/entries/{}", log.entry(0))), 204, "the policy waits too");
    assert_eq!(wait_for_receipt(&log, &server, &statement), path, "the same entry");
    assert!(is(metric(&server, "scitt_receipts_waiting"), 3.0));
    wait_until("the operator hears it", || {
        said(&log).contains("NO QUORUM: ") && said(&log).contains("get no receipt until")
    });
    wait_until("it gets older", || metric(&server, "scitt_receipts_waiting_seconds") >= 1.0);

    // A kill.
    drop(server);
    let server = start(&log, &[]);
    waits(&server);
    assert_eq!(wait_for_receipt(&log, &server, &statement), path, "still the same");
    let other = wait_for_receipt(&log, &server, &log.statement("urn:example:2"));
    stub.state().mode = Mode::Sign;
    // A round that began before the second one gives a quorum for three entries.
    wait_until("the quorum", || server.get(&other).status == 200);
    let covered = tree_size(&server.get(&path).body);
    assert_eq!(served(&server, "").map(|found| found.0), Some(covered), "SRV-502");
    assert_eq!((covered, server.get(&path).status), (4, 200), "one signature for all");
    assert_eq!(send(&log, &server, &statement), 4, "201 now");
    assert!(is(metric(&server, "scitt_receipts_waiting"), 0.0));
    assert!(is(metric(&server, "scitt_receipts_waiting_seconds"), 0.0));

    // The witness is lost.
    stub.state().mode = Mode::Silent;
    let new = wait_for_receipt(&log, &server, &log.statement("urn:example:3"));
    assert_eq!((server.get(&path).status, server.get(&new).status), (200, 204));
    drop(server);

    // Nothing confirms the log, so it can store no signature.
    stub.state().mode = Mode::Status(500, "");
    std::fs::remove_file(log.anchor()).expect("the anchor file");
    let server = start(&log, &[]);
    wait_until("it is said", || said(&log).contains("but not those that wait for witnesses"));
    assert_eq!((server.get(&path).status, server.get(&new).status), (200, 204));
    drop(server);
    assert_eq!(scitt_server::verify(log.path(), &[]).expect("a good log").size(), 5);
}

/// SRV-736, SRV-737: an export ends with the checkpoint that the service shows at the
/// same path.
#[test]
fn an_export_ends_with_a_checkpoint_that_enough_have_signed() {
    let stub = Stub::new(Mode::Status(500, ""));
    let log = stub.log();
    let server = start(&log, &[]);
    let files = log.beside("export");
    let export = || scitt_server::export(log.path(), &files);
    let error = export().expect_err("nobody has signed").to_string();
    assert!(error.contains("enough witnesses") && !files.exists(), "{error}");
    let has = |size: u64| served(&server, "").is_some_and(|found| found.0 == size);
    let is_the_same = || {
        let written = std::fs::read(files.join("tlog/1/checkpoint")).expect("a checkpoint");
        assert_eq!(written, server.get("/tlog/1/checkpoint").body);
        let from = scitt_server::PublicLog::new(files.to_str().expect("a text"));
        scitt_server::verify_public(&from, &[]).expect("a good export").size()
    };
    stub.state().mode = Mode::Sign;
    register(&log, &server, "urn:example:1");
    wait_until("the quorum", || has(3));
    stub.state().mode = Mode::Status(500, "");
    register(&log, &server, "urn:example:2");
    for _ in 0..2 {
        assert_eq!(export(), Ok(3), "and not the newest entry");
        assert_eq!(is_the_same(), 3);
    }
    stub.state().mode = Mode::Sign;
    wait_until("the quorum", || has(4));
    assert_eq!(export(), Ok(4));
    assert_eq!(is_the_same(), 4);
}

/// SRV-514: those who wait take no place in the queue, and nobody waits for them.
#[test]
fn many_receipts_wait_for_one_checkpoint() {
    let stub = Stub::new(Mode::Status(500, ""));
    let log = Log::with(|setup| setup.witnesses(&stub.policy()).receipt_after_quorum());
    let server = start(&log, &["--max-waiting", "8"]);
    wait_for_receipt(&log, &server, &log.statement("urn:example:first"));
    let begin = Instant::now();
    let paths: Vec<String> = std::thread::scope(|scope| {
        let one = |thread: u32| {
            let (log, server) = (&log, &server);
            move || {
                let statement = |number| log.statement(&format!("urn:example:{thread}:{number}"));
                let one = |number| wait_for_receipt(log, server, &statement(number));
                (0..50).map(one).collect::<Vec<_>>()
            }
        };
        let threads: Vec<_> = (0..4).map(|thread| scope.spawn(one(thread))).collect();
        threads.into_iter().flat_map(|thread| thread.join().expect("no panic")).collect()
    });
    assert!(begin.elapsed() < Duration::from_secs(30), "nobody waited for the witness");
    assert!(is(metric(&server, "scitt_receipts_waiting"), 203.0));
    assert!(metric(&server, "scitt_queue") < 1.0);
    stub.state().requests.clear();
    stub.state().mode = Mode::Sign;
    // After failures the log asks seldom, and at once if it has a new entry.
    wait_for_receipt(&log, &server, &log.statement("urn:example:last"));
    wait_until("the quorum", || served(&server, "").is_some_and(|found| found.0 == 204));
    assert!(paths.iter().all(|path| server.get(path).status == 200), "all at once");
    assert!(stub.state().requests.len() < 5, "not one request for each entry");
}

/// SRV-507: a new policy says for whom new receipts wait, and takes none back.
#[test]
fn a_new_policy_takes_no_receipt_back() {
    let (first, second) = (Stub::new(Mode::Status(500, "")), Stub::new(Mode::Status(500, "")));
    let log = Log::with(|setup| setup.witnesses(&first.policy()));
    let apply = |changes: PolicyChanges| {
        let policy = next_policy(log.path(), &changes).expect("a policy");
        let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
        let signed = sign_change(Change::Policy, policy.as_bytes(), &key)?;
        let access = WitnessAccess::default().allow_http();
        scitt_server::apply(log.path(), None, &access, Change::Policy, signed.statement())
    };
    let verify = || scitt_server::verify(log.path(), &[]).expect("a good log");
    let size = |server: &Server, path: &str| {
        let reply = server.get(path);
        (reply.status == 200).then(|| tree_size(&reply.body))
    };
    let server = start(&log, &[]);
    let old = log.statement("urn:example:1");
    assert_eq!(send(&log, &server, &old), 3, "without the rule nobody waits");
    drop(server);

    // Nobody has signed anything yet, and the receipt of before is still given: for
    // the state before the rule, and for none that the witness has not seen.
    apply(PolicyChanges::default().receipt_after_quorum(true)).expect("a policy");
    let server = start(&log, &[]);
    let new = wait_for_receipt(&log, &server, &log.statement("urn:example:2"));
    let old_path = format!("/entries/{}", log.entry(2));
    assert_eq!((size(&server, &old_path), size(&server, &new)), (Some(3), None));
    assert_eq!(send(&log, &server, &old), 3, "the same statement again");
    first.state().mode = Mode::Sign;
    wait_until("the quorum", || size(&server, &new) == Some(5));
    assert_eq!(size(&server, &old_path), Some(5), "SRV-502");
    drop(server);
    verify();

    // Other witnesses, which nobody can reach. Twice, for the second start reads
    // what the first one left.
    apply(PolicyChanges::default().witnesses(&second.policy())).expect("a policy");
    for subject in ["urn:example:3", "urn:example:4"] {
        let server = start(&log, &[]);
        let newer = wait_for_receipt(&log, &server, &log.statement(subject));
        assert_eq!((size(&server, &old_path), size(&server, &new)), (Some(5), Some(5)));
        assert_eq!(size(&server, &newer), None, "new ones wait");
        drop(server);
        verify();
    }
    second.state().mode = Mode::Sign;
    let server = start(&log, &[]);
    wait_until("the new quorum", || size(&server, &new) == Some(8));
    drop(server);
    verify();

    // And back to the first witness, which has not signed the newest ones.
    first.state().mode = Mode::Status(500, "");
    apply(PolicyChanges::default().witnesses(&first.policy())).expect("a policy");
    let server = start(&log, &[]);
    wait_for_receipt(&log, &server, &log.statement("urn:example:5"));
    assert_eq!(size(&server, &new), Some(8), "the quorum of the second one still counts");
    drop(server);

    let without = PolicyChanges::default().witnesses("quorum none\n");
    let error = apply(without.clone()).expect_err("nobody to wait for").to_string();
    assert!(error.contains("`receipt_after_quorum` needs a quorum"), "{error}");
    apply(without.receipt_after_quorum(false)).expect("a policy");
    let server = start(&log, &[]);
    assert_eq!(server.post(&log.statement("urn:example:5")).status, 201, "it waits no more");
    drop(server);
    verify();
}

/// Lets the log go on under a policy with these changes.
fn change_policy(log: &Log, changes: &PolicyChanges) {
    let policy = next_policy(log.path(), changes).expect("a policy");
    let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
    let signed = sign_change(Change::Policy, policy.as_bytes(), &key).expect("a signature");
    let access = WitnessAccess::default().allow_http();
    scitt_server::apply(log.path(), None, &access, Change::Policy, signed.statement())
        .expect("a new policy");
}

/// SRV-507: whoever has the key of a former witness can sign with any date. What
/// counts is what the service itself saw while that witness was in the policy.
#[test]
fn a_former_witness_releases_nothing_later() {
    let (first, second) = (Stub::new(Mode::Sign), Stub::new(Mode::Status(500, "")));
    let log = Log::with(|setup| setup.witnesses(&first.policy()).receipt_after_quorum());
    let server = start(&log, &[]);
    let covered = wait_for_receipt(&log, &server, &log.statement("urn:example:1"));
    wait_until("the quorum", || server.get(&covered).status == 200);
    first.state().mode = Mode::Status(500, "");
    let waiting = wait_for_receipt(&log, &server, &log.statement("urn:example:2"));
    let note = server.get("/tlog/1/checkpoint/4").body;
    drop(server);
    change_policy(&log, &PolicyChanges::default().witnesses(&second.policy()));

    // The key of the first one is stolen, and somebody can write to the database.
    let db = || rusqlite::Connection::open(log.database()).expect("the database");
    let forged = first.sign(&read(&note));
    db().execute("UPDATE checkpoint SET note = ?1 WHERE size = 4", [forged.as_bytes()])
        .expect("a checkpoint");
    db().execute_batch("UPDATE cosigned SET size = 4; UPDATE quorum SET size = 4").expect("rows");
    let statuses = |server: &Server| (server.get(&covered).status, server.get(&waiting).status);
    // The second start has the record that the first one wrote.
    for subject in ["urn:example:3", "urn:example:4"] {
        let server = start(&log, &[]);
        assert_eq!(statuses(&server), (200, 204), "only what the service saw");
        wait_for_receipt(&log, &server, &log.statement(subject));
        drop(server);
    }

    // Without the record nobody knows what the service saw.
    for damage in ["UPDATE state SET tag = zeroblob(32)", "DELETE FROM state"] {
        db().execute_batch(damage).expect("another record");
        let server = start(&log, &[]);
        assert_eq!(statuses(&server), (204, 204), "{damage}: all wait");
        drop(server);
        let server = start(&log, &[]);
        assert_eq!(statuses(&server), (204, 204), "{damage}: and at the next start");
        drop(server);
    }
    second.state().mode = Mode::Sign;
    let server = start(&log, &[]);
    wait_until("the quorum of now", || statuses(&server) == (200, 200));
}

/// SRV-507: a stored checkpoint that cannot be read stops nothing. What rests on it
/// waits for the next quorum.
#[test]
fn a_damaged_checkpoint_makes_receipts_wait() {
    let (first, second) = (Stub::new(Mode::Sign), Stub::new(Mode::Status(500, "")));
    let log = Log::with(|setup| setup.witnesses(&first.policy()));
    let server = start(&log, &[]);
    let before = log.statement("urn:example:1");
    assert_eq!(send(&log, &server, &before), 3);
    drop(server);
    // Entry 3 lets receipts wait, 4 is covered, and 5 names other witnesses.
    change_policy(&log, &PolicyChanges::default().receipt_after_quorum(true));
    let server = start(&log, &[]);
    let covered = wait_for_receipt(&log, &server, &log.statement("urn:example:2"));
    wait_until("the quorum", || server.get(&covered).status == 200);
    drop(server);
    change_policy(&log, &PolicyChanges::default().witnesses(&second.policy()));
    let old = format!("/entries/{}", log.entry(2));
    let statuses = |server: &Server| (server.get(&old).status, server.get(&covered).status);
    let server = start(&log, &[]);
    assert_eq!(statuses(&server), (200, 200));
    drop(server);

    let db = rusqlite::Connection::open(log.database()).expect("the database");
    for (size, expected) in [(5, (200, 204)), (3, (204, 204))] {
        db.execute("UPDATE checkpoint SET note = x'00' WHERE size = ?1", [size]).expect("damage");
        let server = start(&log, &[]);
        assert_eq!(statuses(&server), expected, "without checkpoint {size}");
        let expected = format!("WITNESS TABLE: the stored checkpoint {size} ");
        assert!(said(&log).contains(&expected), "{}", said(&log));
        wait_for_receipt(&log, &server, &log.statement(&format!("urn:example:new:{size}")));
        drop(server);
    }
    drop(db);
    second.state().mode = Mode::Sign;
    let server = start(&log, &[]);
    wait_until("the next quorum", || statuses(&server) == (200, 200));
}

/// SRV-507: the rule off, and on again. What got a receipt meanwhile keeps it.
#[test]
fn the_rule_can_be_turned_off_and_on_again() {
    let stub = Stub::new(Mode::Status(500, ""));
    let log = Log::with(|setup| setup.witnesses(&stub.policy()).receipt_after_quorum());
    let server = start(&log, &[]);
    let first = wait_for_receipt(&log, &server, &log.statement("urn:example:1"));
    drop(server);
    change_policy(&log, &PolicyChanges::default().receipt_after_quorum(false));
    let server = start(&log, &[]);
    assert_eq!(server.get(&first).status, 200, "nobody waits");
    assert_eq!(register(&log, &server, "urn:example:2"), 5);
    let second = format!("/entries/{}", log.entry(4));
    drop(server);

    change_policy(&log, &PolicyChanges::default().receipt_after_quorum(true));
    let server = start(&log, &[]);
    for path in [&first, &second] {
        let reply = server.get(path);
        assert_eq!((reply.status, tree_size(&reply.body)), (200, 5), "from before the rule");
    }
    let third = wait_for_receipt(&log, &server, &log.statement("urn:example:3"));
    assert_eq!(server.get(&format!("/entries/{}", log.entry(5))).status, 204, "the policy too");
    stub.state().mode = Mode::Sign;
    wait_until("the quorum", || server.get(&third).status == 200);
    assert_eq!(tree_size(&server.get(&first).body), 7, "SRV-502");
}

/// SRV-507, SRV-517: a program that uses the library asks the witnesses itself.
#[test]
fn the_library_gets_receipts_that_wait() {
    let stub = Stub::new(Mode::Status(500, ""));
    let log = Log::with(|setup| setup.witnesses(&stub.policy()).receipt_after_quorum());
    let service = scitt_server::Service::open(log.path()).expect("the log");
    let service = service.witness_access(&WitnessAccess::default().allow_http()).expect("access");
    let service = Arc::new(service);
    service.ask_witnesses().expect("the log");
    let statement = log.statement("urn:example:1");
    let registered = service.register(&statement).expect("an entry");
    assert!(service.receipt_after_quorum() && registered.receipt().is_none());
    assert_eq!(service.send_checkpoint(), Ok(false), "it does not sign");
    assert_eq!(service.receipt(registered.id()), Ok(None));
    assert!(service.statement(registered.id()).expect("the log").is_some(), "it is there");
    stub.state().mode = Mode::Sign;
    assert_eq!(service.send_checkpoint(), Ok(true));
    let receipt = service.receipt(registered.id()).expect("the log").expect("a receipt");
    assert_eq!(tree_size(&receipt), 3);
    let again = service.register(&statement).expect("an entry");
    assert!(again.receipt().is_some(), "at once");
}

/// SRV-516: a number that cannot be read is an error that somebody sees.
#[test]
fn a_metric_that_cannot_be_read_is_counted() {
    let stub = Stub::new(Mode::Status(500, ""));
    let log = Log::with(|setup| setup.witnesses(&stub.policy()).receipt_after_quorum());
    let server = start(&log, &[]);
    wait_for_receipt(&log, &server, &log.statement("urn:example:1"));
    assert!(is(metric(&server, "scitt_metrics_read_errors_total"), 0.0));
    let db = rusqlite::Connection::open(log.database()).expect("the database");
    db.execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM entry WHERE number = 0")
        .expect("a damaged log");
    wait_until("it is counted", || metric(&server, "scitt_metrics_read_errors_total") >= 1.0);
    assert!(said(&log).contains("METRICS: the waiting receipts: "), "{}", said(&log));
}

/// A log without witnesses gets them by a new policy, and is as before until
/// then. With `quorum none` they are asked, and nobody waits for them.
#[test]
fn a_policy_brings_witnesses_and_takes_them_out() {
    let log = Log::with(|setup| setup);
    let server = start(&log, &[]);
    assert_eq!(server.post(&log.statement("urn:example:1")).status, 201, "at once");
    assert_eq!(served(&server, ""), served(&server, "/newest"), "the same");
    let page = String::from_utf8(server.get("/").body).expect("a text");
    assert!(page.contains("asks for no witnesses"), "{page}");
    let address = server.metrics.expect("an address");
    let text = common::send(address, "GET", "/metrics", &[], b"").expect("the metrics").body;
    let text = String::from_utf8(text).expect("a text");
    assert!(!text.contains("cosignature") && !text.contains("quorum"), "{text}");
    drop(server);

    let apply = |witnesses: &str| {
        let changes = PolicyChanges::default().witnesses(witnesses);
        let policy = next_policy(log.path(), &changes).expect("a policy");
        let key = read_private_key(&log.path().join("operator-key.pem")).expect("the operator key");
        let signed = sign_change(Change::Policy, policy.as_bytes(), &key).expect("a signature");
        let access = WitnessAccess::default().allow_http();
        scitt_server::apply(log.path(), None, &access, Change::Policy, signed.statement())
            .expect("a new policy");
    };
    let stub = Stub::new(Mode::Sign);
    apply(&stub.policy().replace("quorum s", "quorum none"));
    let server = start(&log, &[]);
    let signed = |size: u64| {
        let expected = Some((size, vec![ORIGIN.to_owned(), STUB.to_owned()]));
        wait_until("it signs", || served(&server, "/newest") == expected);
    };
    assert_eq!(served(&server, "").map(|found| found.0), Some(4), "nobody waits for it");
    signed(4);
    let statement = log.statement("urn:example:2");
    assert_eq!(send(&log, &server, &statement), 5);
    assert_eq!(register(&log, &server, "urn:example:3"), 6);
    assert_eq!(send(&log, &server, &statement), 6, "the newest");
    signed(6);
    drop(server);

    apply(&stub.policy());
    let server = start(&log, &[]);
    wait_until("it signs", || served(&server, "").is_some_and(|found| found.0 == 7));
    let page = String::from_utf8(server.get("/").body).expect("a text");
    assert!(page.contains("Its policy names witnesses"), "{page}");
    drop(server);
    apply("quorum none\n");
    stub.state().requests.clear();
    let server = start(&log, &[]);
    assert_eq!(server.post(&log.statement("urn:example:4")).status, 201, "at once");
    assert_eq!(served(&server, "").map(|found| found.0), Some(9));
    assert!(stub.state().requests.is_empty(), "it is no longer asked");
    drop(server);
    scitt_server::verify(log.path(), &[]).expect("a good log");
}
