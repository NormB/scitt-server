// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What needs a clock of the test's own, or a look inside. The program is
//! tested in tests/witness.rs.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, AtomicU64};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt as _;
use scitt::signer::SigningKey;
use scitt::statement::HashAlgorithm;
use scitt::tree;
use tokio::sync::Notify;

use super::*;

const ORIGIN: &str = "log.example/1";
const NAME: &str = "w.example";
const START: u64 = 1_798_001_000;

/// A directory that is removed at the end.
struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Relaxed);
        let name = format!("scitt-server-witness-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).expect("a new directory");
        Self(path)
    }

    fn data(&self) -> PathBuf {
        self.0.join("witness")
    }

    fn write_logs(&self, keys: &[KeyLine]) {
        let lines: String =
            keys.iter().map(|key| format!("log {key}\n")).collect::<Vec<_>>().concat();
        std::fs::write(self.0.join("logs"), lines).expect("a file");
    }

    fn open(&self, options: &WitnessOptions, clock: &Arc<AtomicU64>) -> Witness {
        let opened = Witness::open(&self.data(), &self.0.join("logs"), options);
        let mut witness = opened.expect("the witness");
        let clock = Arc::clone(clock);
        witness.clock = Box::new(move || clock.load(Relaxed));
        witness
    }

    fn evidence(&self, kind: EvidenceKind) -> Vec<Evidence> {
        let mut found = evidence(&self.data()).expect("the evidence");
        found.retain(|evidence| evidence.kind == kind);
        found
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A log and a new witness that knows it.
fn log_and_witness() -> (Directory, Signer) {
    let directory = Directory::new();
    let log = Signer::generate(Role::Log, ORIGIN, false).expect("keys");
    init(&directory.data(), NAME, false).expect("a witness");
    directory.write_logs(&log.lines());
    (directory, log)
}

fn leaves(count: u64) -> Vec<Hash> {
    (0..count).map(|n| tree::leaf_hash(&n.to_be_bytes())).collect()
}

/// The body of a request with the good checkpoint of `size` entries.
fn request(log: &Signer, older: u64, size: u64) -> String {
    let root = tree::root(size, tree::from_leaves(&leaves(size))).expect("a root");
    let path = tree::consistency_proof(older, size, tree::from_leaves(&leaves(size)));
    body(log, older, &path.expect("a proof"), size, root)
}

fn body(log: &Signer, older: u64, path: &[Hash], size: u64, root: Hash) -> String {
    let note = log.sign(size, root, 7).expect("a signature");
    // The library writes no request with a proof that cannot be right.
    let path: String = path.iter().map(|hash| STANDARD.encode(hash) + "\n").collect();
    format!("old {older}\n{path}\n{note}")
}

/// The status and the text of an answer that did not go over the network.
fn text(answer: Answer) -> (u16, String) {
    let status = answer.status().as_u16();
    let body = tokio::runtime::Builder::new_current_thread().build().expect("a thread");
    let body = body.block_on(answer.into_body().collect()).expect("a body").to_bytes();
    (status, String::from_utf8(body.to_vec()).expect("a text"))
}

fn ask(witness: &Witness, body: &str) -> (u16, String) {
    text(witness.add_checkpoint(body.as_bytes()).expect("the storage works"))
}

/// A witness that listens, until it is stopped.
struct Running {
    address: SocketAddr,
    stop: Arc<Notify>,
    thread: std::thread::JoinHandle<Result<(), Error>>,
}

impl Running {
    fn start(witness: Witness) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let stop = Arc::new(Notify::new());
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
            let stopped = stopped.notified();
            runtime.expect("threads").block_on(http::run_until(witness, listener, stopped))
        });
        Self { address, stop, thread }
    }

    fn stop(self) -> Result<(), Error> {
        self.stop.notify_one();
        self.thread.join().expect("no panic")
    }

    /// The status, the head and the body.
    fn send(&self, method: &str, path: &str, body: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(self.address).expect("a connection");
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: w.example\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).expect("a request");
        stream.write_all(body.as_bytes()).expect("a body");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("an answer");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head");
        let status = head.split(' ').nth(1).and_then(|status| status.parse().ok());
        (status.expect("a status"), head.to_ascii_lowercase(), body.to_owned())
    }
}

/// The key of the witness in the vectors, of which docs/vectors/generate.py
/// has the seed.
fn witness_of_the_vectors(line: &KeyLine) -> Signer {
    let seed = HashAlgorithm::Sha256.digest(b"scitt-server test vector: witness 4");
    // PKCS #8 with the seed of an ML-DSA-44 key, RFC 9881 section 6.
    let head =
        b"\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x04\x22\x80\x20";
    let der = STANDARD.encode([&head[..], &seed].concat());
    let label = "PRIVATE KEY";
    let pem = format!("-----BEGIN {label}-----\n{der}\n-----END {label}-----\n");
    let key = SigningKey::from_pkcs8_pem(&pem).expect("a key");
    let signer = Signer::new(Role::Witness, line.name(), vec![key]).expect("a key line");
    assert_eq!(signer.lines(), std::slice::from_ref(line), "the key of the vectors");
    signer
}

/// The three lines that say what a checkpoint is about.
fn head_of(note: &str) -> String {
    note.lines().take(3).collect::<Vec<_>>().join("\n")
}

/// WIT-104, WIT-101, WIT-108: every run of docs/vectors/witness.json, with a new
/// start after each new state.
#[test]
fn the_vectors_are_answered_over_http() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/witness.json");
    let file = std::fs::read(file).expect("the vectors");
    let file: serde_json::Value = serde_json::from_slice(&file).expect("JSON");
    let key: KeyLine = file["witness"].as_str().expect("a text").parse().expect("a key line");
    let runs = file["runs"].as_array().expect("a list");
    assert_eq!(runs.len(), 3, "all runs");
    for run in runs {
        let directory = Directory::new();
        create(&directory.data(), &witness_of_the_vectors(&key)).expect("a witness");
        let lines = run["logs"].as_array().expect("a list").iter();
        let logs: Vec<KeyLine> =
            lines.map(|line| line.as_str().expect("a text").parse().expect("a key line")).collect();
        directory.write_logs(&logs);
        let monitoring = rules::monitoring_path(logs[0].name());
        let clock = Arc::new(AtomicU64::new(0));
        let start = || Running::start(directory.open(&WitnessOptions::default(), &clock));
        let mut running = start();
        let mut last = running.send("GET", &monitoring, "");
        assert_eq!(last.0, 404, "nothing is signed yet");
        let (mut answered, mut forks, mut suspects) = (String::new(), Vec::new(), Vec::new());

        for step in run["steps"].as_array().expect("a list") {
            let name = &step["name"];
            let time = step["time"].as_u64().expect("a time");
            clock.store(time, Relaxed);
            let request = step["request"].as_str().expect("a text");
            let (status, head, body) = running.send("POST", "/add-checkpoint", request);
            assert_eq!(Some(u64::from(status)), step["status"].as_u64(), "{name}: {body}");
            let (_, note) = request.split_once("\n\n").expect("a checkpoint");
            match step["evidence"].as_str() {
                Some("fork") => forks.push(head_of(note)),
                Some(_) if !suspects.contains(&head_of(note)) => suspects.push(head_of(note)),
                _ => {}
            }
            let now = running.send("GET", &monitoring, "");
            if status != 200 {
                assert_eq!((now.0, &now.2), (last.0, &last.2), "{name}: the state is as before");
                let expected = step["body"].as_str();
                assert!(expected.is_none_or(|expected| body == expected), "{name}: {body}");
                assert_eq!(
                    head.contains("content-type: text/x.tlog.size"),
                    status == 409,
                    "{head}"
                );
                continue;
            }
            if step["again"] == true {
                assert_eq!(body, answered, "{name}: the stored answer");
            }
            let text = note.split_inclusive("\n\n").next().expect("a text");
            let signed = SignedCheckpoint::read(now.2.as_bytes()).expect("a checkpoint");
            let verified = signed.verify(&logs, std::slice::from_ref(&key)).expect("signed");
            assert_eq!(verified.cosignatures().len(), 1, "{name}: by the witness");
            assert_eq!(verified.cosignatures()[0].time, time, "{name}: the time");
            assert!(now.2.starts_with(text) && now.2.ends_with(&body), "{name}: {}", now.2);
            (answered, last) = (body, now);
            assert_eq!(running.stop(), Ok(()), "{name}: it stops");
            running = start();
            let (status, _, stored) = running.send("GET", &monitoring, "");
            assert_eq!((status, &stored), (200, &last.2), "{name}: after a new start");
        }
        assert_eq!(running.stop(), Ok(()), "it stops");

        let kept = directory.evidence(EvidenceKind::Fork);
        assert_eq!(kept.len(), usize::from(!forks.is_empty()), "the first fork only");
        for fork in &kept {
            assert_eq!(head_of(&fork.notes[1]), forks[0], "the second version");
        }
        let kept = directory.evidence(EvidenceKind::Suspect);
        let kept: Vec<_> = kept.iter().map(|suspect| head_of(&suspect.notes[0])).collect();
        assert_eq!(kept, suspects, "each checkpoint once");
    }
}

/// WIT-105: what is compared is what is replaced. If another process has written
/// to the database, nothing is signed any more, and its state stays.
#[test]
fn a_state_that_somebody_else_has_changed_is_not_replaced() {
    let (directory, log) = log_and_witness();
    let clock = Arc::new(AtomicU64::new(START));
    let db = rusqlite::Connection::open(directory.data().join(files::WITNESS_DATABASE));
    let db = db.expect("the database");
    let state = || {
        let note = db.query_row("SELECT note FROM state", [], |row| row.get::<_, String>(0));
        note.expect("one state")
    };
    // Of a log that this witness has not signed for yet, and of one that it has.
    for (before, older, size, change) in [
        (None, 0, 3, "INSERT INTO state VALUES ('log.example/1', 'x')"),
        (Some((0, 3)), 3, 5, "UPDATE state SET note = 'x'"),
    ] {
        db.execute("DELETE FROM state", []).expect("no state");
        let witness = directory.open(&WitnessOptions::default(), &clock);
        if let Some((older, size)) = before {
            assert_eq!(ask(&witness, &request(&log, older, size)).0, 200, "it works");
        }
        assert_eq!(db.execute(change, []), Ok(1), "a change");
        let error = witness.add_checkpoint(request(&log, older, size).as_bytes());
        let error = error.map(text).expect_err("no answer").to_string();
        assert!(error.contains("somebody else"), "{error}");
        assert_eq!(state(), "x", "nothing is stored");
        assert!(witness.add_checkpoint(b"").is_ok(), "a request without a log changes nothing");
        let again = witness.add_checkpoint(request(&log, older, size).as_bytes());
        assert!(again.is_err(), "it signs no more");
    }
}

/// WIT-105 and SRV-306: without a stored state there is no answer, and nothing
/// goes on.
#[test]
fn a_state_that_cannot_be_stored_is_not_answered_and_stops_the_witness() {
    let (directory, log) = log_and_witness();
    let clock = Arc::new(AtomicU64::new(START));
    let open = || directory.open(&WitnessOptions::default(), &clock);
    let witness = open();
    assert_eq!(ask(&witness, &request(&log, 0, 3)).0, 200, "it works");
    let blocked = || {
        let db = rusqlite::Connection::open(directory.data().join(files::WITNESS_DATABASE));
        let db = db.expect("the database");
        db.execute_batch("BEGIN IMMEDIATE").expect("the right to write");
        db
    };
    let block = blocked();
    assert!(witness.add_checkpoint(request(&log, 3, 5).as_bytes()).is_err(), "not stored");
    drop(block);
    let after = witness.add_checkpoint(request(&log, 3, 5).as_bytes());
    assert!(after.is_err(), "it does not try again");
    let monitoring = rules::monitoring_path(ORIGIN);
    assert!(witness.last_checkpoint(&monitoring).is_err(), "nothing is served either");
    drop(witness);

    let running = Running::start(open());
    let block = blocked();
    let (status, _, body) = running.send("POST", "/add-checkpoint", &request(&log, 3, 5));
    assert_eq!(status, 500, "{body}");
    assert!(!body.contains('\u{2014}'), "no signature leaves: {body}");
    drop(block);
    assert!(running.thread.join().expect("no panic").is_err(), "it ends by itself");

    let witness = open();
    assert_eq!(ask(&witness, &request(&log, 0, 5)), (409, "3\n".to_owned()), "as before");
    assert_eq!(ask(&witness, &request(&log, 3, 5)).0, 200, "it goes on");
}

/// WIT-108 and WIT-109.
#[test]
fn the_first_fork_stays_and_the_last_wrong_proofs_are_kept() {
    let (directory, log) = log_and_witness();
    let clock = Arc::new(AtomicU64::new(START));
    let mut witness = directory.open(&WitnessOptions::default(), &clock);
    assert_eq!(ask(&witness, &request(&log, 0, 3)).0, 200, "the first checkpoint");

    // From another key nothing is kept, and nothing is counted for the log.
    let stranger = Signer::generate(Role::Log, ORIGIN, false).expect("keys");
    assert_eq!(ask(&witness, &body(&stranger, 3, &[], 3, [1; 32])).0, 403, "a fork by nobody");
    assert_eq!(ask(&witness, &body(&stranger, 3, &[[0; 32]], 9, [1; 32])).0, 403, "nor this");
    assert_eq!(evidence(&directory.data()), Ok(Vec::new()), "nothing is kept");
    let numbers = |witness: &Witness| {
        let numbers = &witness.logs[0].numbers;
        (numbers.forks.load(Relaxed), numbers.suspects.load(Relaxed))
    };
    assert_eq!(numbers(&witness), (0, 0), "nothing is counted");

    for root in 1..=3 {
        assert_eq!(ask(&witness, &body(&log, 3, &[], 3, [root; 32])).0, 422, "fork {root}");
    }
    assert_eq!(ask(&witness, &body(&log, 0, &[], 3, [4; 32])).0, 409, "a fork all the same");
    assert_eq!(numbers(&witness), (4, 0), "all are counted");

    let suspect = |size: u64| body(&log, 3, &[[0; 32]], size, [9; 32]);
    for size in 10..30 {
        clock.fetch_add(1, Relaxed);
        assert_eq!(ask(&witness, &suspect(size)).0, 422, "{size}");
        assert_eq!(ask(&witness, &suspect(size)).0, 422, "{size} again, which is there");
        assert_eq!(ask(&witness, &suspect(size + 50)).0, 429, "{size}: one more in this second");
        assert_eq!(ask(&witness, &body(&log, 3, &[], 3, [5; 32])).0, 422, "a fork is taken");
        assert_eq!(ask(&witness, &request(&log, 3, 3)).0, 200, "and the log has its answer");
        if size == 20 {
            drop(witness);
            witness = directory.open(&WitnessOptions::default(), &clock);
        }
    }
    let sizes = |kept: &[Evidence]| -> Vec<u64> {
        let size = |found: &Evidence| found.notes[0].lines().nth(1).and_then(|n| n.parse().ok());
        kept.iter().map(|found| size(found).expect("a size")).collect()
    };
    let kept = directory.evidence(EvidenceKind::Suspect);
    assert_eq!(sizes(&kept), (14..30).collect::<Vec<_>>(), "the last 16");
    assert_eq!(numbers(&witness).1, 16, "as many as are kept");

    let kept = directory.evidence(EvidenceKind::Fork);
    let [fork] = kept.as_slice() else { panic!("one fork: {kept:?}") };
    let lines = log.lines();
    let roots = fork.notes.iter().map(|note| {
        let note = SignedCheckpoint::read(note.as_bytes()).expect("a checkpoint");
        *note.verify(&lines, &[]).expect("the log signed it").checkpoint().root()
    });
    let good = tree::root(3, tree::from_leaves(&leaves(3))).expect("a root");
    assert_eq!(roots.collect::<Vec<_>>(), [good, [1; 32]], "the first one, for good");
}

/// WIT-106: after a long silence, the operator has to look at the clock.
#[test]
fn a_clock_far_ahead_has_to_be_confirmed() {
    let (directory, log) = log_and_witness();
    let now = service::now().expect("a clock");
    let clock = Arc::new(AtomicU64::new(now - MAX_CLOCK_STEP - 1000));
    let witness = directory.open(&WitnessOptions::default(), &clock);
    assert_eq!(ask(&witness, &request(&log, 0, 3)).0, 200, "a year ago");
    drop(witness);
    clock.store(now, Relaxed);

    let has = |witness: &Witness, word: &str| witness.warnings().any(|line| line.starts_with(word));
    let witness = directory.open(&WitnessOptions::default(), &clock);
    assert!(has(&witness, "CLOCK: "), "{:?}", witness.warnings);
    assert_eq!(ask(&witness, &request(&log, 3, 5)).0, 503, "not now");
    assert!(witness.state.lock().expect("a state").logs[0].last_notice.is_some(), "it is said");
    drop(witness);

    let witness = directory.open(&WitnessOptions::default().confirm_clock(), &clock);
    assert!(has(&witness, "CLOCK CONFIRMED: "), "{:?}", witness.warnings);
    assert_eq!(ask(&witness, &request(&log, 3, 5)).0, 200, "confirmed");
    clock.store(now - 10, Relaxed);
    assert_eq!(ask(&witness, &request(&log, 5, 6)).0, 503, "never back");
    drop(witness);
    clock.store(now + 1, Relaxed);
    let witness = directory.open(&WitnessOptions::default(), &clock);
    assert_eq!(ask(&witness, &request(&log, 5, 6)).0, 200, "once was enough");
}
