// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A log that asks a witness for its signature, a witness in a directory of its
//! own, and a web server that shows what a test wants.

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use scitt::checkpoint::{
    Checkpoint, KeyLine, SignatureType, SignedCheckpoint, add_checkpoint_request,
};
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt::tree::{self, Hash};
use scitt::witness::monitoring_path;

use super::{Directory, Reply, Server, program, send};

pub const NAME: &str = "w.example";

/// A log of which only the tree matters.
#[derive(Clone)]
pub struct TestLog {
    key: Arc<SigningKey>,
    pub line: KeyLine,
    leaves: Vec<Hash>,
}

impl TestLog {
    /// A log that can show up to `size` entries.
    pub fn new(origin: &str, size: u64) -> Self {
        Self::with_key(origin, size, KeyType::MlDsa44)
    }

    pub fn with_key(origin: &str, size: u64, key_type: KeyType) -> Self {
        let kind = match key_type {
            KeyType::MlDsa44 => SignatureType::MlDsa44Cosignature,
            _ => SignatureType::Ed25519,
        };
        let key = SigningKey::generate(key_type).expect("a key");
        let line = KeyLine::new(origin, kind, key.public_key().clone()).expect("a key line");
        let leaves = (0..size).map(|number| tree::leaf_hash(&number.to_be_bytes())).collect();
        Self { key: Arc::new(key), line, leaves }
    }

    /// A log that is somewhere else, of which the key and the entries are known.
    pub fn of(key: SigningKey, line: KeyLine, leaves: Vec<Hash>) -> Self {
        Self { key: Arc::new(key), line, leaves }
    }

    /// Another version of the log, with other entries from `first` on.
    pub fn other_from(&self, first: usize) -> Self {
        let mut other = self.clone();
        for leaf in &mut other.leaves[first..] {
            *leaf = tree::leaf_hash(leaf);
        }
        other
    }

    pub fn note(&self, size: u64) -> SignedCheckpoint {
        self.note_at(size, 7)
    }

    /// With this time in the signature.
    pub fn note_at(&self, size: u64, time: u64) -> SignedCheckpoint {
        let root = tree::root(size, tree::from_leaves(&self.leaves)).expect("a root");
        let checkpoint = Checkpoint::new(self.line.name(), size, root).expect("a checkpoint");
        let signature = self.key.sign(&checkpoint.to_be_signed(&self.line, time));
        let mut note = SignedCheckpoint::new(checkpoint);
        note.add_signature(&self.line, time, &signature.expect("a signature")).expect("its own");
        note
    }

    /// The body of a request to a witness.
    pub fn request(&self, older: u64, size: u64) -> String {
        let path = tree::consistency_proof(older, size, tree::from_leaves(&self.leaves));
        let path = path.expect("a proof");
        add_checkpoint_request(older, &path, &self.note(size)).expect("a request")
    }

    /// The time in the answer of a witness to a request for `size`.
    pub fn check_answer(&self, size: u64, answer: &[u8], witness: &[KeyLine]) -> u64 {
        let mut note = self.note(size);
        note.add_witness_answer(answer, witness).expect("signature lines");
        self.times(&note, witness)[0]
    }

    /// The size and the time of a checkpoint that a witness serves.
    pub fn check_served(&self, served: &[u8], witness: &[KeyLine]) -> (u64, u64) {
        let note = SignedCheckpoint::read(served).expect("a checkpoint");
        let size = note.checkpoint().size();
        assert_eq!(note.checkpoint(), self.note(size).checkpoint(), "a checkpoint of this log");
        (size, self.times(&note, witness)[0])
    }

    /// The time of each key of the witness, which all have signed.
    fn times(&self, note: &SignedCheckpoint, witness: &[KeyLine]) -> Vec<u64> {
        let verified = note.verify(std::slice::from_ref(&self.line), witness).expect("signed");
        let times: Vec<u64> = verified.cosignatures().iter().map(|found| found.time).collect();
        assert_eq!(times.len(), witness.len(), "each key of the witness has signed");
        times
    }
}

/// The directory of a witness, with its file of logs beside it.
pub struct TestWitness {
    directory: Directory,
    pub keys: Vec<KeyLine>,
}

impl TestWitness {
    pub fn new() -> Self {
        Self::named(NAME)
    }

    pub fn named(name: &str) -> Self {
        let directory = Directory::new();
        let data = directory.path().join("witness");
        let keys = scitt_server::witness::init(&data, name, false).expect("a new witness");
        Self { directory, keys }
    }

    /// A witness that knows these logs, without a URL.
    pub fn knowing(logs: &[&TestLog]) -> Self {
        let witness = Self::new();
        witness.write_logs(&logs.iter().map(|log| (*log, None)).collect::<Vec<_>>());
        witness
    }

    pub fn data(&self) -> PathBuf {
        self.directory.path().join("witness")
    }

    pub fn beside(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub fn write_logs(&self, logs: &[(&TestLog, Option<&str>)]) {
        let line = |(log, url): &(&TestLog, Option<&str>)| {
            format!("log {} {}\n", log.line, url.unwrap_or_default())
        };
        let lines: Vec<String> = logs.iter().map(line).collect();
        std::fs::write(self.beside("logs"), lines.concat()).expect("a file");
    }

    pub fn command(&self) -> Command {
        let mut command = self.command_for_tls();
        command.arg("--plain-http");
        command
    }

    /// The same, without the files for TLS that it needs.
    pub fn command_for_tls(&self) -> Command {
        let mut command = program();
        command.args(["witness", "serve", "--listen", "127.0.0.1:0", "--allow-http-to-logs"]);
        command.args(["--metrics", "127.0.0.1:0", "--data"]).arg(self.data());
        command.arg("--logs").arg(self.beside("logs"));
        command
    }

    /// Starts it. What it says on standard error is in the file `errors`.
    pub fn start(&self) -> Server {
        self.start_with(self.command())
    }

    pub fn start_with(&self, command: Command) -> Server {
        let errors = std::fs::File::create(self.beside("errors")).expect("a file");
        let started = Server::run_with(command, errors.into());
        started.unwrap_or_else(|error| panic!("{error}: {}", self.errors()))
    }

    pub fn errors(&self) -> String {
        std::fs::read_to_string(self.beside("errors")).expect("the output")
    }

    /// What it says when it refuses to start. `what` is why it has to.
    pub fn refusal(&self, what: &str) -> String {
        let path = self.beside("refusal");
        let mut command = self.command();
        command.stdin(Stdio::null()).stdout(Stdio::null());
        command.stderr(std::fs::File::create(&path).expect("a file"));
        let mut child = command.spawn().expect("a process");
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("a status") {
                break status;
            }
            if start.elapsed() > Duration::from_secs(10) {
                child.kill().expect("a kill");
                child.wait().expect("an end");
                panic!("it starts: {what}");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let refusal = std::fs::read_to_string(&path).expect("the output");
        assert!(!status.success(), "{what}: {refusal}");
        refusal
    }

    /// Copies the files of the directory to another one.
    pub fn copy_to(&self, to: &Path) {
        std::fs::create_dir_all(to).expect("a directory");
        for file in self.data().read_dir().expect("a directory") {
            let file = file.expect("a file");
            std::fs::copy(file.path(), to.join(file.file_name())).expect("a copy");
        }
    }

    /// Puts the files of a copy in the place of those that are there.
    pub fn restore(&self, from: &Path) {
        std::fs::remove_dir_all(self.data()).expect("the directory");
        std::fs::rename(from, self.data()).expect("the copy");
    }

    pub fn evidence(&self) -> String {
        let mut command = program();
        command.args(["witness", "evidence", "--data"]).arg(self.data());
        let output = command.output().expect("it ends");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).expect("a text")
    }
}

/// Sends a request to a witness.
pub fn ask(address: SocketAddr, request: &str) -> std::io::Result<Reply> {
    send(address, "POST", "/add-checkpoint", &[], request.as_bytes())
}

/// The last checkpoint that a witness serves of a log.
pub fn last(address: SocketAddr, log: &TestLog) -> Reply {
    send(address, "GET", &monitoring_path(log.line.name()), &[], b"").expect("an answer")
}

/// The value of a line of the metrics.
pub fn metric(server: &Server, name: &str) -> f64 {
    let address = server.metrics.expect("an address");
    let reply = send(address, "GET", "/metrics", &[], b"").expect("the metrics");
    let text = String::from_utf8(reply.body).expect("a text");
    let value =
        text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok());
    value.unwrap_or_else(|| panic!("{name} in\n{text}"))
}

/// Waits until `done`.
pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(30), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Reads the head of a request from `stream`, and answers with what `pages` has
/// for its path, or with 404. The text of a redirect is the address it leads to.
pub fn answer(
    stream: &mut (impl std::io::Read + std::io::Write),
    pages: &Mutex<HashMap<String, (u16, String)>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split(' ').nth(1).unwrap_or_default();
    let page = pages.lock().expect("the pages").get(path).cloned();
    let (status, body) = page.unwrap_or((404, String::new()));
    let location = match status {
        300..400 => format!("Location: {body}\r\n"),
        _ => String::new(),
    };
    let length = body.len();
    write!(stream, "HTTP/1.1 {status} X\r\n{location}Content-Length: {length}\r\n\r\n{body}")?;
    stream.flush()
}

/// A web server that shows pages of a log. It runs to the end of the test.
pub struct Pages {
    address: SocketAddr,
    pages: Arc<Mutex<HashMap<String, (u16, String)>>>,
}

impl Pages {
    pub fn new() -> Self {
        Self::serving(|stream, pages| {
            let _ = answer(stream, pages);
        })
    }

    /// `serve` answers each connection.
    pub fn serving(
        serve: impl Fn(&mut TcpStream, &Mutex<HashMap<String, (u16, String)>>) + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let pages = Arc::new(Mutex::new(HashMap::new()));
        let shown = Arc::clone(&pages);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                serve(&mut stream.expect("a connection"), &shown);
            }
        });
        Self { address, pages }
    }

    pub fn url(&self) -> String {
        format!("http://{}/log", self.address)
    }

    /// Lets the log show `body` with this status.
    pub fn show(&self, path: &str, status: u16, body: &(impl ToString + ?Sized)) {
        let page = (status, body.to_string());
        self.pages.lock().expect("the pages").insert(format!("/log{path}"), page);
    }
}
