// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A small transparency service that keeps to RFC 10103, with places for faults,
//! and the program.
#![allow(dead_code, reason = "each test program uses a part of this")]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt::statement::{CoseStatement, HashAlgorithm, Statement};
use scitt::tree;
use serde_json::Value as Json;

pub const ISSUER: &str = "https://issuer.example";
pub const PROBLEM: &str = "application/concise-problem-details+cbor";

pub type Map = Vec<(Value, Value)>;

pub fn cbor(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("a vector takes it");
    bytes
}

pub fn remove(map: &mut Map, label: i64) {
    let before = map.len();
    map.retain(|(name, _)| *name != label.into());
    assert_eq!(map.len() + 1, before, "it had the label {label}");
}

pub fn set(map: &mut Map, label: i64, value: Value) {
    map.retain(|(name, _)| *name != label.into());
    map.push((label.into(), value));
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// With the query.
    pub path: String,
    /// In lower case, as `name: value`.
    pub headers: Vec<String>,
    pub body: Vec<u8>,
    /// How many requests for this path came before.
    pub before: usize,
}

impl Request {
    /// A `GET` of a receipt that the service has.
    pub fn is_for_receipt(&self, reply: &Reply) -> bool {
        self.path.starts_with("/entries/") && reply.status < 300
    }
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    fn new(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self { status, headers: vec![("Content-Type", content_type.to_owned())], body }
    }

    pub fn problem(status: u16, title: &str) -> Self {
        let members = [(-1, title), (-2, "More about it")];
        let members = members.map(|(label, text)| (label.into(), text.into()));
        Self::new(status, PROBLEM, cbor(&Value::Map(members.into())))
    }

    pub fn drop_header(&mut self, name: &str) {
        self.headers.retain(|(found, _)| *found != name);
    }

    pub fn header(&mut self, name: &'static str, value: impl Into<String>) {
        self.drop_header(name);
        self.headers.push((name, value.into()));
    }

    /// Changes the body, which is a map in CBOR.
    pub fn change_map(&mut self, change: impl FnOnce(&mut Map)) {
        let value = ciborium::from_reader(self.body.as_slice()).expect("CBOR");
        let Value::Map(mut map) = value else { panic!("a map") };
        change(&mut map);
        self.body = cbor(&Value::Map(map));
    }
}

/// What the service does otherwise than it should, and what it may do in one way
/// or another. The usual one registers at once and has no fault.
#[derive(Clone)]
pub struct Behavior {
    /// It answers with 202, then once with 204, and only then with the receipt.
    pub running: bool,
    /// It answers wrong statements with 202, too, and then with 404.
    pub late: bool,
    /// It makes a new entry each time a statement comes, also one it knows.
    pub appends: bool,
    /// It registers a statement that is wrong in this way.
    pub accepts: &'static str,
    /// The kids of its keys, if they are not the thumbprints. It signs with the
    /// first.
    pub kids: &'static [&'static [u8]],
    /// Changes each key that it sends.
    pub key: fn(&mut Map),
    /// Changes the protected header of a receipt before it is signed.
    pub protected: fn(&mut Map),
    /// Changes the unprotected header of a receipt.
    pub unprotected: fn(&mut Map),
    /// Sent in place of the key set.
    pub key_set: Option<Vec<u8>>,
    /// How the entry is made from the registered form of a statement.
    pub entry: fn(&[u8]) -> Vec<u8>,
    /// Changes an answer.
    pub reply: fn(&Request, &mut Reply),
    /// Answers in place of the service.
    pub instead: fn(&Request) -> Option<Reply>,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            running: false,
            late: false,
            appends: false,
            accepts: "nothing",
            kids: &[],
            key: |_| {},
            protected: |_| {},
            unprotected: |_| {},
            key_set: None,
            entry: |form| HashAlgorithm::Sha256.digest(form),
            reply: |_, _| {},
            instead: |_| None,
        }
    }
}

struct Entry {
    receipt: Vec<u8>,
    polls: usize,
}

struct State {
    behavior: Behavior,
    keys: Vec<(Vec<u8>, SigningKey)>,
    issuer: SigningKey,
    entries: Mutex<HashMap<String, Entry>>,
    requests: Mutex<Vec<Request>>,
}

pub struct Service {
    pub address: SocketAddr,
    state: Arc<State>,
}

impl Service {
    /// Starts it on every address of this machine. It ends with the process.
    pub fn start(behavior: Behavior) -> Self {
        let new = || SigningKey::generate(KeyType::P256).expect("a key");
        let keys = if behavior.kids.is_empty() {
            let key = new();
            vec![(key.public_key().thumbprint().to_vec(), key)]
        } else {
            behavior.kids.iter().map(|kid| (kid.to_vec(), new())).collect()
        };
        let state = Arc::new(State {
            behavior,
            keys,
            issuer: SigningKey::generate(KeyType::MlDsa65).expect("a key"),
            entries: Mutex::default(),
            requests: Mutex::default(),
        });
        let listener = TcpListener::bind("0.0.0.0:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // A client that goes away is the matter of the test.
                let _ = shared.serve(stream);
            }
        });
        Self { address: ([127, 0, 0, 1], port).into(), state }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn requests(&self) -> Vec<Request> {
        self.state.requests.lock().expect("the requests").clone()
    }

    pub fn entries(&self) -> usize {
        self.state.entries.lock().expect("the entries").len()
    }

    /// Runs the program with the key of the issuer that this service accepts.
    pub fn test(&self, more: &[&str]) -> Ended {
        let place = tempfile::tempdir().expect("a directory");
        let key = self.write_key(&place);
        let key = key.to_str().expect("a path");
        run(&[&["--url", &self.url(), "--key", key, "--issuer", ISSUER], more].concat())
    }

    pub fn write_key(&self, place: &tempfile::TempDir) -> PathBuf {
        write_key(place, &self.state.issuer)
    }
}

pub fn write_key(place: &tempfile::TempDir, key: &SigningKey) -> PathBuf {
    let path = place.path().join("issuer.pem");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    std::fs::write(&path, pem.as_str()).expect("a file");
    path
}

impl State {
    fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            lines.push(line.to_owned());
        }
        let Some(first) = lines.first() else { return Ok(()) };
        let mut words = first.split(' ').map(str::to_owned);
        let (method, path) = (words.next().expect("a method"), words.next().expect("a path"));
        let headers: Vec<_> = lines[1..].iter().map(|line| line.to_ascii_lowercase()).collect();
        let len = headers.iter().find_map(|line| line.strip_prefix("content-length: "));
        let mut body = vec![0; len.map_or(0, |len| len.parse().expect("a length"))];
        reader.read_exact(&mut body)?;
        let request = {
            let mut requests = self.requests.lock().expect("the requests");
            let before = requests.iter().filter(|request| request.path == path).count();
            requests.push(Request { method, path, headers, body, before });
            requests.last().expect("this one").clone()
        };
        let reply = (self.behavior.instead)(&request).unwrap_or_else(|| {
            let mut reply = self.answer(&request);
            (self.behavior.reply)(&request, &mut reply);
            reply
        });
        let mut head = format!("HTTP/1.1 {} Answer\r\nConnection: close\r\n", reply.status);
        for (name, value) in &reply.headers {
            write!(head, "{name}: {value}\r\n").expect("a string takes it");
        }
        if reply.status != 204 {
            write!(head, "Content-Length: {}\r\n", reply.body.len()).expect("a string takes it");
        }
        stream.write_all(&[head.as_bytes(), b"\r\n", &reply.body].concat())
    }

    fn cose_keys(&self) -> Vec<(&[u8], Value)> {
        let write = |(kid, key): &(Vec<u8>, SigningKey)| {
            let bytes = key.public_key().to_cose_key();
            let Ok(Value::Map(mut map)) = ciborium::from_reader(bytes.as_slice()) else {
                panic!("a COSE key is a map")
            };
            map.push((2.into(), Value::Bytes(kid.clone())));
            (self.behavior.key)(&mut map);
            Value::Map(map)
        };
        self.keys.iter().map(|key| (key.0.as_slice(), write(key))).collect()
    }

    fn answer(&self, request: &Request) -> Reply {
        let path = request.path.split('?').next().expect("a path");
        if request.method == "POST" && path == "/entries" {
            return self.register(&request.body);
        }
        if path == "/.well-known/scitt-keys" {
            if let Some(body) = &self.behavior.key_set {
                return Reply::new(200, "application/cbor", body.clone());
            }
            let keys = self.cose_keys().into_iter().map(|(_, key)| key).collect();
            return Reply::new(200, "application/cbor", cbor(&Value::Array(keys)));
        }
        if let Some(name) = path.strip_prefix("/.well-known/scitt-keys/") {
            let mut keys = self.cose_keys().into_iter();
            let named = |kid: &[u8]| name == URL_SAFE_NO_PAD.encode(kid) || name.as_bytes() == kid;
            return match keys.find(|(kid, _)| named(kid)) {
                Some((_, key)) => Reply::new(200, "application/cbor", cbor(&key)),
                None => Reply::problem(404, "No such key"),
            };
        }
        let mut entries = self.entries.lock().expect("the entries");
        let entry = path.strip_prefix("/entries/").and_then(|id| entries.get_mut(id));
        let Some(entry) = entry else { return Reply::problem(404, "Not Found") };
        entry.polls += 1;
        if self.behavior.running && entry.polls == 1 {
            let mut reply = Reply { status: 204, headers: Vec::new(), body: Vec::new() };
            reply.header("Cache-Control", "no-store");
            reply.header("Retry-After", "0");
            return reply;
        }
        Reply::new(200, "application/cose", entry.receipt.clone())
    }

    fn register(&self, statement: &[u8]) -> Reply {
        if let Err(wrong) = self.check(statement) {
            if wrong != self.behavior.accepts {
                if !self.behavior.late {
                    return Reply::problem(400, wrong);
                }
                let mut reply = Reply { status: 202, headers: Vec::new(), body: Vec::new() };
                reply.header("Location", "/entries/failed");
                return reply;
            }
        }
        let form = CoseStatement::read(statement)
            .map_or(statement.to_vec(), |statement| statement.registered_form());
        let mut id = URL_SAFE_NO_PAD.encode(HashAlgorithm::Sha256.digest(&form));
        let mut entries = self.entries.lock().expect("the entries");
        let again = entries.contains_key(&id);
        if again && self.behavior.appends {
            id.push_str("-again");
        }
        // The other hashes on the way to the root: the entry is the last one.
        let path = if again && self.behavior.appends { 2 } else { 1 };
        let receipt = self.receipt(&(self.behavior.entry)(&form), path);
        let known = again;
        entries.entry(id.clone()).or_insert(Entry { receipt: receipt.clone(), polls: 0 });
        let mut reply = if self.behavior.running && !known {
            Reply { status: 202, headers: Vec::new(), body: Vec::new() }
        } else {
            Reply::new(201, "application/cose", receipt)
        };
        reply.header("Location", format!("/entries/{id}"));
        reply
    }

    /// What is wrong with a statement.
    fn check(&self, bytes: &[u8]) -> Result<(), &'static str> {
        let cose = CoseStatement::read(bytes).map_err(|_| "malformed")?;
        if cose.payload().is_none() {
            return Err("no payload");
        }
        if cose.algorithm_number() != -49 {
            return Err("algorithm");
        }
        let statement = Statement::read(bytes).map_err(|_| "headers")?;
        if statement.key_id().is_none() && statement.certificates().is_empty() {
            return Err("headers");
        }
        statement.verify(self.issuer.public_key()).map(|_| ()).map_err(|_| "signature")
    }

    /// The receipt for the last entry of a log with as many entries as the path has
    /// steps: two for one step, four for two.
    fn receipt(&self, entry: &[u8], steps: usize) -> Vec<u8> {
        let (kid, key) = &self.keys[0];
        let claims = [(1, "https://log.example"), (2, "urn:example:1")];
        let claims = claims.map(|(label, text)| (label.into(), text.into()));
        let mut protected: Map = vec![
            (1.into(), (-7).into()),
            (4.into(), Value::Bytes(kid.clone())),
            (15.into(), Value::Map(claims.into())),
            (395.into(), 1.into()),
        ];
        (self.behavior.protected)(&mut protected);
        let protected = cbor(&Value::Map(protected));
        let neighbor = [7; 32];
        let leaf = tree::leaf_hash(entry);
        let root = (0..steps).fold(leaf, |node, _| tree::node_hash(&neighbor, &node));
        let signed = cbor(&Value::Array(vec![
            "Signature1".into(),
            Value::Bytes(protected.clone()),
            Value::Bytes(Vec::new()),
            Value::Bytes(root.to_vec()),
        ]));
        let path = Value::Array(vec![Value::Bytes(neighbor.to_vec()); steps]);
        let size = 1 << steps;
        let proof = cbor(&Value::Array(vec![size.into(), (size - 1).into(), path]));
        let proofs = Value::Map(vec![((-1).into(), Value::Array(vec![Value::Bytes(proof)]))]);
        let mut unprotected: Map = vec![(396.into(), proofs)];
        (self.behavior.unprotected)(&mut unprotected);
        cbor(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(unprotected),
                Value::Null,
                Value::Bytes(key.sign(&signed).expect("a signature")),
            ])),
        ))
    }
}

/// How the program ended.
#[derive(Debug)]
pub struct Ended {
    pub status: i32,
    pub json: Json,
    pub stderr: String,
}

impl Ended {
    /// The names of the checks with this result.
    pub fn checks(&self, result: &str) -> Vec<&str> {
        let checks = self.json["checks"].as_array().expect("a list");
        let found = checks.iter().filter(|check| check["result"] == result);
        found.map(|check| check["name"].as_str().expect("a name")).collect()
    }
}

pub fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scitt-conformance"));
    command.args(arguments);
    command
}

/// Runs the program, which prints JSON unless it ends before its first check. The
/// services of most tests have plain HTTP on a loopback address.
pub fn run(arguments: &[&str]) -> Ended {
    let output =
        command(arguments).args(["--allow-http", "--json", "-"]).output().expect("it runs");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8");
    let json = if output.stdout.is_empty() {
        Json::Null
    } else {
        serde_json::from_slice(&output.stdout).expect("JSON")
    };
    Ended { status: output.status.code().expect("a status"), json, stderr }
}
