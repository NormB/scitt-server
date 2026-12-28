// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A log in a directory of its own, the program running on it, and a small
//! HTTP client.
#![allow(dead_code, reason = "each test program uses a part of this")]

pub mod contract;
pub mod signed_again;
pub mod web;
pub mod witness;

use std::io::{BufRead as _, BufReader, Error, ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm, Unsigned};
use scitt_server::Setup;

pub const LOG: &str = "https://log.example";
pub const ISSUER: &str = "https://issuer.example";

/// A directory that is removed at the end.
pub struct Directory(PathBuf);

impl Directory {
    pub fn new() -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("scitt-server-test-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).expect("a new directory");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A new log with one issuer.
pub struct Log {
    directory: Directory,
    data: PathBuf,
    pub issuer: SigningKey,
}

impl Log {
    pub fn new(algorithm: Algorithm) -> Self {
        Self::with(|setup| setup.algorithm(algorithm))
    }

    /// A log that `change` makes different from the usual one.
    pub fn with(change: impl FnOnce(Setup) -> Setup) -> Self {
        let directory = Directory::new();
        let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let setup = change(Setup::new(LOG).issuer(ISSUER, issuer.public_key().clone()));
        let data = directory.path().join("log");
        scitt_server::init(&data, &setup).expect("a new log");
        Self { directory, data, issuer }
    }

    /// The directory of the log.
    pub fn path(&self) -> &Path {
        &self.data
    }

    /// A path outside the directory of the log.
    pub fn beside(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub fn anchor(&self) -> PathBuf {
        self.beside("log.anchor")
    }

    pub fn database(&self) -> PathBuf {
        self.path().join("log.sqlite")
    }

    /// The identifier of an entry, as an address has it.
    pub fn entry(&self, number: u64) -> String {
        let db = rusqlite::Connection::open(self.database()).expect("the database");
        let sql = "SELECT id FROM entry WHERE number = ?1";
        let id: [u8; 32] = db.query_row(sql, [number], |row| row.get(0)).expect("the entry");
        hex::encode(id)
    }

    /// A statement that the policy lets in. Each has another signature.
    pub fn statement(&self, subject: &str) -> Vec<u8> {
        sign(&self.issuer, draft(ISSUER, subject).key(self.issuer.public_key()))
    }

    pub fn start(&self) -> Server {
        Server::start(self.path()).expect("the service starts")
    }
}

pub fn draft(issuer: &str, subject: &str) -> Draft {
    let digest = HashAlgorithm::Sha256.digest(subject.as_bytes());
    Draft::hash_envelope(issuer, subject, HashAlgorithm::Sha256, &digest).expect("a statement")
}

/// `draft`, signed with a key for ML-DSA-65 or Ed25519.
pub fn sign(key: &SigningKey, draft: Draft) -> Vec<u8> {
    let algorithm = match key.public_key().key_type() {
        KeyType::MlDsa65 => Algorithm::MlDsa65,
        _ => Algorithm::Ed25519,
    };
    let unsigned: Unsigned = draft.prepare(algorithm).expect("a statement");
    unsigned.sign(key).expect("a signature")
}

pub fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_scitt-server"))
}

/// The program, serving a log on a port that was free.
pub struct Server {
    pub child: Child,
    pub address: SocketAddr,
    pub metrics: Option<SocketAddr>,
    /// Not a witness, which has another interface.
    is_log: bool,
}

impl Server {
    /// Starts it and waits until it listens.
    pub fn start(directory: &Path) -> std::io::Result<Self> {
        let mut command = program();
        command.arg("serve").arg("--data").arg(directory).args([
            "--plain-http",
            "--listen",
            "127.0.0.1:0",
        ]);
        Self::run(command)
    }

    pub fn run(command: Command) -> std::io::Result<Self> {
        Self::run_with(command, Stdio::null())
    }

    /// The same, with a place for what it writes to standard error.
    pub fn run_with(mut command: Command, errors: Stdio) -> std::io::Result<Self> {
        let has = |word| command.get_args().any(|argument| argument == word);
        let is_log = has("serve") && !has("witness");
        let mut child = command.stdout(Stdio::piped()).stderr(errors).spawn()?;
        let output = child.stdout.take().ok_or(ErrorKind::BrokenPipe)?;
        let mut metrics = None;
        for line in BufReader::new(output).lines() {
            let line = line?;
            if let Some(address) = line.strip_prefix("metrics on ") {
                metrics = address.parse().ok();
            }
            if let Some(line) = line.strip_prefix("listening on ") {
                let address = line.split(',').next().and_then(|address| address.parse().ok());
                let address = address.ok_or(ErrorKind::InvalidData)?;
                return Ok(Self { child, address, metrics, is_log });
            }
        }
        Err(Error::other(format!("it ended: {}", child.wait()?)))
    }

    /// The answer, which has to be in the contract of the interface.
    pub fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let reply = send(self.address, method, path, headers, body).expect("an answer");
        if self.is_log {
            contract::check(method, path, &reply);
        }
        reply
    }

    pub fn get(&self, path: &str) -> Reply {
        self.send("GET", path, &[], b"")
    }

    pub fn post(&self, statement: &[u8]) -> Reply {
        self.send("POST", "/entries", &[("Content-Type", "application/cose")], statement)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (found, value) = line.split_once(':')?;
            found.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    }

    /// The first word of the detail of a problem.
    pub fn word(&self) -> String {
        assert_eq!(
            self.header("content-type"),
            Some("application/concise-problem-details+cbor"),
            "a problem"
        );
        let problem: ciborium::Value =
            ciborium::from_reader(self.body.as_slice()).expect("a problem in CBOR");
        let [(title, text), (detail, words)] = problem.as_map().expect("a map").as_slice() else {
            panic!("a title and a detail")
        };
        assert_eq!((title, detail), (&(-1).into(), &(-2).into()), "the labels");
        assert!(text.as_text().is_some_and(|text| !text.is_empty()), "a title");
        let (word, sentence) =
            words.as_text().and_then(|text| text.split_once(": ")).expect("a word and a sentence");
        assert!(!sentence.is_empty(), "a sentence");
        word.to_owned()
    }
}

/// One request on a connection of its own. An answer that is cut off is an
/// error.
pub fn send(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<Reply> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut request = Vec::new();
    write!(request, "{method} {path} HTTP/1.1\r\nConnection: close\r\n")?;
    if !headers.iter().any(|(name, _)| *name == "Host") {
        request.extend_from_slice(b"Host: log.example\r\n");
    }
    for (name, value) in headers {
        write!(request, "{name}: {value}\r\n")?;
    }
    write!(request, "Content-Length: {}\r\n\r\n", body.len())?;
    stream.write_all(&request)?;
    // The service can answer and close before it has read everything.
    let _ = stream.write_all(body);
    let mut answer = Vec::new();
    let end = stream.read_to_end(&mut answer);
    let reply = parse(&answer, method);
    match (reply, end) {
        (Some(reply), _) => Ok(reply),
        (None, Err(error)) => Err(error),
        (None, Ok(_)) => Err(ErrorKind::UnexpectedEof.into()),
    }
}

fn parse(answer: &[u8], method: &str) -> Option<Reply> {
    let end = answer.windows(4).position(|four| four == b"\r\n\r\n")?;
    let head = String::from_utf8(answer[..end].to_vec()).ok()?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    let reply = Reply { status, head, body: answer[end + 4..].to_vec() };
    if status == 204 {
        // RFC 9110 section 8.6: it has no length.
        return (reply.body.is_empty() && reply.header("content-length").is_none())
            .then_some(reply);
    }
    let len: usize = reply.header("content-length")?.parse().ok()?;
    (reply.body.len() == len || method == "HEAD").then_some(reply)
}

/// One item of DER with a length below 65,536.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let [high, low] = u16::try_from(content.len()).expect("a short item").to_be_bytes();
    let head = match (high, low) {
        (0, 0..=127) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [head, content].concat()
}

/// Writes a new key and a certificate for 127.0.0.1 that it signs for itself.
/// Returns the certificate.
pub fn certificate(directory: &Path) -> Vec<u8> {
    certificate_until(directory, "21000101000000Z")
}

/// [`certificate`] that ends at this time.
pub fn certificate_until(directory: &Path, end: &str) -> Vec<u8> {
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    write_certificate(directory, &key, ("t", &key), end, "")
}

/// What somebody can make who stole the `key.pem` that `cert create` wrote in
/// `stolen`: a new key, and a certificate for 127.0.0.1 that the stolen one signs.
pub fn forged_certificate(directory: &Path, stolen: &Path) {
    let read = |name: &str| std::fs::read_to_string(stolen.join(name)).expect("a file");
    let signer = SigningKey::from_pkcs8_pem(&read("key.pem")).expect("a key");
    let name = format!("scitt-server {}", hex::encode(&signer.public_key().thumbprint()[..4]));
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let chain = read("cert.pem");
    write_certificate(directory, &key, (&name, &signer), "21000101000000Z", &chain);
}

/// RFC 5280 written out by hand. `chain` comes after the certificate.
fn write_certificate(
    directory: &Path,
    key: &SigningKey,
    (issuer, by): (&str, &SigningKey),
    end: &str,
    chain: &str,
) -> Vec<u8> {
    let sequence = |parts: &[&[u8]]| der(0x30, parts);
    let algorithm = sequence(&[b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"]);
    let name = |name: &str| {
        let pair = sequence(&[b"\x06\x03\x55\x04\x03", &der(12, &[name.as_bytes()])]);
        sequence(&[&der(0x31, &[&pair])])
    };
    let validity = sequence(&[&der(23, &[b"260101000000Z"]), &der(24, &[end.as_bytes()])]);
    let address = der(4, &[&sequence(&[&der(0x87, &[&[127, 0, 0, 1]])])]);
    let extensions = sequence(&[&sequence(&[b"\x06\x03\x55\x1d\x11", &address])]);
    let signed = sequence(&[
        &der(0xa0, &[&[2, 1, 2]]),
        &[2, 1, 1],
        &algorithm,
        &name(issuer),
        &validity,
        &name("t"),
        &key.public_key().to_spki(),
        &der(0xa3, &[&extensions]),
    ]);
    // r and s, as X.509 has them.
    let raw = by.sign(&signed).expect("a signature");
    let number = |bytes: &[u8]| {
        let start = bytes.iter().position(|byte| *byte != 0).expect("not 0");
        let sign: &[u8] = if bytes[start] >= 0x80 { &[0] } else { &[] };
        der(2, &[sign, &bytes[start..]])
    };
    let signature = sequence(&[&number(&raw[..32]), &number(&raw[32..])]);
    let certificate = sequence(&[&signed, &algorithm, &der(3, &[&[0], &signature])]);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n{chain}",
        STANDARD.encode(&certificate)
    );
    std::fs::write(directory.join("cert.pem"), pem).expect("a file");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    std::fs::write(directory.join("key.pem"), pem.as_str()).expect("a file");
    mode(&directory.join("key.pem"), 0o600);
    certificate
}

pub fn mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("the mode");
}
