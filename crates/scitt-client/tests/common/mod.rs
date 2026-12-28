// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A small HTTP server in the test's own process, a service that signs
//! receipts, and the command.
#![allow(dead_code, reason = "each test program uses a part of this")]

pub mod certificates;

use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::key::{Algorithm, KeyType};
use scitt::receipt::{InclusionProof, LogClaims, UnsignedReceipt};
use scitt::signer::SigningKey;
use scitt::statement::Draft;
use scitt::statement::Statement;
use serde_json::{Value, json};

/// What the server got.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// In lower case, as `name: value`.
    pub headers: Vec<String>,
    pub body: Vec<u8>,
}

/// What it sends back, byte for byte. The connection ends after it.
pub fn answer(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for header in headers {
        head.push_str(header);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    [head.as_bytes(), body].concat()
}

/// A server on a loopback address. It ends with the process.
pub struct Server {
    pub address: SocketAddr,
    pub requests: Arc<Mutex<Vec<Request>>>,
    connections: Arc<AtomicUsize>,
    groups: Receiver<NamedGroup>,
}

impl Server {
    /// Plain HTTP. `handler` gets each request and its number, from 0.
    pub fn start(handler: impl Fn(&Request, usize) -> Vec<u8> + Send + 'static) -> Self {
        Self::run(Vec::new(), handler)
    }

    /// HTTPS with this configuration.
    pub fn start_tls(
        config: ServerConfig,
        handler: impl Fn(&Request, usize) -> Vec<u8> + Send + 'static,
    ) -> Self {
        Self::run(vec![config], handler)
    }

    /// HTTPS with `first` for the first connection, and `then` for the others.
    pub fn start_changing_tls(
        first: ServerConfig,
        then: ServerConfig,
        handler: impl Fn(&Request, usize) -> Vec<u8> + Send + 'static,
    ) -> Self {
        Self::run(vec![first, then], handler)
    }

    /// Each connection takes the next of the configurations, and the last one
    /// is for all that follow. Without any it is plain HTTP.
    fn run(
        tls: Vec<ServerConfig>,
        handler: impl Fn(&Request, usize) -> Vec<u8> + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let connections = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&connections);
        let (send_group, groups) = channel();
        let tls: Vec<_> = tls.into_iter().map(Arc::new).collect();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let number = count.fetch_add(1, Ordering::SeqCst);
                let limit = Some(Duration::from_secs(20));
                stream.set_read_timeout(limit).expect("a time limit");
                // A client that goes away in the middle is not the server's
                // fault; the test looks at the client.
                let _ = if let Some(config) = tls.get(number).or(tls.last()) {
                    let connection = ServerConnection::new(Arc::clone(config)).expect("TLS");
                    let mut stream = StreamOwned::new(connection, stream);
                    let served = serve(&mut stream, &seen, &handler);
                    if let Some(group) = stream.conn.negotiated_key_exchange_group() {
                        let _ = send_group.send(group.name());
                    }
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                    served
                } else {
                    serve(&mut { stream }, &seen, &handler)
                };
            }
        });
        Self { address, requests, connections, groups }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn https_url(&self) -> String {
        format!("https://{}", self.address)
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("the requests").clone()
    }

    /// How many connections came, with those that ended in the handshake.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The key exchange of the next connection that got that far.
    pub fn key_exchange(&self) -> NamedGroup {
        self.groups.recv_timeout(Duration::from_secs(20)).expect("a connection")
    }
}

fn serve(
    stream: &mut (impl Read + Write),
    seen: &Mutex<Vec<Request>>,
    handler: &impl Fn(&Request, usize) -> Vec<u8>,
) -> io::Result<()> {
    let request = read_request(stream)?;
    let number = {
        let mut seen = seen.lock().expect("the requests");
        seen.push(request.clone());
        seen.len() - 1
    };
    stream.write_all(&handler(&request, number))?;
    stream.flush()
}

fn read_request(stream: &mut impl Read) -> io::Result<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = || {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok::<_, io::Error>(line.trim_end().to_owned())
    };
    let first = line()?;
    let mut words = first.split(' ').map(str::to_owned);
    let (method, path) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
    let mut headers = Vec::new();
    loop {
        let header = line()?;
        if header.is_empty() {
            break;
        }
        headers.push(header.to_ascii_lowercase());
    }
    let len = headers.iter().find_map(|header| header.strip_prefix("content-length: "));
    let mut body = vec![0; len.map_or(0, |len| len.parse().expect("a length"))];
    reader.read_exact(&mut body)?;
    Ok(Request { method, path, headers, body })
}

/// A DER item with a length below 65,536.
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

/// A certificate for 127.0.0.1 and `key` that `by` signs, an Ed25519 key or
/// one for P-256: RFC 5280 written out by hand.
fn certificate(key: &SigningKey, issuer: &str, by: &SigningKey) -> Vec<u8> {
    certificate_for(&der(0x87, &[&[127, 0, 0, 1]]), "21000101000000Z", key, issuer, by)
}

/// A certificate for the holder of `key`, signed by somebody with P-256, with these
/// URIs as names. It ends at this time, in seconds since 1970.
pub fn certificate_until(key: &SigningKey, uris: &[&str], end: u64) -> Vec<u8> {
    // The date by the days since 0000-03-01, where a leap day is the last of a year.
    let (days, seconds) = (end / 86_400 + 719_468, end % 86_400);
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let (day, month) =
        (day - (153 * month + 2) / 5 + 1, if month < 10 { month + 3 } else { month - 9 });
    let year = era * 400 + year + u64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    let end = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    let names: Vec<u8> = uris.iter().flat_map(|uri| der(0x86, &[uri.as_bytes()])).collect();
    let by = SigningKey::generate(KeyType::P256).expect("a key");
    certificate_for(&names, &end, key, "authority", &by)
}

fn certificate_for(
    names: &[u8],
    end: &str,
    key: &SigningKey,
    issuer: &str,
    by: &SigningKey,
) -> Vec<u8> {
    let sequence = |parts: &[&[u8]]| der(0x30, parts);
    let is_p256 = by.public_key().key_type() == KeyType::P256;
    let algorithm: &[u8] =
        if is_p256 { b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02" } else { b"\x06\x03\x2b\x65\x70" };
    let algorithm = sequence(&[algorithm]);
    let name = |name: &str| {
        let pair = sequence(&[b"\x06\x03\x55\x04\x03", &der(12, &[name.as_bytes()])]);
        sequence(&[&der(0x31, &[&pair])])
    };
    let validity = sequence(&[&der(23, &[b"260101000000Z"]), &der(24, &[end.as_bytes()])]);
    let names = der(4, &[&sequence(&[names])]);
    let extensions = sequence(&[&sequence(&[b"\x06\x03\x55\x1d\x11", &names])]);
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
    let mut signature = by.sign(&signed).expect("a signature");
    if is_p256 {
        // r and s, as X.509 has them.
        let number = |bytes: &[u8]| {
            let start = bytes.iter().position(|byte| *byte != 0).expect("not 0");
            let sign: &[u8] = if bytes[start] >= 0x80 { &[0] } else { &[] };
            der(2, &[sign, &bytes[start..]])
        };
        signature = sequence(&[&number(&signature[..32]), &number(&signature[32..])]);
    }
    sequence(&[&signed, &algorithm, &der(3, &[&[0], &signature])])
}

/// What somebody can make who stole the `key.pem` that `scitt-server cert create`
/// wrote in `stolen`: a server for 127.0.0.1 with a certificate that this key signs.
pub fn forged_tls(stolen: &Path) -> ServerConfig {
    let read = |name: &str| std::fs::read_to_string(stolen.join(name)).expect("a file");
    let signer = SigningKey::from_pkcs8_pem(&read("key.pem")).expect("a key");
    let id = signer.public_key().thumbprint();
    let issuer = format!("scitt-server {:02x}{:02x}{:02x}{:02x}", id[0], id[1], id[2], id[3]);
    let key = SigningKey::generate(KeyType::Ed25519).expect("a key");
    let forged = CertificateDer::from(certificate(&key, &issuer, &signer));
    let its = CertificateDer::from_pem_slice(read("cert.pem").as_bytes()).expect("a certificate");
    let private = key.to_pkcs8_pem().expect("a PEM text");
    let private = PrivateKeyDer::from_pem_slice(private.as_str().as_bytes()).expect("a key");
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(rustls::ALL_VERSIONS)
        .expect("the versions")
        .with_no_client_auth()
        .with_single_cert(vec![forged, its], private)
        .expect("a certificate for the key")
}

/// A certificate for 127.0.0.1, in PEM, and a server configuration with it
/// that has only these key exchanges, or every one.
pub fn tls(groups: &[&'static dyn SupportedKxGroup]) -> (String, ServerConfig) {
    tls_of(groups, rustls::ALL_VERSIONS)
}

/// [`tls`] with these versions.
pub fn tls_of(
    groups: &[&'static dyn SupportedKxGroup],
    versions: &[&'static SupportedProtocolVersion],
) -> (String, ServerConfig) {
    let key = SigningKey::generate(KeyType::Ed25519).expect("a key");
    let certificate = certificate(&key, "t", &key);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&certificate)
    );
    let private = key.to_pkcs8_pem().expect("a PEM text");
    let private = PrivateKeyDer::from_pem_slice(private.as_str().as_bytes()).expect("a key");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !groups.is_empty() {
        provider.kx_groups = groups.to_vec();
    }
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("the versions")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(certificate)], private)
        .expect("a certificate for the key");
    (pem, config)
}

/// The name of the service in its receipts.
pub const NAME: &str = "https://log.example";

/// A service that signs a receipt for every statement.
pub struct Log(pub SigningKey);

impl Log {
    pub fn new(key_type: KeyType) -> Self {
        Self(SigningKey::generate(key_type).expect("a key"))
    }

    /// A receipt for `statement`, the second of two entries.
    pub fn receipt(&self, statement: &[u8]) -> Vec<u8> {
        self.receipt_as(NAME, statement)
    }

    /// The same, from a service with this name.
    pub fn receipt_as(&self, name: &str, statement: &[u8]) -> Vec<u8> {
        let statement = Statement::read(statement).expect("a statement");
        self.receipt_for(name, statement.subject(), &statement.cose().entry())
    }

    /// The same for an entry.
    pub fn receipt_for(&self, name: &str, subject: &str, entry: &[u8]) -> Vec<u8> {
        let algorithm = match self.0.public_key().key_type() {
            KeyType::P256 => Algorithm::Es256,
            KeyType::MlDsa65 => Algorithm::MlDsa65,
            KeyType::MlDsa87 => Algorithm::MlDsa87,
            other => panic!("no service has a key of the type {other:?} here"),
        };
        let proof = InclusionProof::new(1, 2, vec![[7; 32]]);
        let claims = LogClaims::new(name, subject, 1_798_000_000);
        UnsignedReceipt::new(entry, &proof, &claims, self.0.public_key(), algorithm)
            .and_then(|receipt| receipt.sign(&self.0))
            .expect("a receipt")
    }

    /// The answer of a service that registers at once.
    pub fn created(&self, statement: &[u8]) -> Vec<u8> {
        let headers = ["Content-Type: application/cose", "Location: /entries/1"];
        answer("201 Created", &headers, &self.receipt(statement))
    }

    /// The key set with the keys of these services.
    pub fn key_set_of(logs: &[&Self]) -> Vec<u8> {
        let count = u8::try_from(logs.len()).ok().filter(|count| *count < 24);
        let mut set = vec![0x80 + count.expect("a few keys")];
        for log in logs {
            set.extend(log.0.public_key().to_cose_key());
        }
        set
    }

    /// The key set with this one key.
    pub fn key_set(&self) -> Vec<u8> {
        Self::key_set_of(&[self])
    }
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("a text takes it");
        out
    })
}

/// The origin of the log's checkpoints, the subject of its own statements.
pub const ORIGIN: &str = "log.example/tlog/1";

/// The key by which the logs of these tests sign checkpoints.
pub fn checkpoint_key() -> &'static Log {
    static KEY: OnceLock<Log> = OnceLock::new();
    KEY.get_or_init(|| Log::new(KeyType::MlDsa44))
}

/// The key line for checkpoints of the log `origin`, always with the same key.
pub fn checkpoint_line(origin: &str) -> String {
    let key = checkpoint_key().0.public_key().clone();
    let line = KeyLine::new(origin, SignatureType::MlDsa44Cosignature, key);
    line.expect("a key line").to_string()
}

/// The JSON of a `keys` statement. Each key is with its state, for example
/// `{"state": "active"}`.
pub fn keys_json(number: u64, previous: Option<&[u8]>, keys: &[(&Log, Value)]) -> Value {
    let entry = |bytes: &[u8]| {
        let statement = Statement::read_within(bytes, usize::MAX).expect("a statement");
        let entry = statement.cose().entry();
        hex(&entry)
    };
    let key = |(log, state): &(&Log, Value)| {
        let key = log.0.public_key();
        let algorithm = match key.key_type() {
            KeyType::P256 => Algorithm::Es256,
            KeyType::MlDsa65 => Algorithm::MlDsa65,
            KeyType::MlDsa87 => Algorithm::MlDsa87,
            other => panic!("no service has a key of the type {other:?} here"),
        };
        let mut out = state.clone();
        out["alg"] = algorithm.number().into();
        out["key"] = URL_SAFE_NO_PAD.encode(key.to_cose_key()).into();
        out
    };
    json!({
        "type": "keys", "version": 1, "number": number, "previous": previous.map(entry),
        "name": NAME, "origin": ORIGIN,
        "receipt_keys": keys.iter().map(key).collect::<Vec<_>>(),
        "checkpoint_keys": [checkpoint_line(ORIGIN)],
    })
}

pub fn active() -> Value {
    json!({ "state": "active" })
}

pub fn retired() -> Value {
    json!({ "state": "retired" })
}

pub fn withdrawn(at: u64, reason: &str) -> Value {
    json!({ "state": "withdrawn", "at": at, "reason": reason })
}

/// The statement of the log that `json` names, with this content, signed by
/// `operator`, an ML-DSA-65 key.
pub fn signed_as(json: &Value, content: Vec<u8>, operator: &Log) -> Vec<u8> {
    let text = |name: &str| json[name].as_str().expect("a text");
    Draft::with_content(text("name"), text("origin"), "application/json", content)
        .and_then(|draft| draft.key(operator.0.public_key()).prepare(Algorithm::MlDsa65))
        .and_then(|unsigned| unsigned.sign(&operator.0))
        .expect("a statement")
}

/// [`signed_as`] with the JSON itself.
pub fn signed(json: &Value, operator: &Log) -> Vec<u8> {
    signed_as(json, json.to_string().into_bytes(), operator)
}

/// How the command ended.
#[derive(Debug)]
pub struct Ended {
    pub status: i32,
    pub json: Value,
    pub stderr: String,
}

/// A directory with files, in which the command runs.
pub struct Place(tempfile::TempDir);

/// The address in an error leads to the part of the page about its status, and that
/// part has its word.
fn has_help(status: i32, json: &Value) {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../website/content/docs/errors.md");
    let page = std::fs::read_to_string(page).expect("the page");
    let anchor = format!("#status-{status}");
    assert_eq!(json["help"], format!("https://scitt-server.com/docs/errors/{anchor}"));
    let (_, part) = page.split_once(&format!("{{{anchor}}}\n")).expect("a part of the page");
    let part = part.split("\n##").next().unwrap_or_default();
    let word = json["error"].as_str().expect("a word");
    assert!(part.contains(&format!("`{word}`")), "errors.md: {anchor} does not have {word}");
}

impl Place {
    pub fn new() -> Self {
        Self(tempfile::tempdir().expect("a directory"))
    }

    /// A place with a key pair `key`, a file `file`, and a `statement` about
    /// it.
    pub fn with_statement() -> Self {
        let place = Self::new();
        place.write("file", b"the content, which stays here");
        place.ok(&["keygen", "--out", "key"]);
        place.ok(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            "https://issuer.example",
            "--subject",
            "urn:example:1",
            "--out",
            "statement",
            "file",
        ]);
        place
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    pub fn write(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.path(name), bytes).expect("a file");
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).expect("a file")
    }

    /// A service with TLS, as the examples in the documentation show it. A
    /// command trusts it with `roots.pem` as `SSL_CERT_FILE`.
    pub fn serve(&self, handler: impl Fn(&Request, usize) -> Vec<u8> + Send + 'static) -> Server {
        let (certificate, config) = tls(&[]);
        self.write("roots.pem", certificate.as_bytes());
        Server::start_tls(config, handler)
    }

    pub fn has(&self, name: &str) -> bool {
        self.path(name).symlink_metadata().is_ok()
    }

    /// With `--allow-http` for the servers of the tests without TLS. Those of
    /// the option itself use [`command`].
    pub fn output(&self, arguments: &[&str]) -> Output {
        let is_http = arguments.iter().any(|argument| argument.starts_with("http://"));
        let option = is_http.then_some("--allow-http");
        command(self.0.path()).args(arguments).args(option).output().expect("the command runs")
    }

    pub fn run(&self, arguments: &[&str]) -> Ended {
        let output = self.output(arguments);
        let stdout = String::from_utf8(output.stdout).expect("UTF-8");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8");
        let json = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("{error}: {stdout:?} {stderr:?}"));
        let status = output.status.code().expect("a status");
        if status != 0 {
            has_help(status, &json);
        }
        Ended { status, json, stderr }
    }

    /// Runs `verify` twice, for programs and with `--text`, and expects the same end
    /// and that the text has all claims of the JSON. Returns the JSON and the text.
    pub fn verify_for_people(&self, arguments: &[&str]) -> (Ended, String) {
        let ended = self.run(arguments);
        let output = self.output(&[arguments, &["--text"]].concat());
        assert_eq!(output.status.code(), Some(ended.status), "{output:?}");
        assert_eq!(String::from_utf8(output.stderr).expect("UTF-8"), ended.stderr);
        let text = String::from_utf8(output.stdout).expect("UTF-8");
        let (_, claims) = text.split_once("\nProven:\n").expect("what is proven");
        let (proven, not_proven) = claims.split_once("\nNot proven:\n").expect("and what is not");
        for (list, shown) in [("proven", proven), ("not_proven", not_proven)] {
            let claims = ended.json[list].as_array().expect("a list");
            let claims = claims.iter().map(|claim| claim["text"].as_str().expect("a text"));
            let shown = shown.lines().map(|line| line.strip_prefix("  - ").expect("a claim"));
            assert!(claims.eq(shown), "{list}: {text}");
        }
        (ended, text)
    }

    /// Runs a command that has to end well.
    pub fn ok(&self, arguments: &[&str]) -> Value {
        let ended = self.run(arguments);
        assert_eq!(ended.status, 0, "{arguments:?}: {ended:?}");
        assert_eq!(ended.json["result"], "ok");
        ended.json
    }
}

/// The command, away from the proxies and certificates of the machine.
pub fn command(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scitt-client"));
    command.current_dir(directory);
    for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        command.env_remove(name);
    }
    // Nothing listens there. A command that took it would fail.
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"] {
        command.env(name, "http://127.0.0.1:1");
    }
    command
}

/// The words of the list `list` in the output of a command.
pub fn words(json: &Value, list: &str) -> Vec<String> {
    let items = json[list].as_array().expect("a list");
    items.iter().map(|item| item["what"].as_str().expect("a word").to_owned()).collect()
}

/// An address on which nobody listens. No other test gets the port as long as the
/// second part is there: it is the port of a connection that is open.
pub fn closed_port() -> (SocketAddr, impl Sized) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let stream = TcpStream::connect(address).expect("a connection");
    (stream.local_addr().expect("an address"), (listener, stream))
}

/// A connection that is taken and never answered.
pub fn silent() -> (SocketAddr, std::thread::JoinHandle<Vec<TcpStream>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let kept = std::thread::spawn(move || listener.incoming().take(1).flatten().collect());
    (address, kept)
}
