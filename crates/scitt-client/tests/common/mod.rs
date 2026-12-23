// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A small HTTP server in the test's own process, a service that signs
//! receipts, and the command.
#![allow(dead_code, reason = "each test program uses a part of this")]

use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use scitt::key::{Algorithm, KeyType};
use scitt::receipt::{InclusionProof, LogClaims, UnsignedReceipt};
use scitt::signer::SigningKey;
use scitt::statement::Statement;
use serde_json::Value;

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

/// A certificate for 127.0.0.1 that `key`, an Ed25519 key, signs for itself:
/// RFC 5280 written out by hand.
fn certificate(key: &SigningKey) -> Vec<u8> {
    let sequence = |parts: &[&[u8]]| der(0x30, parts);
    let algorithm = sequence(&[b"\x06\x03\x2b\x65\x70"]);
    let name = sequence(&[&der(0x31, &[&sequence(&[b"\x06\x03\x55\x04\x03", &der(12, &[b"t"])])])]);
    let validity = sequence(&[&der(23, &[b"260101000000Z"]), &der(24, &[b"21000101000000Z"])]);
    let address = der(4, &[&sequence(&[&der(0x87, &[&[127, 0, 0, 1]])])]);
    let extensions = sequence(&[&sequence(&[b"\x06\x03\x55\x1d\x11", &address])]);
    let signed = sequence(&[
        &der(0xa0, &[&[2, 1, 2]]),
        &[2, 1, 1],
        &algorithm,
        &name,
        &validity,
        &name,
        &key.public_key().to_spki(),
        &der(0xa3, &[&extensions]),
    ]);
    let signature = key.sign(&signed).expect("a signature");
    sequence(&[&signed, &algorithm, &der(3, &[&[0], &signature])])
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
    let certificate = certificate(&key);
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
        let statement = Statement::read(statement).expect("a statement");
        let algorithm = match self.0.public_key().key_type() {
            KeyType::P256 => Algorithm::Es256,
            KeyType::MlDsa65 => Algorithm::MlDsa65,
            KeyType::MlDsa87 => Algorithm::MlDsa87,
            other => panic!("no service has a key of the type {other:?} here"),
        };
        let proof = InclusionProof::new(1, 2, vec![[7; 32]]);
        let claims = LogClaims::new(NAME, statement.subject(), 1_798_000_000);
        let entry = statement.cose().entry();
        UnsignedReceipt::new(&entry, &proof, &claims, self.0.public_key(), algorithm)
            .and_then(|receipt| receipt.sign(&self.0))
            .expect("a receipt")
    }

    /// The answer of a service that registers at once.
    pub fn created(&self, statement: &[u8]) -> Vec<u8> {
        let headers = ["Content-Type: application/cose", "Location: /entries/1"];
        answer("201 Created", &headers, &self.receipt(statement))
    }

    /// The key set with this one key.
    pub fn key_set(&self) -> Vec<u8> {
        [&[0x81], self.0.public_key().to_cose_key().as_slice()].concat()
    }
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

    pub fn has(&self, name: &str) -> bool {
        self.path(name).symlink_metadata().is_ok()
    }

    pub fn output(&self, arguments: &[&str]) -> Output {
        command(self.0.path()).args(arguments).output().expect("the command runs")
    }

    pub fn run(&self, arguments: &[&str]) -> Ended {
        let output = self.output(arguments);
        let stdout = String::from_utf8(output.stdout).expect("UTF-8");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8");
        let json = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("{error}: {stdout:?} {stderr:?}"));
        Ended { status: output.status.code().expect("a status"), json, stderr }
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

/// A connection that is taken and never answered.
pub fn silent() -> (SocketAddr, std::thread::JoinHandle<Vec<TcpStream>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let kept = std::thread::spawn(move || listener.incoming().take(1).flatten().collect());
    (address, kept)
}
