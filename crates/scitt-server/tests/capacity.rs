// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Measures the program under load. `docs/capacity.md` has the commands and the
//! results.
//!
//! - `SCITT_CAPACITY_PROGRAM`: another program than the one of this build.
//! - `SCITT_CAPACITY_LOG`: a log that `make_a_log` made. Without it, an empty one.
//! - `SCITT_CAPACITY_CLIENTS`: how many clients there are at a time, for example
//!   `1,64,1000`. Each sends its next request when it has the answer.
//! - `SCITT_CAPACITY_SECONDS`: how long each number is measured.
//! - `SCITT_CAPACITY_OPTIONS`: more options for `serve`.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{Directory, ISSUER, Log, Server, certificate, draft, sign};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1::{SendRequest, handshake};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn setting(name: &str, default: &str) -> String {
    std::env::var(format!("SCITT_CAPACITY_{name}")).unwrap_or_else(|_| default.to_owned())
}

fn program() -> Command {
    Command::new(setting("PROGRAM", env!("CARGO_BIN_EXE_scitt-server")))
}

/// Seconds of processor time that a process has used.
fn processor_time(process: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).expect("Linux");
    let numbers = stat.rsplit_once(')').expect("a name").1;
    let of = |at| numbers.split_whitespace().nth(at).and_then(|n| n.parse::<f64>().ok());
    // In hundredths of a second, on every Linux.
    (of(11).expect("user time") + of(12).expect("system time")) / 100.0
}

/// A line of `/proc/{process}/status` in MiB.
fn memory(process: u32, name: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).expect("Linux");
    let line = status.lines().find_map(|line| line.strip_prefix(name)).expect("the line");
    line.split_whitespace().next().and_then(|kib| kib.parse::<u64>().ok()).expect("a number") >> 10
}

fn load() -> String {
    let load = std::fs::read_to_string("/proc/loadavg").expect("Linux");
    load.split(' ').next().unwrap_or_default().to_owned()
}

struct Data {
    path: PathBuf,
    issuer: SigningKey,
    _new: Option<Log>,
}

impl Data {
    fn new() -> Self {
        let path = PathBuf::from(setting("LOG", ""));
        if path.as_os_str().is_empty() {
            let log = Log::new(Algorithm::MlDsa65);
            let pem = log.issuer.to_pkcs8_pem().expect("a key");
            let issuer = SigningKey::from_pkcs8_pem(pem.as_str()).expect("a key");
            return Self { path: log.path().to_owned(), issuer, _new: Some(log) };
        }
        let pem = std::fs::read_to_string(path.with_added_extension("issuer")).expect("the key");
        Self { path, issuer: SigningKey::from_pkcs8_pem(&pem).expect("a key"), _new: None }
    }

    fn start(&self, tls: Option<&Path>) -> Server {
        let mut command = program();
        command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(&self.path);
        if let Some(files) = tls {
            command.arg("--tls-cert").arg(files.join("cert.pem"));
            command.arg("--tls-key").arg(files.join("key.pem"));
        } else {
            command.arg("--plain-http");
        }
        command.args(setting("OPTIONS", "").split_whitespace());
        Server::run_with(command, Stdio::inherit()).expect("it starts")
    }
}

/// How to reach the service.
#[derive(Clone)]
struct Way {
    address: SocketAddr,
    tls: Option<TlsConnector>,
}

type Sender = SendRequest<Full<Bytes>>;

impl Way {
    fn new(address: SocketAddr, root: Option<Vec<u8>>) -> Self {
        let tls = root.map(|root| {
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(root)).expect("a root");
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
            let config = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth();
            TlsConnector::from(Arc::new(config))
        });
        Self { address, tls }
    }

    async fn connect(&self) -> Option<Sender> {
        let stream = TcpStream::connect(self.address).await.ok()?;
        stream.set_nodelay(true).ok()?;
        if let Some(tls) = &self.tls {
            let name = ServerName::try_from("127.0.0.1").ok()?;
            let stream = tls.connect(name, stream).await.ok()?;
            let (sender, connection) = handshake(TokioIo::new(stream)).await.ok()?;
            tokio::spawn(connection);
            return Some(sender);
        }
        let (sender, connection) = handshake(TokioIo::new(stream)).await.ok()?;
        tokio::spawn(connection);
        Some(sender)
    }
}

/// What the clients saw.
#[derive(Default)]
struct Seen {
    times: Vec<Duration>,
    refused: u64,
    broken: u64,
    bytes: u64,
}

/// Lets `clients` send requests for a while. `next` makes the request with a
/// number, or `None` when there are no more.
async fn drive(
    way: &Way,
    clients: usize,
    time: Duration,
    next: impl Fn(usize) -> Option<Request<Full<Bytes>>> + Send + Sync + 'static,
) -> (Seen, Duration) {
    let next = Arc::new(next);
    let number = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(tokio::sync::Barrier::new(clients + 1));
    let tasks: Vec<_> = (0..clients)
        .map(|_| {
            let (way, next) = (way.clone(), Arc::clone(&next));
            let (number, barrier) = (Arc::clone(&number), Arc::clone(&barrier));
            tokio::spawn(async move {
                // Connected before the clock starts. A service with fewer places
                // than clients lets the others wait.
                let connect = tokio::time::timeout(Duration::from_secs(5), way.connect());
                let mut sender = connect.await.ok().flatten();
                barrier.wait().await;
                let (mut seen, start) = (Seen::default(), Instant::now());
                while start.elapsed() < time {
                    let Some(request) = next(number.fetch_add(1, Ordering::Relaxed)) else { break };
                    let begin = Instant::now();
                    // The service ends each connection after a time.
                    let ready = match &mut sender {
                        Some(sender) => sender.ready().await.is_ok(),
                        None => false,
                    };
                    if !ready {
                        let left = time.saturating_sub(start.elapsed());
                        sender = tokio::time::timeout(left, way.connect()).await.ok().flatten();
                    }
                    let Some(open) = &mut sender else {
                        seen.broken += 1;
                        continue;
                    };
                    let answer = open.send_request(request).await;
                    let answer = match answer {
                        Ok(answer) => {
                            let status = answer.status();
                            answer.into_body().collect().await.map(|body| (status, body)).ok()
                        }
                        Err(_) => None,
                    };
                    match answer {
                        Some((status, body)) if status.is_success() => {
                            seen.times.push(begin.elapsed());
                            seen.bytes += body.to_bytes().len() as u64;
                        }
                        Some(_) => {
                            seen.refused += 1;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        None => {
                            seen.broken += 1;
                            sender = None;
                        }
                    }
                }
                seen
            })
        })
        .collect();
    barrier.wait().await;
    let start = Instant::now();
    let mut all = Seen::default();
    for task in tasks {
        let seen = task.await.expect("no panic");
        all.times.extend(seen.times);
        all.refused += seen.refused;
        all.broken += seen.broken;
        all.bytes += seen.bytes;
    }
    all.times.sort_unstable();
    (all, start.elapsed())
}

/// Measures and prints one line of a table.
async fn measure(
    what: &str,
    server: &Server,
    way: &Way,
    clients: usize,
    next: impl Fn(usize) -> Option<Request<Full<Bytes>>> + Send + Sync + 'static,
) {
    let seconds = setting("SECONDS", "10").parse().expect("a number");
    let process = server.child.id();
    let before = processor_time(process);
    let (seen, time) = drive(way, clients, Duration::from_secs(seconds), next).await;
    let used = processor_time(process) - before;
    let count = seen.times.len();
    let part = |per_mille: usize| {
        let at = (count * per_mille / 1000).min(count.saturating_sub(1));
        seen.times.get(at).map_or(0.0, |time| time.as_secs_f64() * 1000.0)
    };
    #[expect(clippy::cast_precision_loss, reason = "counts of one measurement")]
    let (done, bytes) = (count as f64, seen.bytes as f64);
    println!(
        "| {what}, {} | {clients} | {:.0} | {:.1} | {:.1} | {:.1} | {} | {} | {:.0} | {:.1} | {} | {} |",
        if way.tls.is_some() { "TLS" } else { "HTTP" },
        done / time.as_secs_f64(),
        part(500),
        part(990),
        part(1000),
        seen.refused,
        seen.broken,
        used * 1e6 / done.max(1.0),
        used / time.as_secs_f64(),
        if count == 0 { 0.0 } else { (bytes / done).round() },
        load(),
    );
}

fn head() {
    println!(
        "\n| What | Clients | Per second | Half within, ms | 99 % within, ms | Longest, ms | \
         Refused | Broken | Processor time each, us | Processors busy | Bytes | Load |\n\
         |---|---|---|---|---|---|---|---|---|---|---|---|"
    );
}

fn client_counts(default: &str) -> Vec<usize> {
    setting("CLIENTS", default).split(',').map(|n| n.parse().expect("a number")).collect()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("threads")
}

/// `count` statements with a signature each, made by all processors.
fn statements(issuer: &SigningKey, count: usize) -> Vec<Bytes> {
    // Another subject in each run, because a log takes a statement once.
    let run = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let run = run.expect("a time").as_nanos();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let number = AtomicU64::new(0);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut made = Vec::new();
                    while let at = number.fetch_add(1, Ordering::Relaxed)
                        && at < count as u64
                    {
                        let subject = format!("urn:example:{run}:{at}");
                        let draft = draft(ISSUER, &subject).key(issuer.public_key());
                        made.push(Bytes::from(sign(issuer, draft)));
                    }
                    made
                })
            })
            .collect();
        workers.into_iter().flat_map(|worker| worker.join().expect("no panic")).collect()
    })
}

fn get(path: &str) -> Option<Request<Full<Bytes>>> {
    let request = Request::builder().method(Method::GET).uri(path).header("Host", "log.example");
    request.body(Full::default()).ok()
}

/// Registrations per second. `SCITT_CAPACITY_STATEMENTS` is how many are signed
/// before each number is measured; it ends early when they are used up.
#[test]
#[ignore = "it measures for minutes"]
fn registrations() {
    let data = Data::new();
    let count = setting("STATEMENTS", "60000").parse().expect("a number");
    let files = Directory::new();
    let root = certificate(files.path());
    let runtime = runtime();
    head();
    for tls in [false, true] {
        let server = data.start(tls.then_some(files.path()));
        let way = Way::new(server.address, tls.then(|| root.clone()));
        for clients in client_counts("1,16,64,256,1000") {
            let statements = statements(&data.issuer, count);
            let next = move |number| {
                let request = Request::builder().method(Method::POST).uri("/entries");
                let request = request.header("Host", "log.example");
                let request = request.header("Content-Type", "application/cose");
                request.body(Full::new(statements.get(number).cloned()?)).ok()
            };
            runtime.block_on(measure("POST /entries", &server, &way, clients, next));
        }
        println!("memory: at most {} MiB", memory(server.child.id(), "VmHWM:"));
    }
}

/// Reads per second, of places all over the log.
#[test]
#[ignore = "it measures for minutes"]
fn reads() {
    let data = Data::new();
    let db = rusqlite::Connection::open_with_flags(
        data.path.join("log.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("the database");
    let size: u64 =
        db.query_row("SELECT max(number) + 1 FROM entry", [], |row| row.get(0)).expect("a size");
    // Places without an order that a cache could use.
    let place = move |number: usize, of: u64| {
        (number as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29) % of
    };
    let mut query = db.prepare("SELECT id FROM entry WHERE number = ?1").expect("a query");
    let entries: Vec<String> = (0..20_000)
        .map(|number| {
            let id: [u8; 32] =
                query.query_row([place(number, size)], |row| row.get(0)).expect("an entry");
            format!("/entries/{}", hex::encode(id))
        })
        .collect();
    let entries = Arc::new(entries);
    let files = Directory::new();
    let root = certificate(files.path());
    let runtime = runtime();
    head();
    for tls in [false, true] {
        let server = data.start(tls.then_some(files.path()));
        let way = Way::new(server.address, tls.then(|| root.clone()));
        let run = |what: &str, clients, path: Box<dyn Fn(usize) -> String + Send + Sync>| {
            let next = move |number| get(&path(number));
            runtime.block_on(measure(what, &server, &way, clients, next));
        };
        for clients in client_counts("1,64,1000") {
            let known = Arc::clone(&entries);
            let path = move |number: usize| known[number % known.len()].clone();
            run("receipt", clients, Box::new(path));
            let known = Arc::clone(&entries);
            let path = move |number: usize| format!("{}/statement", known[number % known.len()]);
            run("statement", clients, Box::new(path));
            if size >= 256 {
                let path = move |number: usize| {
                    let tile = place(number, size / 256);
                    let (high, middle, low) = (tile / 1_000_000, tile / 1000 % 1000, tile % 1000);
                    match (high, middle) {
                        (0, 0) => format!("/tlog/1/tile/0/{low:03}"),
                        (0, _) => format!("/tlog/1/tile/0/x{middle:03}/{low:03}"),
                        _ => format!("/tlog/1/tile/0/x{high:03}/x{middle:03}/{low:03}"),
                    }
                };
                run("tile", clients, Box::new(path));
                let path = move |number: usize| {
                    format!("/tlog/1/statements/{}", place(number, size / 256))
                };
                run("256 statements", clients, Box::new(path));
            }
            run("checkpoint", clients, Box::new(|_| "/tlog/1/checkpoint".to_owned()));
        }
        println!("memory: at most {} MiB", memory(server.child.id(), "VmHWM:"));
    }
}

/// The time from the start of the process until it listens, and what it holds
/// then.
#[test]
#[ignore = "it measures"]
fn start() {
    let data = Data::new();
    println!(
        "\n| Start | Seconds | Processor time, s | Memory, MiB | Load |\n|---|---|---|---|---|"
    );
    for run in 1..=3 {
        let begin = Instant::now();
        let server = data.start(None);
        let (time, process) = (begin.elapsed().as_secs_f64(), server.child.id());
        let memory = memory(process, "VmHWM:");
        // It answers when the record for the next start is written.
        assert_eq!(server.get("/").status, 200, "it answers");
        println!("| {run} | {time:.2} | {:.2} | {memory} | {} |", processor_time(process), load());
    }
    for name in ["log.sqlite", "log.sqlite-wal"] {
        let len = std::fs::metadata(data.path.join(name)).map_or(0, |found| found.len());
        println!("{name}: {len} bytes");
    }
}

/// What one processor does with the signatures of a registration: it checks that
/// of the issuer and makes that of the receipt.
#[test]
#[ignore = "it measures"]
fn signatures() {
    const RUNS: u32 = 2000;
    println!("\n| Key | Signed in, us | Checked in, us | Load |\n|---|---|---|---|");
    for (name, kind) in
        [("ML-DSA-65", KeyType::MlDsa65), ("ML-DSA-87", KeyType::MlDsa87), ("ES256", KeyType::P256)]
    {
        let key = SigningKey::generate(kind).expect("a key");
        let message = [7; 300];
        let signature = key.sign(&message).expect("a signature");
        let algorithm = match kind {
            KeyType::MlDsa65 => Algorithm::MlDsa65,
            KeyType::MlDsa87 => Algorithm::MlDsa87,
            _ => Algorithm::Es256,
        };
        // The time of this thread, which the load of the machine changes less.
        let each = |work: &dyn Fn()| {
            let before = thread_time();
            (0..RUNS).for_each(|_| work());
            (thread_time() - before) / 1000.0 / f64::from(RUNS)
        };
        let sign = each(&|| drop(key.sign(&message).expect("a signature")));
        let public = key.public_key();
        let check = each(&|| public.verify(algorithm, &message, &signature).expect("a good one"));
        println!("| {name} | {sign:.0} | {check:.0} | {} |", load());
    }
}

/// Nanoseconds of processor time that this thread has used.
fn thread_time() -> f64 {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").expect("Linux");
    stat.split(' ').next().and_then(|time| time.parse().ok()).expect("a time")
}
