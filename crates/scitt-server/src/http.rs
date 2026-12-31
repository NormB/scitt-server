// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the log and the witness share of HTTP, and the SCITT Reference APIs.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, TcpListener};
use std::num::NonZeroU32;

use std::pin::pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, LOCATION, RETRY_AFTER};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustix::process::{Resource as SystemResource, getrlimit, setrlimit};
use rustls::ServerConfig;
use scitt::key::{Algorithm, PublicKey};
use scitt::statement;
use scitt::tree::{Hash, MAX_SIZE};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::time::interval_at;

use crate::batch::Place;
use crate::metrics::Counts;
use crate::rates::{ClientLimits, Seat, Seats};
use crate::service::{Admitted, Ticket};
use crate::store::EntryProof;
use crate::tls::{self, CertificateNumbers, Handshake, Kind};
use crate::witness::Witness;
use crate::{
    Change, Error, ReceiptKey, Refusal, RegisterError, Registered, Service, Tls, certificate,
    service, store, tiles,
};

/// The most connections at a time, and the most requests that use the log or
/// wait for it, if the operator does not say otherwise.
const MAX_CONNECTIONS: u32 = 4096;
const MAX_WAITING: u32 = 4096;

/// Files that are open besides the connections: the database for each reader,
/// the keys, and the connections for the metrics.
const OTHER_FILES: u64 = 1024;

/// An answer longer than this has to find room among the other long ones, in
/// KiB: clients that read slowly could fill the memory with them. Each address has
/// a share of that room.
const LONG_ANSWER_KIB: u32 = 64;
const MAX_LONG_ANSWERS_KIB: u32 = 512 << 10;

/// The longest head of a request, with its line.
const MAX_HEAD_LEN: usize = 65_536;

/// Those that read the metrics have places of their own.
const MAX_METRICS_CONNECTIONS: usize = 8;

/// The time between two notices about refused TLS clients.
const NOTICE_TIME: Duration = Duration::from_secs(60);

/// What one client can take from the others.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// The most connections at a time. Others wait until one is free.
    connections: u32,
    /// The most requests that use the log or wait for it. Others get 503.
    waiting: u32,
    /// The time in which the head of a request must arrive, and then its body.
    read_time: Duration,
    /// The time after which a connection takes no more requests.
    connection_time: Duration,
    /// The time that is left then for the last request and its answer. A
    /// client that does not read its answers loses the connection.
    end_time: Duration,
}

const LIMITS: Limits = Limits {
    connections: MAX_CONNECTIONS,
    waiting: MAX_WAITING,
    read_time: Duration::from_secs(10),
    connection_time: Duration::from_secs(30),
    end_time: Duration::from_secs(25),
};

const COSE: &str = "application/cose";
const CBOR: &str = "application/cbor";
const PROBLEM: &str = "application/concise-problem-details+cbor";

pub(crate) const NOTE: &str = "text/plain; charset=utf-8";

/// What the start page says of a log that asks for no witness.
const WITHOUT_WITNESSES: &str = "\
The policy of this log asks for no witnesses, so nothing here shows that everybody
sees the same log: for that you rely on the operator.";

/// The same if it does.
const WITH_WITNESSES: &str = "\
Its policy names witnesses, which sign a checkpoint only if it extends the last one
that they signed. They do not check the entries, the policy or the times. This helps
only who checks the signatures of witnesses that he chose himself.";

/// What it says besides if receipts wait for them.
const RECEIPTS_WAIT: &str = "

No receipt is given before enough of them have signed a checkpoint with the entry.
Until then POST /entries answers 202 and GET /entries/{id} 204, with Retry-After.
After a change of witnesses, a receipt can rest on a checkpoint that only the
earlier ones signed.";

const START_PAGE: &str = "\
scitt-server: a SCITT transparency service

{witnesses}

POST /entries                       register a signed statement
GET  /entries/{id}                  a new receipt for an entry
GET  /entries/{id}?alg={number}     the same, under the key with this COSE algorithm
GET  /entries/{id}/statement        the statement as it is registered
GET  /entries/{id}/tlog-proof       its place in the log that the witnesses signed
GET  /.well-known/scitt-keys        every key that ever signed receipts
GET  /.well-known/scitt-keys/{kid}  one of them
GET  /keys                          which of them are good, signed by the operator
GET  /policy                        who may register, signed by the operator
GET  /tlog/1/checkpoint             the newest checkpoint that enough witnesses signed
GET  /tlog/1/checkpoint/newest      the newest of all, with the signatures so far
GET  /tlog/1/checkpoint/{size}      that of another size
GET  /tlog/1/tile/...               the tree, see c2sp.org/tlog-tiles
GET  /tlog/1/statements/{n}         256 statements with their times
GET  /tlog/1/keys                   the same as /keys
GET  /tlog/1/policy                 the same as /policy
";

/// How [`serve`] and [`serve_witness`] listen. One of [`tls`](Self::tls),
/// [`plain_http`](Self::plain_http) and
/// [`insecure_plain_http_on_network`](Self::insecure_plain_http_on_network) has to
/// be named. With several of them the first counts.
#[derive(Debug, Default)]
pub struct Options {
    tls: Option<Tls>,
    plain_http: bool,
    insecure_plain_http_on_network: bool,
    metrics: Option<TcpListener>,
    client_limits: ClientLimits,
    ready: Option<fn()>,
    max_connections: Option<NonZeroU32>,
    max_waiting: Option<NonZeroU32>,
}

impl Options {
    /// Speaks TLS 1.3 with a post-quantum key exchange, and refuses clients that
    /// have none, unless [`Tls::allow_classical`] is set. At a SIGHUP the files
    /// are read again. If they are wrong then, the service goes on with the
    /// ones it has and says so on standard error.
    #[must_use]
    pub fn tls(mut self, tls: Tls) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Serves without TLS, on a loopback address only: for a proxy with TLS on
    /// this machine. **While the service is down, any local program can take its
    /// port and answer in its place.**
    #[must_use]
    pub const fn plain_http(mut self) -> Self {
        self.plain_http = true;
        self
    }

    /// Serves without TLS on any address. **Anybody on the way can read and
    /// change every request and every answer.**
    #[must_use]
    pub const fn insecure_plain_http_on_network(mut self) -> Self {
        self.insecure_plain_http_on_network = true;
        self
    }

    /// Refuses a listener without protection that nobody asked for.
    fn check(&self, listener: &TcpListener) -> Result<(), Error> {
        let is_loopback = |listener: &TcpListener| {
            let address = listener.local_addr();
            let address = address.map_err(|error| Error::new(format!("network: {error}")))?;
            Ok::<_, Error>(address.ip().is_loopback())
        };
        if let Some(metrics) = &self.metrics
            && !is_loopback(metrics)?
        {
            return Err(Error::new("metrics are served on a loopback address only"));
        }
        if self.tls.is_some() || self.insecure_plain_http_on_network {
            return Ok(());
        }
        if !self.plain_http {
            return Err(Error::new(
                "there is no certificate for TLS, and plain HTTP is not allowed",
            ));
        }
        if !is_loopback(listener)? {
            return Err(Error::new("plain HTTP is allowed on a loopback address only"));
        }
        Ok(())
    }

    /// Serves numbers about the service at `/metrics` on `listener`, always
    /// over plain HTTP: it has to have a loopback address. No statement and no
    /// key is in them.
    #[must_use]
    pub fn metrics(mut self, listener: TcpListener) -> Self {
        self.metrics = Some(listener);
        self
    }

    /// Has other limits than the usual ones for each address and each issuer.
    #[must_use]
    pub fn client_limits(mut self, limits: ClientLimits) -> Self {
        self.client_limits = limits;
        self
    }

    /// How many connections one address can have at a time, `None` for no limit.
    #[must_use]
    pub fn connections_per_address(&self) -> Option<NonZeroU32> {
        self.client_limits.connections_of(self.connections())
    }

    /// The most connections at a time, 4096 without this. More clients wait until
    /// one is free. If the system lets the process open fewer files, that is the
    /// limit, and standard error says so.
    #[must_use]
    pub const fn max_connections(mut self, connections: NonZeroU32) -> Self {
        self.max_connections = Some(connections);
        self
    }

    fn connections(&self) -> u32 {
        self.max_connections.map_or(MAX_CONNECTIONS, NonZeroU32::get)
    }

    /// The most requests at a time that use the storage or wait for it, 4096
    /// without this. More get the status 503.
    #[must_use]
    pub const fn max_waiting(mut self, requests: NonZeroU32) -> Self {
        self.max_waiting = Some(requests);
        self
    }

    /// Calls `ready` once, when requests are answered and SIGINT, SIGTERM and SIGHUP
    /// are handled.
    #[must_use]
    pub fn ready(mut self, ready: fn()) -> Self {
        self.ready = Some(ready);
        self
    }
}

/// Serves the SCITT Reference APIs on `listener`, until the process gets SIGINT
/// or SIGTERM. The checkpoints of the log are sent to the witnesses of its
/// policy, see [`WitnessAccess`](crate::WitnessAccess). At the start these are
/// asked what they know of the log, for ten seconds at most, and nothing is
/// registered before.
///
/// Plain HTTP has to be named in `options`: nothing is encrypted then, and a
/// receipt can be exchanged on the way by whoever sits between.
///
/// # Errors
///
/// [`Error`] if the files for TLS are wrong. Or if the log could not be
/// written or read: the service has then stopped, because it does not know
/// what is on the disk.
pub fn serve(service: Service, listener: TcpListener, options: Options) -> Result<(), Error> {
    let service = service.with_client_limits(options.client_limits.clone());
    service.convert()?;
    serve_site(service, listener, options)
}

/// Serves the witness protocol
/// [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0) on `listener`, until the
/// process gets SIGINT or SIGTERM. What [`serve`] says of TLS holds here too.
///
/// # Errors
///
/// [`Error`] if the files for TLS are wrong. Or if a new state could not be
/// stored: the witness has then stopped, because it does not know what is on the
/// disk, and the cosignature has not left.
pub fn serve_witness(
    witness: Witness,
    listener: TcpListener,
    options: Options,
) -> Result<(), Error> {
    serve_site(witness, listener, options)
}

/// What a program offers over HTTP: the log, or the witness.
pub(crate) trait Site: Send + Sync + Sized + 'static {
    /// What a client is told when the storage has failed.
    const FAILED: &'static str;

    /// The answer to a request that is refused.
    fn refuse(refusal: Refusal) -> Answer;

    /// The answer to a request at the public address.
    fn route(
        shared: Arc<Shared<Self>>,
        request: Request<Incoming>,
    ) -> impl Future<Output = Answer> + Send;

    /// Numbers for the operator.
    fn metrics(&self, counts: &Counts, queue: usize) -> String;

    /// What is done beside the answers. It does not end.
    fn beside(_shared: &Arc<Shared<Self>>) -> impl Future<Output = ()> {
        std::future::pending()
    }
}

/// The time between two warnings about a certificate that ends: a day. A build for
/// tests has another one if `SCITT_SERVER_TEST_WARN_MS` says so. A release does not
/// read it.
fn time_between_warnings() -> Duration {
    let day = Duration::from_hours(24);
    if !cfg!(debug_assertions) {
        return day;
    }
    let time = std::env::var("SCITT_SERVER_TEST_WARN_MS").ok().and_then(|text| text.parse().ok());
    time.map_or(day, |time: u64| Duration::from_millis(time.max(1)))
}

fn warn_of_ends(loaded: &[tls::Loaded]) {
    // Without a clock that is after 1970 nothing is known.
    let Ok(now) = service::now() else { return };
    for one in loaded {
        if let Some(warning) = one.end.and_then(|end| certificate::warning(&one.file, end, now)) {
            eprintln!("{warning}");
        }
    }
}

fn serve_site(site: impl Site, listener: TcpListener, options: Options) -> Result<(), Error> {
    options.check(&listener)?;
    let limits = Limits {
        connections: allow_files(options.connections()),
        waiting: options.max_waiting.map_or(MAX_WAITING, NonZeroU32::get),
        ..LIMITS
    };
    let Options { tls, metrics, client_limits, ready, .. } = options;
    let certificates = Arc::new(CertificateNumbers::default());
    let load = || -> Result<(Option<Arc<ServerConfig>>, Vec<tls::Loaded>), Error> {
        let Some(tls) = &tls else { return Ok((None, Vec::new())) };
        let (config, loaded) = tls.load(&certificates)?;
        for one in &loaded {
            eprintln!("{}", one.describe());
            if let Some(warning) = one.warning() {
                eprintln!("{warning}");
            }
        }
        if let Some(warning) = tls::two_authorities(&loaded) {
            eprintln!("{warning}");
        }
        warn_of_ends(&loaded);
        Ok((Some(config), loaded))
    };
    let (config, mut loaded) = load()?;
    let classical_tls_allowed = tls.as_ref().is_some_and(Tls::allows_classical);
    // The threads that use the storage. Most of their work is for a processor,
    // and the rest is a wait for the disk.
    let processors = std::thread::available_parallelism().map_or(1, usize::from);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads((4 * processors).clamp(16, 256))
        .build();
    let runtime = runtime.map_err(|error| Error::new(format!("threads: {error}")))?;
    let ended = runtime.block_on(async {
        let signal = |kind| signal(kind).map_err(|error| Error::new(format!("signals: {error}")));
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        // After that, so that no SIGHUP for a newer certificate is lost.
        let (new_config, config) = watch::channel(config);
        let stop = async {
            let time = time_between_warnings();
            let mut again = interval_at(tokio::time::Instant::now() + time, time);
            loop {
                tokio::select! {
                    _ = interrupt.recv() => return,
                    _ = terminate.recv() => return,
                    _ = hangup.recv() => {}
                    _ = again.tick() => {
                        warn_of_ends(&loaded);
                        continue;
                    }
                }
                match load() {
                    Ok((config, new)) => {
                        new_config.send_replace(config);
                        loaded = new;
                        again.reset();
                    }
                    Err(error) => eprintln!("scitt-server: the old certificate stays: {error}"),
                }
            }
        };
        if let Some(ready) = ready {
            ready();
        }
        let counts = Counts {
            classical_tls_allowed,
            certificates: Arc::clone(&certificates),
            ..Counts::default()
        };
        let doors = Doors { listener, metrics, tls: config, counts, client_limits };
        run(site, doors, limits, stop).await
    });
    // What still uses the storage gets time to end. A question to a name server
    // that does not answer would take longer.
    runtime.shutdown_timeout(LIMITS.read_time);
    ended
}

/// Raises the limit of open files of this process for so many connections, as
/// far as the system lets it. Returns how many there can be.
fn allow_files(connections: u32) -> u32 {
    let needed = u64::from(connections) + OTHER_FILES;
    let mut limit = getrlimit(SystemResource::Nofile);
    if limit.current.is_some_and(|current| current < needed) {
        limit.current = Some(limit.maximum.map_or(needed, |maximum| maximum.min(needed)));
        // What counts is the limit that is read again.
        let _ = setrlimit(SystemResource::Nofile, limit);
    }
    let Some(files) = getrlimit(SystemResource::Nofile).current else { return connections };
    if files >= needed {
        return connections;
    }
    let possible = u32::try_from(files.saturating_sub(OTHER_FILES)).unwrap_or(u32::MAX).max(64);
    let possible = possible.min(connections);
    eprintln!(
        "scitt-server: this process can open {files} files, so it takes {possible} connections at \
         a time and not {connections}. `LimitNOFILE` of systemd or `ulimit -n` raise that."
    );
    possible
}

/// What the requests share.
pub(crate) struct Shared<S> {
    pub(crate) site: S,
    pub(crate) read_time: Duration,
    queue: Arc<Semaphore>,
    waiting: usize,
    /// The places in the queue that registrations can have, so that they never
    /// keep others from reading.
    registrations: Arc<Semaphore>,
    long_answers: Arc<Semaphore>,
    counts: Counts,
    /// When clients without a key exchange that fits were last written about.
    last_notice: Mutex<Option<Instant>>,
    failure: OnceLock<Error>,
    failed: Notify,
}

/// Where the service listens, and how.
pub(crate) struct Doors {
    listener: TcpListener,
    metrics: Option<TcpListener>,
    tls: watch::Receiver<Option<Arc<ServerConfig>>>,
    /// What is known about TLS before the first request.
    counts: Counts,
    client_limits: ClientLimits,
}

async fn run<S: Site>(
    site: S,
    doors: Doors,
    limits: Limits,
    stop: impl Future<Output = ()>,
) -> Result<(), Error> {
    let Doors { listener, metrics, tls, counts, client_limits } = doors;
    let long_answers = Seats::of_answers(&client_limits, MAX_LONG_ANSWERS_KIB);
    let seats = Seats::new(client_limits, limits.connections);
    let open = |listener: TcpListener| {
        listener.set_nonblocking(true)?;
        // The standard library lets few clients wait for their connection.
        rustix::net::listen(&listener, 4096)?;
        tokio::net::TcpListener::from_std(listener)
    };
    let open = |listener| open(listener).map_err(|error| Error::new(format!("network: {error}")));
    let shared = Arc::new(Shared::new(site, limits, Counts { seats, long_answers, ..counts }));
    let connections = Arc::new(Semaphore::new(limits.connections as usize));
    let (ending, end) = watch::channel(());
    let door = Door {
        listener: open(listener)?,
        tls,
        resources: Resources::Public,
        connections: Arc::clone(&connections),
    };
    let side_door = metrics.map(open).transpose()?.map(|listener| Door {
        listener,
        tls: watch::channel(None).1,
        resources: Resources::Metrics,
        connections: Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS)),
    });
    tokio::select! {
        () = door.accept(&shared, limits, &end) => {}
        () = async {
            match &side_door {
                Some(door) => door.accept(&shared, limits, &end).await,
                None => std::future::pending().await,
            }
        } => {}
        () = S::beside(&shared) => {}
        () = stop => {}
        () = shared.failed.notified() => {}
    }
    drop((door, side_door));
    drop(ending);
    // All places are free when the last connection has ended.
    let _ = connections.acquire_many(limits.connections).await;
    shared.failure.get().map_or(Ok(()), |error| Err(error.clone()))
}

/// What can be asked for at a listener.
#[derive(Debug, Clone, Copy)]
enum Resources {
    Public,
    Metrics,
}

/// A listener and what is behind it.
struct Door {
    listener: tokio::net::TcpListener,
    tls: watch::Receiver<Option<Arc<ServerConfig>>>,
    resources: Resources,
    connections: Arc<Semaphore>,
}

impl Door {
    async fn accept<S: Site>(
        &self,
        shared: &Arc<Shared<S>>,
        limits: Limits,
        end: &watch::Receiver<()>,
    ) {
        loop {
            let place = Arc::clone(&self.connections).acquire_owned().await;
            let Ok(place) = place else { return };
            let Ok((stream, peer)) = self.listener.accept().await else {
                // Too many open files, or a client that is gone already.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let peer = Peer(peer.ip());
            let seat = match self.resources {
                Resources::Public => shared.counts.seats.take(peer.0),
                Resources::Metrics => Some(Seat::default()),
            };
            // Closed at once, before anything is read or a key is exchanged.
            let Some(seat) = seat else { continue };
            let (shared, resources) = (Arc::clone(shared), self.resources);
            let (config, end) = (self.tls.borrow().clone(), end.clone());
            tokio::spawn(async move {
                if let Some(config) = config {
                    let hello = tls::accept(config, stream);
                    if let Ok(done) = tokio::time::timeout(limits.read_time, hello).await {
                        let (handshake, stream) = done;
                        shared.count(handshake);
                        if let Some(stream) = stream {
                            connection(shared, resources, stream, peer, limits, end).await;
                        }
                    }
                } else {
                    connection(shared, resources, stream, peer, limits, end).await;
                }
                drop((seat, place));
            });
        }
    }
}

/// The address at the other end of a connection, which each request carries.
#[derive(Debug, Clone, Copy)]
struct Peer(IpAddr);

/// Answers the requests of one connection.
async fn connection<S: Site>(
    shared: Arc<Shared<S>>,
    resources: Resources,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    peer: Peer,
    limits: Limits,
    mut end: watch::Receiver<()>,
) {
    let answer = service_fn(move |mut request: Request<Incoming>| {
        let shared = Arc::clone(&shared);
        request.extensions_mut().insert(peer);
        async move {
            Ok::<_, Infallible>(match resources {
                Resources::Public => shared.answer(request).await,
                Resources::Metrics => shared.metrics(&request),
            })
        }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.read_time)
        .max_buf_size(MAX_HEAD_LEN)
        .serve_connection(TokioIo::new(stream), answer);
    let mut connection = pin!(connection);
    // An error of the connection is a client that broke HTTP or went away.
    tokio::select! {
        _ = connection.as_mut() => return,
        () = tokio::time::sleep(limits.connection_time) => {}
        _ = end.changed() => {}
    }
    connection.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(limits.end_time, connection).await;
}

pub(crate) type Answer = Response<Full<Bytes>>;

/// A long body, and the room that it takes until it is sent, of all and of its
/// address.
struct LongAnswer {
    body: Bytes,
    _room: OwnedSemaphorePermit,
    _share: Seat,
}

impl AsRef<[u8]> for LongAnswer {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

pub(crate) fn respond(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Answer {
    let mut answer = Response::new(Full::new(body.into()));
    *answer.status_mut() = status;
    answer.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    answer
}

fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Writing to a vector does not fail, and neither does a value of our own.
    let _ = ciborium::into_writer(value, &mut bytes);
    bytes
}

/// The first word of a problem, which is kept with the answer to count it.
#[derive(Clone)]
struct Word(String);

/// The answer to a request that is refused, which is counted under `word`.
pub(crate) fn refusal_answer(
    status: u16,
    content_type: &'static str,
    body: impl Into<Bytes>,
    word: &str,
) -> Answer {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut answer = respond(status, content_type, body);
    answer.extensions_mut().insert(Word(word.to_owned()));
    if status == StatusCode::SERVICE_UNAVAILABLE {
        answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1"));
    }
    answer
}

impl From<Refusal> for Answer {
    fn from(refusal: Refusal) -> Self {
        let problem = Value::Map(vec![
            (Value::from(-1), Value::from(refusal.title())),
            (Value::from(-2), Value::from(refusal.detail())),
        ]);
        let mut answer =
            refusal_answer(refusal.status(), PROBLEM, encode(&problem), refusal.word());
        if let Some(seconds) = refusal.retry_after() {
            answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        answer
    }
}

/// A COSE key with its thumbprint as `kid`.
fn cose_key(key: &PublicKey) -> Result<Value, Error> {
    let read = ciborium::from_reader(key.to_cose_key().as_slice());
    let Ok(Value::Map(mut members)) = read else {
        return Err(Error::new("the receipt key cannot be written"));
    };
    // After `kty`, which has the label 1: the order of the encodings.
    members.insert(1, (Value::from(2), Value::Bytes(key.thumbprint().to_vec())));
    Ok(Value::Map(members))
}

/// The receipt keys as clients fetch them. They stay the same while a service
/// runs, so they are encoded once.
#[derive(Debug)]
pub(crate) struct KeySet {
    all: Bytes,
    /// Each by its identifier in base64url.
    by_id: HashMap<String, Bytes>,
}

impl KeySet {
    pub(crate) fn new(keys: &[ReceiptKey]) -> Result<Self, Error> {
        let mut all = Vec::with_capacity(keys.len());
        let mut by_id = HashMap::with_capacity(keys.len());
        for key in keys.iter().map(ReceiptKey::key) {
            let value = cose_key(key)?;
            by_id.insert(URL_SAFE_NO_PAD.encode(key.thumbprint()), encode(&value).into());
            all.push(value);
        }
        Ok(Self { all: encode(&Value::Array(all)).into(), by_id })
    }
}

/// 64 lowercase hexadecimal digits.
fn entry_id(text: &str) -> Option<Hash> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut id = Hash::default();
    if text.len() != 2 * id.len() {
        return None;
    }
    for (byte, pair) in id.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(id)
}

/// The `alg` that a query asks for, a COSE number in decimal. Other names are
/// ignored.
fn asked_algorithm(query: &str) -> Result<Option<i64>, Refusal> {
    let wrong = || Refusal::new(400, "Malformed request", "query: alg is one number in decimal");
    let mut asked = None;
    for value in query.split('&').filter_map(|pair| pair.strip_prefix("alg=")) {
        let number = value.parse().ok().filter(|_| !value.starts_with('+')).ok_or_else(wrong)?;
        if asked.replace(number).is_some() {
            return Err(wrong());
        }
    }
    Ok(asked)
}

/// Whether the media type is one of a statement, whatever its parameters.
fn is_statement(content_type: Option<&HeaderValue>) -> bool {
    let value = content_type.and_then(|value| value.to_str().ok()).unwrap_or_default();
    let kind = value.split(';').next().unwrap_or_default().trim();
    [COSE, "application/scitt-statement+cose"].iter().any(|known| kind.eq_ignore_ascii_case(known))
}

/// Whether the client says that the body is longer than `max` bytes.
pub(crate) fn is_longer(request: &Request<Incoming>, max: usize) -> bool {
    request.body().size_hint().lower() > max as u64
}

/// Why there is no body.
pub(crate) enum Unread {
    TooLong,
    /// It ended too early, or has a wrong form.
    Broken,
    Late,
}

/// Reads a body of at most `max` bytes, which must arrive in `time`.
pub(crate) async fn read_body(
    request: Request<Incoming>,
    max: usize,
    time: Duration,
) -> Result<Bytes, Unread> {
    let body = Limited::new(request.into_body(), max).collect();
    match tokio::time::timeout(time, body).await {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(error)) if error.is::<LengthLimitError>() => Err(Unread::TooLong),
        Ok(Err(_)) => Err(Unread::Broken),
        Err(_) => Err(Unread::Late),
    }
}

fn too_long() -> Refusal {
    Refusal::new(413, "Statement Too Large", "length: the statement is too long")
}

async fn read_statement(request: Request<Incoming>, time: Duration) -> Result<Bytes, Refusal> {
    // Refused before a byte of it is read, if the client says how long it is.
    if is_longer(&request, statement::MAX_LEN) {
        return Err(too_long());
    }
    if !is_statement(request.headers().get(CONTENT_TYPE)) {
        let detail = "media-type: a statement has the media type application/cose";
        return Err(Refusal::new(415, "Unsupported Media Type", detail));
    }
    read_body(request, statement::MAX_LEN, time).await.map_err(|unread| match unread {
        Unread::TooLong => too_long(),
        Unread::Broken => {
            Refusal::new(400, "Malformed request", "encoding: the request has no whole body")
        }
        Unread::Late => {
            let detail = "time: the statement did not arrive in time";
            Refusal::new(408, "Request Timeout", detail)
        }
    })
}

/// What a path names.
#[derive(Debug, PartialEq, Eq)]
enum Resource<'a> {
    Start,
    Entries,
    Receipt(&'a str),
    Statement(&'a str),
    /// The proof file of an entry.
    LogProof(&'a str),
    /// All receipt keys.
    KeySet,
    Key(&'a str),
    /// The statement of the service that is in force.
    InForce(Change),
    /// The newest checkpoint that enough witnesses signed, the `newest` of all,
    /// or that of a size.
    Checkpoint(Option<&'a str>),
    Tile(&'a str),
    /// 256 statements with their times.
    Statements(&'a str),
}

impl<'a> Resource<'a> {
    fn of(path: &'a str) -> Option<Self> {
        let path = path.strip_prefix('/')?;
        if let Some(rest) = path.strip_prefix("entries/") {
            return Some(match rest.split_once('/') {
                Some((id, "statement")) => Self::Statement(id),
                Some((id, "tlog-proof")) => Self::LogProof(id),
                _ => Self::Receipt(rest),
            });
        }
        if let Some(rest) = path.strip_prefix("tlog/1/") {
            return match rest.split_once('/') {
                None if rest == "checkpoint" => Some(Self::Checkpoint(None)),
                None => Self::in_force(rest),
                Some(("checkpoint", size)) => Some(Self::Checkpoint(Some(size))),
                Some(("tile", tile)) => Some(Self::Tile(tile)),
                Some(("statements", number)) => Some(Self::Statements(number)),
                _ => None,
            };
        }
        match path {
            "" => Some(Self::Start),
            "entries" => Some(Self::Entries),
            ".well-known/scitt-keys" => Some(Self::KeySet),
            _ => match path.strip_prefix(".well-known/scitt-keys/") {
                Some(id) => Some(Self::Key(id)),
                // The one log is the one that takes new entries.
                None => Self::in_force(path),
            },
        }
    }

    fn in_force(name: &str) -> Option<Self> {
        match name {
            "policy" => Some(Self::InForce(Change::Policy)),
            "keys" => Some(Self::InForce(Change::Keys)),
            _ => None,
        }
    }
}

/// A size or a place of a log in its one form: decimal, without a sign or
/// leading zeros. No log has one over [`MAX_SIZE`].
fn number(text: &str) -> Option<u64> {
    let number: u64 = text.parse().ok()?;
    (number <= MAX_SIZE && number.to_string() == text).then_some(number)
}

fn invalid_locator() -> Answer {
    let detail = "locator: an entry is named by 64 lowercase hexadecimal digits";
    Refusal::new(400, "Invalid locator", detail).into()
}

const NO_ENTRY: &str = "entry: there is no entry with this identifier";

fn not_found(detail: &'static str) -> Answer {
    Refusal::new(404, "Not Found", detail).into()
}

/// The entry is there, and its proof is not yet: the next answer can be another
/// one. A log asks its witnesses every 10 seconds if nothing else is said.
fn proof_later() -> Answer {
    let mut answer = Response::new(Full::default());
    *answer.status_mut() = StatusCode::NO_CONTENT;
    answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("10"));
    answer.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    answer
}

/// A file of the log for everybody. One that can never change says so.
pub(crate) fn log_file(content_type: &'static str, body: impl Into<Bytes>, fixed: bool) -> Answer {
    let mut answer = respond(StatusCode::OK, content_type, body);
    let cache = if fixed { "public, max-age=31536000, immutable" } else { "no-cache" };
    answer.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    answer
}

/// Refuses a request with a method that the address does not take. `allowed` is
/// `POST`, or `GET, HEAD`.
pub(crate) fn check_method<S: Site>(method: &Method, allowed: &'static str) -> Result<(), Answer> {
    if allowed.split(", ").any(|allowed| allowed == method.as_str()) {
        return Ok(());
    }
    let detail = "method: this address does not take the method";
    let mut answer = S::refuse(Refusal::new(405, "Method Not Allowed", detail));
    answer.headers_mut().insert(ALLOW, HeaderValue::from_static(allowed));
    Err(answer)
}

impl<S: Site> Shared<S> {
    fn new(site: S, limits: Limits, counts: Counts) -> Self {
        let waiting = limits.waiting as usize;
        Self {
            site,
            read_time: limits.read_time,
            queue: Arc::new(Semaphore::new(waiting)),
            waiting,
            registrations: Arc::new(Semaphore::new((waiting * 3 / 4).max(1))),
            long_answers: Arc::new(Semaphore::new(MAX_LONG_ANSWERS_KIB as usize)),
            counts,
            last_notice: Mutex::new(None),
            failure: OnceLock::new(),
            failed: Notify::new(),
        }
    }

    async fn answer(self: Arc<Self>, request: Request<Incoming>) -> Answer {
        let answer = S::route(Arc::clone(&self), request).await;
        if let Some(Word(word)) = answer.extensions().get() {
            self.counts.refusals.add(word);
        }
        answer
    }

    /// Counts a TLS handshake. The operator reads why clients are refused, once
    /// a minute at most.
    fn count(&self, handshake: Handshake) {
        let tls = &self.counts.tls;
        let count = match handshake {
            Handshake::PostQuantum => &tls.post_quantum,
            Handshake::Classical => &tls.classical,
            Handshake::NoKeyExchange { .. } => &tls.without_ml_kem,
            Handshake::NoSignature => &tls.without_signature,
            Handshake::UnknownAuthority => &tls.unknown_authority,
            Handshake::Failed => &tls.failed,
        };
        let refused = count.fetch_add(1, Relaxed) + 1;
        let allowed = self.counts.classical_tls_allowed;
        let reason = match handshake {
            Handshake::NoKeyExchange { has_classical } => {
                let kind = if allowed { "" } else { "post-quantum " };
                let option = if has_classical && !allowed {
                    " As it is, --allow-classical-tls can let it in."
                } else {
                    ""
                };
                format!(
                    "refused a TLS client that offers none of the {kind}key exchanges this service \
                     takes ({}), {refused} so far. It has to offer one of them.{option}",
                    tls::key_exchanges(allowed)
                )
            }
            Handshake::NoSignature => {
                let has = |kind| self.counts.certificates.is_there(kind);
                let help = if has(Kind::MlDsa) && !has(Kind::Classical) {
                    "It has only one with ML-DSA (FIPS 204), which TLS 1.2 cannot use. A classical one beside it lets older \
                     clients in"
                } else if has(Kind::Classical) && !has(Kind::MlDsa) {
                    "It has only a classical one, and a client can demand one with ML-DSA (FIPS 204)"
                } else {
                    "The client knows none of their kinds of signatures, or offers ML-DSA with TLS \
                     1.2, which has none"
                };
                format!(
                    "refused a TLS client that can check no certificate of this service, {refused} \
                     so far. {help}."
                )
            }
            Handshake::UnknownAuthority => {
                let help = if self.counts.certificates.is_there(Kind::MlDsa) {
                    "A client that offers ML-DSA gets the certificate with a key for ML-DSA, and \
                     has to trust its authority"
                } else {
                    "Give it the authority of the certificate"
                };
                format!(
                    "a TLS client does not trust the authority of the certificate that it got, \
                     {refused} so far. {help}."
                )
            }
            Handshake::PostQuantum | Handshake::Classical | Handshake::Failed => return,
        };
        let Ok(mut last) = self.last_notice.lock() else { return };
        if last.is_none_or(|last| last.elapsed() >= NOTICE_TIME) {
            *last = Some(Instant::now());
            eprintln!("scitt-server: {reason}");
        }
    }

    fn metrics(&self, request: &Request<Incoming>) -> Answer {
        if request.uri().path() != "/metrics" || request.method() != Method::GET {
            let detail = "path: there is only GET /metrics here";
            return S::refuse(Refusal::new(404, "Not Found", detail));
        }
        let queue = self.waiting - self.queue.available_permits();
        let text = self.site.metrics(&self.counts, queue);
        respond(StatusCode::OK, "text/plain; version=0.0.4", text)
    }

    /// The address that a long answer to this request counts for, `None` for a
    /// program on this machine.
    pub(crate) fn client(&self, request: &Request<Incoming>) -> Option<IpAddr> {
        let Peer(peer) = request.extensions().get()?;
        self.counts.long_answers.client(*peer, request.headers())
    }

    /// Runs `work`, which uses the storage, on a thread that may block. Its answer is
    /// for `client`.
    pub(crate) async fn with_storage(
        self: Arc<Self>,
        client: Option<IpAddr>,
        work: impl FnOnce(&S) -> Result<Answer, Error> + Send + 'static,
    ) -> Answer {
        let Some(place) = self.place() else { return Self::busy() };
        let shared = Arc::clone(&self);
        let answer = blocking(move || {
            // Kept to the end of the work, also if the client goes away.
            let _place = place;
            work(&shared.site)
        });
        let answer = self.or_stop(answer.await);
        self.with_room(answer, client).await
    }

    /// A place among the requests that use the storage, if one is free.
    fn place(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.queue).try_acquire_owned().ok()
    }

    fn busy() -> Answer {
        let detail = "queue: too many requests wait";
        S::refuse(Refusal::new(503, "Service Unavailable", detail))
    }

    /// Lets a long answer out only if there is room for it, which it keeps until
    /// it is sent.
    async fn with_room(&self, answer: Answer, client: Option<IpAddr>) -> Answer {
        let shares = &self.counts.long_answers;
        with_room(answer, client, shares, &self.long_answers).await.unwrap_or_else(Self::busy)
    }

    /// An error of the storage ends the service: after a failed write nobody
    /// knows what is on the disk. The client is told that the end is not known,
    /// which is what 500 says and 503 does not.
    pub(crate) fn or_stop(&self, result: Result<Answer, Error>) -> Answer {
        result.unwrap_or_else(|error| {
            self.stop(error);
            S::refuse(Refusal::new(500, "Internal Server Error", S::FAILED))
        })
    }

    pub(crate) fn stop(&self, error: Error) {
        let _ = self.failure.set(error);
        self.failed.notify_one();
    }
}

/// The answer, with a part of `room` if it is long, or `None` if that has too
/// little left or `client` has its whole share.
async fn with_room(
    answer: Answer,
    client: Option<IpAddr>,
    shares: &Seats,
    room: &Arc<Semaphore>,
) -> Option<Answer> {
    let kib = u32::try_from(answer.body().size_hint().lower() / 1024).unwrap_or(u32::MAX);
    if kib <= LONG_ANSWER_KIB {
        return Some(answer);
    }
    let needed = kib.min(MAX_LONG_ANSWERS_KIB);
    let share = shares.take_for(client, needed)?;
    let room = Arc::clone(room).try_acquire_many_owned(needed).ok()?;
    let (head, body) = answer.into_parts();
    // It is there already, and is not copied.
    let Ok(body) = body.collect().await;
    let body = LongAnswer { body: body.to_bytes(), _room: room, _share: share };
    Some(Response::from_parts(head, Full::new(Bytes::from_owner(body))))
}

/// Runs `work` on a thread that may block.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or_else(|_| Err(Error::new("a request panicked")))
}

impl Site for Service {
    const FAILED: &'static str =
        "storage: the log failed, and the statement may or may not be in it";

    fn refuse(refusal: Refusal) -> Answer {
        refusal.into()
    }

    fn metrics(&self, counts: &Counts, queue: usize) -> String {
        Self::metrics(self, counts, queue)
    }

    /// Asks the witnesses, and ends the service if the check of the older entries
    /// finds something.
    async fn beside(shared: &Arc<Shared<Self>>) {
        let failures = async {
            let mut seconds = tokio::time::interval(Duration::from_secs(1));
            loop {
                seconds.tick().await;
                if let Some(error) = shared.site.failure() {
                    shared.stop(error);
                }
            }
        };
        let read_only = async {
            let mut seconds = tokio::time::interval(Duration::from_secs(1));
            loop {
                seconds.tick().await;
                let shared = Arc::clone(shared);
                // The first writes a file once an hour.
                let watch = move || {
                    shared.site.watch_clock();
                    shared.site.watch_disks();
                    shared.site.tell_refused();
                };
                let _ = tokio::task::spawn_blocking(watch).await;
            }
        };
        let warnings = async {
            let time = time_between_warnings();
            let mut again = interval_at(tokio::time::Instant::now() + time, time);
            loop {
                again.tick().await;
                if let Ok(Some(warning)) = shared.site.clock_warning() {
                    eprintln!("{warning}");
                }
            }
        };
        tokio::join!(Self::follow_witnesses(shared), failures, read_only, warnings);
    }

    async fn route(shared: Arc<Shared<Self>>, request: Request<Incoming>) -> Answer {
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        let resource = Resource::of(&path);
        if let Err(refusal) = check_rate(&shared.site, &request, resource.as_ref()) {
            return refusal.into();
        }
        let Some(resource) = resource else {
            return not_found("path: there is nothing at this address");
        };
        let allowed = if resource == Resource::Entries { "POST" } else { "GET, HEAD" };
        if let Err(answer) = check_method::<Self>(request.method(), allowed) {
            return answer;
        }
        match resource {
            Resource::Entries => shared.register(request).await,
            Resource::Start | Resource::KeySet | Resource::Key(_) => {
                shared.or_stop(get(&shared.site, &path, &query))
            }
            _ => {
                let client = shared.client(&request);
                shared.with_storage(client, move |service| get(service, &path, &query)).await
            }
        }
    }
}

/// Counts a request for its address, and refuses one over the limit.
fn check_rate(
    service: &Service,
    request: &Request<Incoming>,
    resource: Option<&Resource<'_>>,
) -> Result<(), Refusal> {
    let (Some(rates), Some(Peer(peer))) = (service.rates(), request.extensions().get()) else {
        return Ok(());
    };
    rates.request(*peer, request.headers()).map_err(|over| {
        // The length comes first (SRV-101), and costs no more than this.
        let is_statement = resource == Some(&Resource::Entries) && request.method() == Method::POST;
        if is_statement && is_longer(request, statement::MAX_LEN) {
            too_long()
        } else {
            rates.refuse_address(over)
        }
    })
}

impl Shared<Service> {
    async fn register(self: Arc<Self>, request: Request<Incoming>) -> Answer {
        let statement = match read_statement(request, self.read_time).await {
            Ok(statement) => statement,
            Err(refusal) => return refusal.into(),
        };
        let registration = Arc::clone(&self.registrations).try_acquire_owned();
        let Some(place) = registration.ok().zip(self.place()) else { return Self::busy() };
        // A task of its own, so that it goes on if the client goes away.
        let task = tokio::spawn(async move {
            let _place = place;
            let answer = Arc::clone(&self).put(statement).await;
            self.or_stop(answer)
        });
        task.await
            .unwrap_or_else(|_| Refusal::new(500, "Internal Server Error", Service::FAILED).into())
    }

    /// Registers a statement. No thread waits while another writes.
    async fn put(self: Arc<Self>, statement: Bytes) -> Result<Answer, Error> {
        let (done, mut written) = oneshot::channel();
        let shared = Arc::clone(&self);
        let step = blocking(move || {
            let done = move |place| {
                // The other end is there until the answer is.
                let _ = done.send(place);
            };
            let ticket = match shared.site.admit(&statement, done) {
                Ok(Admitted::Waits(ticket)) => ticket,
                Ok(Admitted::Known(known)) => return created(&shared.site, &known).map(Step::Done),
                Err(RegisterError::Refused(refusal)) => return Ok(Step::Done(refusal.into())),
                Err(RegisterError::Failed(error)) => return Err(error),
            };
            match written.try_recv() {
                // This thread has written it.
                Ok(place) => finish(&shared.site, ticket, place).map(Step::Done),
                Err(_) => Ok(Step::Waits(ticket, written)),
            }
        });
        match step.await? {
            Step::Done(answer) => Ok(answer),
            Step::Waits(ticket, written) => {
                let place = written.await.map_err(|_| store::poisoned())?;
                blocking(move || finish(&self.site, ticket, place)).await
            }
        }
    }
}

/// How far the registration of a statement is.
enum Step {
    Done(Answer),
    /// The writer thread sends the place of the entry.
    Waits(Ticket, oneshot::Receiver<Result<Place, RegisterError>>),
}

/// The answer to a statement that the writer took.
fn finish(
    service: &Service,
    ticket: Ticket,
    place: Result<Place, RegisterError>,
) -> Result<Answer, Error> {
    match place {
        Ok(place) => created(service, &service.complete(ticket, place)?),
        Err(RegisterError::Refused(refusal)) => Ok(refusal.into()),
        Err(RegisterError::Failed(error)) => Err(error),
    }
}

fn created(service: &Service, registered: &Registered) -> Result<Answer, Error> {
    receipt_answer(service, StatusCode::CREATED, registered)
}

/// The answer to a `GET`. **An error stops the service**, so it must come from
/// the log, and never from what the client asked for.
fn get(service: &Service, path: &str, query: &str) -> Result<Answer, Error> {
    let cose = |body| respond(StatusCode::OK, COSE, body);
    let answer = match Resource::of(path) {
        Some(Resource::Start) => {
            let mut text =
                if service.needs_witnesses() { WITH_WITNESSES } else { WITHOUT_WITNESSES }
                    .to_owned();
            if service.receipt_after_quorum() {
                text.push_str(RECEIPTS_WAIT);
            }
            Some(respond(StatusCode::OK, "text/plain", START_PAGE.replace("{witnesses}", &text)))
        }
        Some(Resource::Receipt(id)) => {
            let Some(id) = entry_id(id) else { return Ok(invalid_locator()) };
            let asked = asked_algorithm(query);
            let found = match &asked {
                Ok(None) => service.find(&id, None)?,
                Ok(Some(number)) => match Algorithm::from_number(*number) {
                    Some(algorithm) => service.find(&id, Some(algorithm))?,
                    None => None,
                },
                Err(_) => None,
            };
            if let Some(found) = found {
                return receipt_answer(service, StatusCode::OK, &found);
            }
            // An unknown entry is the reason in every case.
            if service.statement(&id)?.is_none() {
                return Ok(not_found(NO_ENTRY));
            }
            Some(match asked {
                Err(refusal) => refusal.into(),
                Ok(_) => not_found("algorithm: no active key of the service has this algorithm"),
            })
        }
        Some(Resource::Statement(id)) => {
            let Some(id) = entry_id(id) else { return Ok(invalid_locator()) };
            let Some(statement) = service.statement(&id)? else { return Ok(not_found(NO_ENTRY)) };
            Some(cose(statement))
        }
        Some(Resource::LogProof(id)) => {
            let Some(id) = entry_id(id) else { return Ok(invalid_locator()) };
            Some(match service.log_proof(&id)? {
                EntryProof::NoEntry => not_found(NO_ENTRY),
                EntryProof::NotYet => proof_later(),
                EntryProof::Damaged(_) => Refusal::new(
                    500,
                    "Internal Server Error",
                    "damaged: the checkpoint for this proof cannot be read",
                )
                .into(),
                // A later one is for a larger tree.
                EntryProof::Found(proof) => log_file(NOTE, proof.to_string(), false),
            })
        }
        Some(Resource::KeySet) => {
            Some(respond(StatusCode::OK, CBOR, service.key_set().all.clone()))
        }
        Some(Resource::Key(id)) => {
            let Some(key) = service.key_set().by_id.get(id) else {
                let detail = "key: there is no key with this identifier";
                return Ok(Refusal::new(404, "No such key", detail).into());
            };
            Some(respond(StatusCode::OK, CBOR, key.clone()))
        }
        Some(Resource::InForce(change)) => {
            service.in_force(change)?.map(|statement| log_file(COSE, statement, false))
        }
        Some(Resource::Checkpoint(size)) => {
            let (found, none) = match size {
                None => (
                    service.witnessed_checkpoint()?,
                    "checkpoint: not enough witnesses have signed one yet",
                ),
                Some(size) => {
                    let found = match number(size) {
                        Some(size) => service.checkpoint(Some(size))?,
                        None if size == "newest" => service.checkpoint(None)?,
                        None => None,
                    };
                    (found, "checkpoint: the log has no checkpoint of this size")
                }
            };
            // Witnesses can sign one of a size later, so it can change too.
            Some(found.map_or_else(|| not_found(none), |note| log_file(NOTE, note, false)))
        }
        Some(Resource::Tile(path)) => {
            let none = || not_found("tile: the log has no such tile");
            let Some(tile) = tiles::Request::read(path) else { return Ok(none()) };
            let kind = "application/octet-stream";
            Some(service.tile(&tile)?.map_or_else(none, |tile| log_file(kind, tile, true)))
        }
        Some(Resource::Statements(text)) => Some(statements(service, text)?),
        Some(Resource::Entries) | None => None,
    };
    Ok(answer.unwrap_or_else(|| not_found("path: there is nothing at this address")))
}

/// 256 statements with their times.
fn statements(service: &Service, text: &str) -> Result<Answer, Error> {
    let found = match number(text) {
        Some(number) => service.statements(number)?,
        None => None,
    };
    Ok(match found {
        Some((statements, full)) => log_file(CBOR, statements, full),
        None => not_found("statements: the log has no such statements"),
    })
}

/// The status of the answer to `GET target`, for the fuzz target `request`.
/// Not a part of the interface.
///
/// # Errors
///
/// What would stop the service.
#[doc(hidden)]
pub fn status_of_get(service: &Service, target: &str) -> Result<u16, Error> {
    let Ok(target) = target.parse::<hyper::Uri>() else { return Ok(400) };
    let answer = get(service, target.path(), target.query().unwrap_or_default())?;
    Ok(answer.status().as_u16())
}

/// The answer with a receipt and `status`. If the receipt waits for witnesses, it
/// is 202 in place of 201 and 204 in place of 200, and says when to ask again.
fn receipt_answer(
    service: &Service,
    status: StatusCode,
    registered: &Registered,
) -> Result<Answer, Error> {
    let mut answer = if let Some(receipt) = registered.receipt() {
        respond(status, COSE, receipt.to_vec())
    } else {
        let mut answer = Answer::default();
        let is_new = status == StatusCode::CREATED;
        *answer.status_mut() = if is_new { StatusCode::ACCEPTED } else { StatusCode::NO_CONTENT };
        let seconds = service.retry_after(registered.index);
        answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from(seconds));
        answer.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        answer
    };
    let mut location = format!("{}/entries/", service.url());
    for byte in registered.id() {
        // Writing to a string does not fail.
        let _ = write!(location, "{byte:02x}");
    }
    let location =
        HeaderValue::try_from(location).map_err(|_| Error::new("the URL of the log is wrong"))?;
    answer.headers_mut().insert(LOCATION, location);
    Ok(answer)
}

/// Serves `site` over plain HTTP until `stop` ends, for the tests of a site.
#[cfg(test)]
pub(crate) async fn run_until(
    site: impl Site,
    listener: TcpListener,
    stop: impl Future<Output = ()>,
) -> Result<(), Error> {
    let tls = watch::channel(None).1;
    let client_limits = ClientLimits::default();
    let doors = Doors { listener, metrics: None, tls, counts: Counts::default(), client_limits };
    run(site, doors, LIMITS, stop).await
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{Shutdown, TcpStream};
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;

    use scitt::key::KeyType;
    use scitt::signer::SigningKey;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::{Setup, init};

    /// SRV-433. Who adds a [`Resource`] has to add its address here, and then in the
    /// contract and to the text of the first page.
    #[test]
    fn the_contract_and_the_first_page_have_every_address() {
        let address = |resource: &Resource<'_>| match resource {
            Resource::Start => "/",
            Resource::Entries => "/entries",
            Resource::Receipt(_) => "/entries/{id}",
            Resource::Statement(_) => "/entries/{id}/statement",
            Resource::LogProof(_) => "/entries/{id}/tlog-proof",
            Resource::KeySet => "/.well-known/scitt-keys",
            Resource::Key(_) => "/.well-known/scitt-keys/{kid}",
            Resource::InForce(Change::Keys) => "/keys",
            Resource::InForce(_) => "/policy",
            Resource::Checkpoint(None) => "/tlog/1/checkpoint",
            Resource::Checkpoint(Some("newest")) => "/tlog/1/checkpoint/newest",
            Resource::Checkpoint(Some(_)) => "/tlog/1/checkpoint/{size}",
            Resource::Tile(_) => "/tlog/1/tile/{tile}",
            Resource::Statements(_) => "/tlog/1/statements/{n}",
        };
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contract/openapi.json");
        let contract = std::fs::read_to_string(file).expect("the contract");
        let contract: serde_json::Value = serde_json::from_str(&contract).expect("JSON");
        let paths = contract["paths"].as_object().expect("the paths");
        for path in paths.keys() {
            let found = Resource::of(path).unwrap_or_else(|| panic!("{path} is not there"));
            // The policy and the keys have a second address with the files of the log.
            let short =
                path.strip_prefix("/tlog/1").filter(|_| matches!(found, Resource::InForce(_)));
            assert_eq!(address(&found), short.unwrap_or(path));
        }

        let lines =
            START_PAGE.lines().filter(|line| line.starts_with("GET ") || line.starts_with("POST "));
        let on_page = lines.filter_map(|line| line.split_whitespace().nth(1));
        let mut on_page: Vec<_> = on_page.filter(|path| !path.contains('?')).collect();
        on_page.sort_unstable();
        let mut paths: Vec<_> = paths.keys().map(|path| path.replace("{tile}", "...")).collect();
        paths.retain(|path| path != "/");
        paths.sort_unstable();
        assert_eq!(on_page, paths);
    }

    /// Slow readers of long answers cannot fill the memory.
    #[test]
    fn a_long_answer_waits_for_room() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("a thread");
        runtime.block_on(async {
            let room = Arc::new(Semaphore::new(200));
            let answer = async |kib: usize| {
                let answer = respond(StatusCode::OK, COSE, vec![7; kib << 10]);
                with_room(answer, None, &Seats::default(), &room).await
            };
            let first = answer(150).await.expect("there is room");
            assert_eq!(room.available_permits(), 50, "it takes what it is long");
            assert!(answer(100).await.is_none(), "no room for a second");
            assert!(answer(64).await.is_some(), "a short one needs none");
            let body = first.into_body().collect().await.expect("a body").to_bytes();
            assert!(body.len() == 150 << 10 && body.iter().all(|byte| *byte == 7), "unchanged");
            drop(body);
            assert_eq!(room.available_permits(), 200, "it is sent");
        });
    }

    /// Answers `/{n}` with n MiB, which all have the same memory.
    struct Long(Bytes);

    impl Long {
        fn new() -> Self {
            Self(vec![7; 16 << 20].into())
        }
    }

    impl Site for Long {
        const FAILED: &'static str = "storage: it failed";

        fn refuse(refusal: Refusal) -> Answer {
            refusal.into()
        }

        fn metrics(&self, _counts: &Counts, _queue: usize) -> String {
            String::new()
        }

        async fn route(shared: Arc<Shared<Self>>, request: Request<Incoming>) -> Answer {
            let mib: usize = request.uri().path()[1..].parse().expect("a number");
            let client = shared.client(&request);
            let work =
                move |site: &Self| Ok(respond(StatusCode::OK, COSE, site.0.slice(..mib << 20)));
            shared.with_storage(client, work).await
        }
    }

    /// Reads the head of an answer and nothing more, and returns its status.
    fn status(stream: &mut impl std::io::Read) -> u16 {
        let (mut head, mut byte) = (Vec::new(), [0]);
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).expect("a head");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).expect("a text");
        head.split(' ').nth(1).and_then(|status| status.parse().ok()).expect("a status")
    }

    /// Runs `test` with a service that gives long answers. It gets a function that
    /// asks from an address for so many MiB, and reads only the head.
    fn with_long_answers(test: impl FnOnce(&dyn Fn(&str, usize) -> (u16, TcpStream))) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let stop = Arc::new(Notify::new());
        let stopped = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
            let tls = watch::channel(None).1;
            let proxy = "127.0.0.1".parse().expect("a network");
            let client_limits = ClientLimits::default().trusted_proxy(proxy);
            let doors =
                Doors { listener, metrics: None, tls, counts: Counts::default(), client_limits };
            runtime.expect("threads").block_on(run(Long::new(), doors, LIMITS, stopped.notified()))
        });
        test(&|client, mib| {
            let mut stream = TcpStream::connect(address).expect("a connection");
            stream.set_read_timeout(Some(Duration::from_secs(20))).expect("a timeout");
            let request = format!(
                "GET /{mib} HTTP/1.1\r\nHost: log.example\r\nX-Forwarded-For: {client}\r\n\
                 Connection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).expect("a request");
            (status(&mut stream), stream)
        });
        stop.notify_one();
        assert_eq!(server.join().expect("no panic"), Ok(()), "it stops");
    }

    /// The answers that `client` can have without reading them.
    fn hold_all(ask: &dyn Fn(&str, usize) -> (u16, TcpStream), client: &str) -> Vec<TcpStream> {
        let asked = (0..100).map(|_| ask(client, 16));
        let held: Vec<_> =
            asked.map_while(|(status, stream)| (status == 200).then_some(stream)).collect();
        assert!(held.len() < 100, "there is a limit");
        held
    }

    #[test]
    fn one_address_cannot_hold_all_room_for_long_answers() {
        with_long_answers(|ask| {
            let held = hold_all(ask, "192.0.2.1");
            let (status, mut other) = ask("192.0.2.2", 16);
            assert_eq!(status, 200, "another address, beside {} answers of one", held.len());
            let mut body = Vec::new();
            other.read_to_end(&mut body).expect("a body");
            assert_eq!(body.len(), 16 << 20, "the whole answer");
            assert_eq!(held.len(), 8, "a quarter of 512 MiB");
            // What the client itself writes before its address does not help it.
            assert_eq!(ask("198.51.100.7, 192.0.2.1", 1).0, 503);
        });
    }

    /// A copy of a log asks for 8 bundles at once. With the longest statements that
    /// `init` allows, one has a little over 12 MiB.
    #[test]
    fn who_copies_a_log_is_not_disturbed_by_one_who_reads_nothing() {
        with_long_answers(|ask| {
            let _held = hold_all(ask, "192.0.2.1");
            for _ in 0..3 {
                let bundles: Vec<_> = (0..8).map(|_| ask("192.0.2.2", 13)).collect();
                for (status, mut stream) in bundles {
                    assert_eq!(status, 200);
                    let mut body = Vec::new();
                    stream.read_to_end(&mut body).expect("a body");
                    assert_eq!(body.len(), 13 << 20);
                }
            }
        });
    }

    /// The room is given back to all and to the address, however an answer ends.
    #[test]
    fn a_long_answer_gives_its_room_back_however_it_ends() {
        type End = fn(&mut UnixStream, &mut Option<watch::Sender<()>>, &JoinHandle<()>);
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
        let runtime = runtime.expect("threads");
        let _context = runtime.enter();
        let address = IpAddr::from([192, 0, 2, 1]);
        let long_answers = Seats::of_answers(&ClientLimits::default(), MAX_LONG_ANSWERS_KIB);
        let counts = Counts { long_answers, ..Counts::default() };
        let shared = Arc::new(Shared::new(Long::new(), LIMITS, counts));
        let is_free = |kib: u32| {
            shared.long_answers.available_permits() >= kib as usize
                && shared.counts.long_answers.take_for(Some(address), kib.min(128 << 10)).is_some()
        };
        let short = Duration::from_millis(300);
        let minute = Duration::from_secs(60);
        let ends: [(&str, &str, Duration, End); 7] = [
            ("it is read", "GET", minute, |stream, _, _| {
                stream.read_exact(&mut vec![0; 2 << 20]).expect("the body");
            }),
            ("it has no body", "HEAD", minute, |_, _, _| {}),
            ("the client goes away", "GET", minute, |stream, _, _| {
                stream.shutdown(Shutdown::Both).expect("an end");
            }),
            ("the client stops to read", "GET", minute, |stream, _, _| {
                stream.shutdown(Shutdown::Read).expect("an end");
            }),
            ("its time is over", "GET", short, |_, _, _| {}),
            ("the service stops", "GET", minute, |_, end, _| drop(end.take())),
            ("the threads end", "GET", minute, |_, _, task| task.abort()),
        ];
        for (name, method, connection_time, end) in ends {
            let (mut stream, other) = UnixStream::pair().expect("a pair");
            stream.set_read_timeout(Some(Duration::from_secs(20))).expect("a timeout");
            other.set_nonblocking(true).expect("a mode");
            let other = tokio::net::UnixStream::from_std(other).expect("a stream");
            let limits = Limits { connection_time, end_time: short, ..LIMITS };
            let (ending, ended) = watch::channel(());
            let shared = Arc::clone(&shared);
            let task = runtime.spawn(async move {
                connection(shared, Resources::Public, other, Peer(address), limits, ended).await;
            });
            let request = format!("{method} /2 HTTP/1.1\r\nHost: log.example\r\n\r\n");
            stream.write_all(request.as_bytes()).expect("a request");
            assert_eq!(status(&mut stream), 200, "{name}");
            if name != "it has no body" && connection_time == minute {
                assert!(!is_free(128 << 10), "{name}: it takes its room until then");
            }
            end(&mut stream, &mut Some(ending), &task);
            let start = Instant::now();
            while !is_free(MAX_LONG_ANSWERS_KIB) {
                assert!(start.elapsed() < Duration::from_secs(20), "{name}: the room is lost");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// A client that sends requests and reads no answer keeps its place for a
    /// limited time only.
    #[test]
    fn a_client_that_does_not_read_is_cut_off() {
        let directory = std::env::temp_dir().join(format!("scitt-server-{}", std::process::id()));
        let key = SigningKey::generate(KeyType::MlDsa65).expect("a key").public_key().clone();
        let setup = Setup::new("https://log.example").issuer("urn:x", key);
        std::fs::create_dir(&directory).expect("a directory");
        init(&directory.join("log"), &setup).expect("a log");
        let service = Service::open(&directory.join("log")).expect("the log");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let limits = Limits {
            connections: 1,
            waiting: 1,
            read_time: Duration::from_secs(5),
            connection_time: Duration::from_millis(300),
            end_time: Duration::from_millis(300),
        };
        let stop = Arc::new(Notify::new());
        let stopped = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
            runtime.expect("threads").block_on(run(
                service,
                Doors {
                    listener,
                    metrics: None,
                    tls: watch::channel(None).1,
                    counts: Counts::default(),
                    client_limits: ClientLimits::default(),
                },
                limits,
                stopped.notified(),
            ))
        });

        let mut greedy = TcpStream::connect(address).expect("a connection");
        greedy.set_write_timeout(Some(Duration::from_millis(100))).expect("a timeout");
        let requests = b"GET / HTTP/1.1\r\nHost: log.example\r\n\r\n".repeat(1000);
        // Until no buffer on the way has room any more.
        let full = loop {
            if let Err(error) = greedy.write_all(&requests) {
                break error;
            }
        };
        assert!(matches!(full.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{full}");

        let start = Instant::now();
        let mut next = TcpStream::connect(address).expect("a connection");
        next.set_read_timeout(Some(Duration::from_secs(10))).expect("a timeout");
        next.write_all(b"GET / HTTP/1.1\r\nHost: log.example\r\nConnection: close\r\n\r\n")
            .expect("a request");
        let mut answer = String::new();
        next.read_to_string(&mut answer).expect("an answer, in the place of the first");
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        assert!(start.elapsed() < Duration::from_secs(5), "after {:?}", start.elapsed());

        stop.notify_one();
        assert_eq!(server.join().expect("no panic"), Ok(()), "it stops");
        std::fs::remove_dir_all(&directory).expect("the directory");
    }

    /// SRV-411: registrations that wait for the disk leave places in the queue for
    /// those who read.
    #[test]
    fn a_queue_full_of_registrations_leaves_places_for_reads() {
        let time = Duration::from_secs(20);
        let name = format!("scitt-server-reads-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).expect("a directory");
        let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let setup = Setup::new("https://log.example").issuer("urn:x", key.public_key().clone());
        init(&directory.join("log"), &setup).expect("a log");
        let service = Service::open(&directory.join("log")).expect("the log");
        let store = Arc::clone(&service.store);
        let writes = store.lock().expect("the log");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let stop = Arc::new(Notify::new());
        let stopped = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
            let tls = watch::channel(None).1;
            let client_limits = ClientLimits::default();
            let doors =
                Doors { listener, metrics: None, tls, counts: Counts::default(), client_limits };
            let limits = Limits { waiting: 4, ..LIMITS };
            runtime.expect("threads").block_on(run(service, doors, limits, stopped.notified()))
        });
        let send = move |head: &str, body: &[u8]| {
            let mut stream = TcpStream::connect(address).expect("a connection");
            stream.set_read_timeout(Some(time)).expect("a timeout");
            let head = format!("{head} HTTP/1.1\r\nHost: log.example\r\nConnection: close\r\n");
            let head =
                format!("{head}Content-Type: {COSE}\r\nContent-Length: {}\r\n\r\n", body.len());
            stream.write_all(&[head.as_bytes(), body].concat()).expect("a request");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("an answer");
            String::from_utf8_lossy(&answer[9..12]).into_owned()
        };

        let (done, answers) = mpsc::channel();
        for number in 0..6 {
            let subject = format!("urn:example:{number}");
            let hash = statement::HashAlgorithm::Sha256;
            let digest = hash.digest(subject.as_bytes());
            let draft = statement::Draft::hash_envelope("urn:x", &subject, hash, &digest);
            let draft = draft.expect("a draft").key(key.public_key());
            let draft = draft.prepare(Algorithm::MlDsa65).expect("a draft");
            let signed = draft.sign(&key).expect("a statement");
            let done = done.clone();
            std::thread::spawn(move || done.send(send("POST /entries", &signed)));
        }
        let next = || answers.recv_timeout(time).expect("an answer");
        // Three have places and wait for the log.
        assert_eq!([next(), next(), next()], ["503"; 3]);
        assert_eq!(send("GET /tlog/1/checkpoint", b""), "200");
        assert_eq!(send("GET /tlog/1/tile/0/000.p/2", b""), "200");
        drop(writes);
        assert_eq!([next(), next(), next()], ["201"; 3]);
        stop.notify_one();
        assert_eq!(server.join().expect("no panic"), Ok(()), "it stops");
        std::fs::remove_dir_all(&directory).expect("the directory");
        let _ = std::fs::remove_file(directory.join("log.anchor"));
    }

    /// A site whose storage waits until somebody opens the gate.
    struct Gated {
        entered: mpsc::Sender<()>,
        gate: Arc<Mutex<()>>,
    }

    impl Site for Gated {
        const FAILED: &'static str = "storage: failed";

        fn refuse(refusal: Refusal) -> Answer {
            refusal.into()
        }

        async fn route(shared: Arc<Shared<Self>>, _: Request<Incoming>) -> Answer {
            let work = |site: &Self| {
                site.entered.send(()).map_err(|_| Error::new("the test is over"))?;
                drop(site.gate.lock());
                Ok(respond(StatusCode::OK, NOTE, "done"))
            };
            shared.with_storage(None, work).await
        }

        fn metrics(&self, _: &Counts, _: usize) -> String {
            String::new()
        }
    }

    /// SRV-411: more requests than the queue has places for are told so at
    /// once, and those in it get their answers.
    #[test]
    fn a_full_queue_refuses_the_next_request() {
        let time = Duration::from_secs(20);
        let (entered, enters) = mpsc::channel();
        let gate = Arc::new(Mutex::new(()));
        let closed = gate.lock().expect("the gate");
        let site = Gated { entered, gate: Arc::clone(&gate) };
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let stop = Arc::new(Notify::new());
        let stopped = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
            let tls = watch::channel(None).1;
            let client_limits = ClientLimits::default();
            let doors =
                Doors { listener, metrics: None, tls, counts: Counts::default(), client_limits };
            let limits = Limits { waiting: 3, ..LIMITS };
            runtime.expect("threads").block_on(run(site, doors, limits, stopped.notified()))
        });
        let ask = || {
            let mut stream = TcpStream::connect(address).expect("a connection");
            stream.set_read_timeout(Some(time)).expect("a timeout");
            let request = b"GET / HTTP/1.1\r\nHost: log.example\r\nConnection: close\r\n\r\n";
            stream.write_all(request).expect("a request");
            stream
        };
        let answer = |mut stream: TcpStream| {
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("an answer");
            String::from_utf8_lossy(&answer).into_owned()
        };

        let waiting: Vec<TcpStream> = (0..3).map(|_| ask()).collect();
        for _ in &waiting {
            enters.recv_timeout(time).expect("a place in the queue");
        }
        let refused = answer(ask());
        assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
        assert!(refused.contains("queue: "), "the word: {refused}");
        assert!(refused.to_ascii_lowercase().contains("\r\nretry-after: "), "{refused}");
        drop(closed);
        for stream in waiting {
            let answer = answer(stream);
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        }
        let after = answer(ask());
        assert!(after.starts_with("HTTP/1.1 200 "), "there is room again: {after}");
        stop.notify_one();
        assert_eq!(server.join().expect("no panic"), Ok(()), "it stops");
    }
}
