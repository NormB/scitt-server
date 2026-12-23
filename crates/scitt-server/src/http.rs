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
use rustls::ServerConfig;
use scitt::key::{Algorithm, PublicKey};
use scitt::statement;
use scitt::tree::{Hash, MAX_SIZE};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::interval_at;

use crate::metrics::Counts;
use crate::rates::{ClientLimits, Seat, Seats};
use crate::store::Entry;
use crate::tls::{self, CertificateNumbers, Handshake, Kind};
use crate::witness::Witness;
use crate::{
    Change, Error, ReceiptKey, Refusal, RegisterError, Service, Tls, certificate, service, tiles,
};

/// The most requests at a time that use the log. Others get 503.
const MAX_QUEUE: usize = 128;

/// Those that read the metrics have places of their own.
const MAX_METRICS_CONNECTIONS: usize = 8;

/// The time between two notices about refused TLS clients.
const NOTICE_TIME: Duration = Duration::from_secs(60);

/// What one client can take from the others.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// The most connections at a time. Others wait until one is free.
    connections: u32,
    /// The time in which the head of a request must arrive, and then its body.
    read_time: Duration,
    /// The time after which a connection takes no more requests.
    connection_time: Duration,
    /// The time that is left then for the last request and its answer. A
    /// client that does not read its answers loses the connection.
    end_time: Duration,
}

const LIMITS: Limits = Limits {
    connections: 256,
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

const START_PAGE: &str = "\
scitt-server: a SCITT transparency service

{witnesses}

POST /entries                       register a signed statement
GET  /entries/{id}                  a new receipt for an entry
GET  /entries/{id}?alg={number}     the same, under the key with this COSE algorithm
GET  /entries/{id}/statement        the statement as it is registered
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
        self.client_limits.connections_of(LIMITS.connections)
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

fn warn_of_ends(ends: &tls::Ends) {
    // Without a clock that is after 1970 nothing is known.
    let Ok(now) = service::now() else { return };
    for (_, file, end) in ends {
        if let Some(warning) = end.and_then(|end| certificate::warning(file, end, now)) {
            eprintln!("{warning}");
        }
    }
}

fn serve_site(site: impl Site, listener: TcpListener, options: Options) -> Result<(), Error> {
    options.check(&listener)?;
    let Options { tls, metrics, client_limits, ready, .. } = options;
    let certificates = Arc::new(CertificateNumbers::default());
    let load = || -> Result<(Option<Arc<ServerConfig>>, tls::Ends), Error> {
        let Some(tls) = &tls else { return Ok((None, Vec::new())) };
        let (config, ends) = tls.load(&certificates)?;
        for (kind, file, _) in &ends {
            let signature = match kind {
                Kind::PostQuantum => "post-quantum (ML-DSA, FIPS 204)",
                Kind::Classical => "classical",
            };
            eprintln!("certificate: {signature}, {}", file.display());
        }
        warn_of_ends(&ends);
        Ok((Some(config), ends))
    };
    let (config, mut ends) = load()?;
    let classical_tls_allowed = tls.as_ref().is_some_and(Tls::allows_classical);
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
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
                        warn_of_ends(&ends);
                        continue;
                    }
                }
                match load() {
                    Ok((config, new_ends)) => {
                        new_config.send_replace(config);
                        ends = new_ends;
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
        run(site, doors, LIMITS, stop).await
    });
    // What still uses the storage gets time to end. A question to a name server
    // that does not answer would take longer.
    runtime.shutdown_timeout(LIMITS.read_time);
    ended
}

/// What the requests share.
pub(crate) struct Shared<S> {
    pub(crate) site: S,
    pub(crate) read_time: Duration,
    queue: Arc<Semaphore>,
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
    let seats = Seats::new(client_limits, limits.connections);
    let open = |listener: TcpListener| {
        listener.set_nonblocking(true)?;
        tokio::net::TcpListener::from_std(listener)
    };
    let open = |listener| open(listener).map_err(|error| Error::new(format!("network: {error}")));
    let shared = Arc::new(Shared {
        site,
        read_time: limits.read_time,
        queue: Arc::new(Semaphore::new(MAX_QUEUE)),
        counts: Counts { seats, ..counts },
        last_notice: Mutex::new(None),
        failure: OnceLock::new(),
        failed: Notify::new(),
    });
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
            return Some(match rest.strip_suffix("/statement") {
                Some(id) => Self::Statement(id),
                None => Self::Receipt(rest),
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
                let has = |kind| self.counts.certificates.end(kind) > 0;
                let help = if has(Kind::PostQuantum) && !has(Kind::Classical) {
                    "It has only one with ML-DSA (FIPS 204). A classical one beside it lets older \
                     clients in"
                } else if has(Kind::Classical) && !has(Kind::PostQuantum) {
                    "It has only a classical one, and a client can demand one with ML-DSA (FIPS 204)"
                } else {
                    "The client knows none of their kinds of signatures"
                };
                format!(
                    "refused a TLS client that can check no certificate of this service, {refused} \
                     so far. {help}."
                )
            }
            _ => return,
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
        let queue = MAX_QUEUE - self.queue.available_permits();
        let text = self.site.metrics(&self.counts, queue);
        respond(StatusCode::OK, "text/plain; version=0.0.4", text)
    }

    /// Runs `work`, which uses the storage, on a thread that may block.
    pub(crate) async fn with_storage(
        self: Arc<Self>,
        work: impl FnOnce(&S) -> Result<Answer, Error> + Send + 'static,
    ) -> Answer {
        let Ok(place) = Arc::clone(&self.queue).try_acquire_owned() else {
            let detail = "queue: too many requests wait";
            return S::refuse(Refusal::new(503, "Service Unavailable", detail));
        };
        let shared = Arc::clone(&self);
        let done = tokio::task::spawn_blocking(move || {
            // Kept to the end of the work, also if the client goes away.
            let _place = place;
            work(&shared.site)
        });
        let done = done.await;
        self.or_stop(done.unwrap_or_else(|_| Err(Error::new("a request panicked"))))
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

impl Site for Service {
    const FAILED: &'static str =
        "storage: the log failed, and the statement may or may not be in it";

    fn refuse(refusal: Refusal) -> Answer {
        refusal.into()
    }

    fn metrics(&self, counts: &Counts, queue: usize) -> String {
        Self::metrics(self, counts, queue)
    }

    async fn beside(shared: &Arc<Shared<Self>>) {
        Self::follow_witnesses(shared).await;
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
            _ => shared.with_storage(move |service| get(service, &path, &query)).await,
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
        self.with_storage(move |service| match service.register(&statement) {
            Ok(registered) => {
                receipt_answer(service, StatusCode::CREATED, registered.id(), registered.receipt())
            }
            Err(RegisterError::Refused(refusal)) => Ok(refusal.into()),
            Err(RegisterError::Failed(error)) => Err(error),
        })
        .await
    }
}

/// The answer to a `GET`. **An error stops the service**, so it must come from
/// the log, and never from what the client asked for.
fn get(service: &Service, path: &str, query: &str) -> Result<Answer, Error> {
    let cose = |body| respond(StatusCode::OK, COSE, body);
    let answer = match Resource::of(path) {
        Some(Resource::Start) => {
            let text = if service.needs_witnesses() { WITH_WITNESSES } else { WITHOUT_WITNESSES };
            Some(respond(StatusCode::OK, "text/plain", START_PAGE.replace("{witnesses}", text)))
        }
        Some(Resource::Receipt(id)) => {
            let Some(id) = entry_id(id) else { return Ok(invalid_locator()) };
            let asked = asked_algorithm(query);
            let receipt = match &asked {
                Ok(None) => service.receipt(&id)?,
                Ok(Some(number)) => match Algorithm::from_number(*number) {
                    Some(algorithm) => service.receipt_with_algorithm(&id, algorithm)?,
                    None => None,
                },
                Err(_) => None,
            };
            if let Some(receipt) = receipt {
                return receipt_answer(service, StatusCode::OK, &id, &receipt);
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
    let first = number(text).and_then(|number| number.checked_mul(256));
    let entries = match first {
        Some(first) => service.range(first, 256)?,
        None => Vec::new(),
    };
    if entries.is_empty() {
        return Ok(not_found("statements: the log has no such statements"));
    }
    let full = entries.len() == 256;
    Ok(log_file(CBOR, statements_file(entries), full))
}

/// Statements with their times, as they are served.
pub(crate) fn statements_file(entries: Vec<Entry>) -> Vec<u8> {
    let pair = |entry: Entry| vec![Value::from(entry.time), Value::Bytes(entry.statement)];
    encode(&Value::Array(entries.into_iter().map(pair).map(Value::Array).collect()))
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

fn receipt_answer(
    service: &Service,
    status: StatusCode,
    id: &Hash,
    receipt: &[u8],
) -> Result<Answer, Error> {
    let mut location = format!("{}/entries/", service.url());
    for byte in id {
        // Writing to a string does not fail.
        let _ = write!(location, "{byte:02x}");
    }
    let location =
        HeaderValue::try_from(location).map_err(|_| Error::new("the URL of the log is wrong"))?;
    let mut answer = respond(status, COSE, receipt.to_vec());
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
    use std::net::TcpStream;
    use std::sync::mpsc;

    use scitt::key::KeyType;
    use scitt::signer::SigningKey;

    use super::*;
    use crate::{Setup, init};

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
            shared.with_storage(work).await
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
            runtime.expect("threads").block_on(run_until(site, listener, stopped.notified()))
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

        let waiting: Vec<TcpStream> = (0..MAX_QUEUE).map(|_| ask()).collect();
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
