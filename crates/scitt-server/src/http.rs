// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The SCITT Reference APIs over HTTP.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::TcpListener;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderValue, LOCATION, RETRY_AFTER};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use scitt::key::PublicKey;
use scitt::statement;
use scitt::tree::Hash;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, Semaphore, watch};

use crate::{Error, Refusal, RegisterError, Service};

/// The most requests at a time that use the log. Others get 503.
const MAX_QUEUE: usize = 64;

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

const KEYS_PATH: &str = "/.well-known/scitt-keys";

const START_PAGE: &str = "\
scitt-server: a SCITT transparency service

EXPERIMENTAL. Do not rely on it. Nobody independent has reviewed the program,
and you have to trust its operator: nothing here shows yet that everybody sees
the same log.

POST /entries                       register a signed statement
GET  /entries/{id}                  a new receipt for an entry
GET  /entries/{id}?alg={number}     the same, if it has this COSE algorithm
GET  /.well-known/scitt-keys        the keys that verify the receipts
GET  /.well-known/scitt-keys/{kid}  one of them
";

/// Serves the SCITT Reference APIs over plain HTTP on `listener`, until the
/// process gets SIGINT or SIGTERM.
///
/// Nothing is encrypted, and a receipt can be exchanged on the way by whoever
/// sits between. So `listener` belongs on a loopback address, with a proxy
/// that speaks TLS in front of it.
///
/// # Errors
///
/// [`Error`] if the log could not be written or read. The service has then
/// stopped, because it does not know what is on the disk.
pub fn serve(service: Service, listener: TcpListener) -> Result<(), Error> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
    let runtime = runtime.map_err(|error| Error::new(format!("threads: {error}")))?;
    runtime.block_on(async {
        let signal = |kind| signal(kind).map_err(|error| Error::new(format!("signals: {error}")));
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let stop = async {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
        };
        run(service, listener, LIMITS, stop).await
    })
}

/// What the requests share.
struct Shared {
    service: Service,
    read_time: Duration,
    queue: Arc<Semaphore>,
    failure: OnceLock<Error>,
    failed: Notify,
}

async fn run(
    service: Service,
    listener: TcpListener,
    limits: Limits,
    stop: impl Future<Output = ()>,
) -> Result<(), Error> {
    let network = |error| Error::new(format!("network: {error}"));
    listener.set_nonblocking(true).map_err(network)?;
    let listener = tokio::net::TcpListener::from_std(listener).map_err(network)?;

    let shared = Arc::new(Shared {
        service,
        read_time: limits.read_time,
        queue: Arc::new(Semaphore::new(MAX_QUEUE)),
        failure: OnceLock::new(),
        failed: Notify::new(),
    });
    let connections = Arc::new(Semaphore::new(limits.connections as usize));
    let (ending, end) = watch::channel(());
    let accept = async {
        loop {
            let Ok(permit) = Arc::clone(&connections).acquire_owned().await else { return };
            let Ok((stream, _)) = listener.accept().await else {
                // Too many open files, or a client that is gone already.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let shared = Arc::clone(&shared);
            let answer = service_fn(move |request| {
                let shared = Arc::clone(&shared);
                async move { Ok::<_, Infallible>(shared.answer(request).await) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.read_time)
                .serve_connection(TokioIo::new(stream), answer);
            let mut end = end.clone();
            tokio::spawn(async move {
                let mut connection = pin!(connection);
                // An error of the connection is a client that broke HTTP or
                // went away.
                tokio::select! {
                    _ = connection.as_mut() => return,
                    () = tokio::time::sleep(limits.connection_time) => {}
                    _ = end.changed() => {}
                }
                connection.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(limits.end_time, connection).await;
                drop(permit);
            });
        }
    };
    tokio::select! {
        () = accept => {}
        () = stop => {}
        () = shared.failed.notified() => {}
    }
    drop(listener);
    drop(ending);
    // All places are free when the last connection has ended.
    let _ = connections.acquire_many(limits.connections).await;
    shared.failure.get().map_or(Ok(()), |error| Err(error.clone()))
}

type Answer = Response<Full<Bytes>>;

fn respond(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Answer {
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

impl From<Refusal> for Answer {
    fn from(refusal: Refusal) -> Self {
        let status = StatusCode::from_u16(refusal.status());
        let problem = Value::Map(vec![
            (Value::from(-1), Value::from(refusal.title())),
            (Value::from(-2), Value::from(refusal.detail())),
        ]);
        let status = status.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut answer = respond(status, PROBLEM, encode(&problem));
        if status == StatusCode::SERVICE_UNAVAILABLE {
            answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1"));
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

async fn read_statement(request: Request<Incoming>, time: Duration) -> Result<Bytes, Refusal> {
    let too_long = || Refusal::new(413, "Statement Too Large", "length: the statement is too long");
    // Refused before a byte of it is read, if the client says how long it is.
    if request.body().size_hint().lower() > statement::MAX_LEN as u64 {
        return Err(too_long());
    }
    if !is_statement(request.headers().get(CONTENT_TYPE)) {
        let detail = "media-type: a statement has the media type application/cose";
        return Err(Refusal::new(415, "Unsupported Media Type", detail));
    }
    let body = Limited::new(request.into_body(), statement::MAX_LEN).collect();
    match tokio::time::timeout(time, body).await {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(error)) if error.is::<LengthLimitError>() => Err(too_long()),
        Ok(Err(_)) => {
            Err(Refusal::new(400, "Malformed request", "encoding: the request has no whole body"))
        }
        Err(_) => {
            let detail = "time: the statement did not arrive in time";
            Err(Refusal::new(408, "Request Timeout", detail))
        }
    }
}

impl Shared {
    async fn answer(self: Arc<Self>, request: Request<Incoming>) -> Answer {
        let reads = matches!(*request.method(), Method::GET | Method::HEAD);
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        let allowed = match path.as_str() {
            "/entries" if request.method() == Method::POST => return self.register(request).await,
            "/entries" => "POST",
            "/" if reads => return respond(StatusCode::OK, "text/plain", START_PAGE),
            KEYS_PATH if reads => {
                return self
                    .or_stop(cose_key(self.service.receipt_key()).map(|key| {
                        respond(StatusCode::OK, CBOR, encode(&Value::Array(vec![key])))
                    }));
            }
            "/" | KEYS_PATH => "GET, HEAD",
            path => {
                let id = path.strip_prefix("/entries/");
                let key = path.strip_prefix(KEYS_PATH).and_then(|rest| rest.strip_prefix('/'));
                match (id, key) {
                    (Some(id), _) if reads => return self.receipt(id, query).await,
                    (_, Some(id)) if reads => return self.key(id),
                    (None, None) => {
                        let detail = "path: there is nothing at this address";
                        return Refusal::new(404, "Not Found", detail).into();
                    }
                    _ => "GET, HEAD",
                }
            }
        };
        let detail = "method: this address does not take the method";
        let mut answer = Answer::from(Refusal::new(405, "Method Not Allowed", detail));
        answer.headers_mut().insert(ALLOW, HeaderValue::from_static(allowed));
        answer
    }

    async fn register(self: Arc<Self>, request: Request<Incoming>) -> Answer {
        let statement = match read_statement(request, self.read_time).await {
            Ok(statement) => statement,
            Err(refusal) => return refusal.into(),
        };
        self.with_log(move |service| match service.register(&statement) {
            Ok(registered) => {
                receipt_answer(service, StatusCode::CREATED, registered.id(), registered.receipt())
            }
            Err(RegisterError::Refused(refusal)) => Ok(refusal.into()),
            Err(RegisterError::Failed(error)) => Err(error),
        })
        .await
    }

    async fn receipt(self: Arc<Self>, id: &str, query: String) -> Answer {
        let Some(id) = entry_id(id) else {
            let detail = "locator: an entry is named by 64 lowercase hexadecimal digits";
            return Refusal::new(400, "Invalid locator", detail).into();
        };
        self.with_log(move |service| {
            let Some(receipt) = service.receipt(&id)? else {
                let detail = "entry: there is no entry with this identifier";
                return Ok(Refusal::new(404, "Not Found", detail).into());
            };
            match asked_algorithm(&query) {
                Err(refusal) => Ok(refusal.into()),
                Ok(Some(asked)) if asked != service.algorithm().number() => {
                    let detail = "algorithm: the service has no receipts with this algorithm";
                    Ok(Refusal::new(404, "Not Found", detail).into())
                }
                Ok(_) => receipt_answer(service, StatusCode::OK, &id, &receipt),
            }
        })
        .await
    }

    fn key(&self, id: &str) -> Answer {
        let key = self.service.receipt_key();
        if URL_SAFE_NO_PAD.encode(key.thumbprint()) != id {
            let detail = "key: there is no key with this identifier";
            return Refusal::new(404, "No such key", detail).into();
        }
        self.or_stop(cose_key(key).map(|key| respond(StatusCode::OK, CBOR, encode(&key))))
    }

    /// Runs `work` on a thread that may block.
    async fn with_log(
        self: Arc<Self>,
        work: impl FnOnce(&Service) -> Result<Answer, Error> + Send + 'static,
    ) -> Answer {
        let Ok(place) = Arc::clone(&self.queue).try_acquire_owned() else {
            let detail = "queue: too many requests wait for the log";
            return Refusal::new(503, "Service Unavailable", detail).into();
        };
        let shared = Arc::clone(&self);
        let done = tokio::task::spawn_blocking(move || {
            // Kept to the end of the work, also if the client goes away.
            let _place = place;
            work(&shared.service)
        });
        let done = done.await;
        self.or_stop(done.unwrap_or_else(|_| Err(Error::new("a request panicked"))))
    }

    /// An error of the log ends the service: after a failed write nobody knows
    /// what is on the disk. The client is told that the end is not known,
    /// which is what 500 says and 503 does not.
    fn or_stop(&self, result: Result<Answer, Error>) -> Answer {
        result.unwrap_or_else(|error| {
            let _ = self.failure.set(error);
            self.failed.notify_one();
            let detail = "storage: the log failed, and the statement may or may not be in it";
            Refusal::new(500, "Internal Server Error", detail).into()
        })
    }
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

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::TcpStream;
    use std::time::Instant;

    use scitt::key::{Algorithm, KeyType};
    use scitt::signer::SigningKey;

    use super::*;
    use crate::{Setup, init};

    /// A client that sends requests and reads no answer keeps its place for a
    /// limited time only.
    #[test]
    fn a_client_that_does_not_read_is_cut_off() {
        let directory = std::env::temp_dir().join(format!("scitt-server-{}", std::process::id()));
        let key = SigningKey::generate(KeyType::P256).expect("a key").public_key().clone();
        let setup = Setup::new("https://log.example", Algorithm::Es256).issuer("urn:x", key);
        init(&directory, &setup).expect("a log");
        let service = Service::open(&directory).expect("the log");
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
            runtime.expect("threads").block_on(run(service, listener, limits, stopped.notified()))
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
}
