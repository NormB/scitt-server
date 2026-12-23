// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The public files of a service, asked for over connections that are used
//! again.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HOST, RETRY_AFTER};
use hyper::{Request, StatusCode};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use super::Network;
use crate::Error;
use crate::outgoing::{self, Address, Caller};

/// The time for one answer. A bundle of statements is long, and a line can be
/// slow.
const TIME: Duration = Duration::from_secs(120);
/// How often one file is asked for when connections break.
const MAX_ATTEMPTS: u32 = 5;
/// The longest that a service can ask to wait at once, and for one file, in
/// seconds.
const MAX_WAIT: u64 = 60;
const MAX_WAITS: u64 = 600;
/// The most that is read of an answer that has no file, to use its connection
/// again.
const MAX_REST_LEN: usize = 16_384;

type Connection = SendRequest<Empty<Bytes>>;

/// A log that a service has, or a web server with an export of it.
#[derive(Debug)]
pub(crate) struct Service {
    log: Arc<Log>,
    runtime: Runtime,
}

#[derive(Debug)]
struct Log {
    address: Address,
    caller: Caller,
    /// Connections that wait for the next request.
    idle: Mutex<Vec<Connection>>,
}

/// An answer that is on its way.
pub(crate) type Answer = JoinHandle<Result<Option<Vec<u8>>, String>>;

/// Why there is no answer.
enum Failure {
    /// The connection broke, or was closed before.
    Connection(String),
    /// The service asks to come again after so many seconds.
    Busy(u64),
    Final(String),
}

impl Service {
    /// `url` is the address of the log, with `/tlog/1`.
    pub(crate) fn new(url: &str, network: &Network) -> Result<Self, Error> {
        let address = Address::read(url).map_err(Error::new)?;
        if !network.allow_http && !address.is_https() {
            return Err(Error::new(
                "it is not https. --allow-http-to-log takes http, for loopback addresses only",
            ));
        }
        let caller = Caller::new(
            std::iter::once(&address),
            network.authorities.as_deref(),
            network.demands,
            outgoing::Options {
                allow: "--allow-classical-tls-to-log",
                require: "--require-post-quantum-certificate-of-log",
            },
        )?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| Error::new(format!("threads: {error}")))?;
        Ok(Self { log: Arc::new(Log { address, caller, idle: Mutex::default() }), runtime })
    }

    /// Asks for a file, and does not wait for the answer.
    pub(crate) fn ask(&self, path: &str, max_len: usize) -> Answer {
        let (log, path) = (Arc::clone(&self.log), format!("/{path}"));
        self.runtime.spawn(async move { log.get(&path, max_len).await })
    }

    /// The file, `None` if the service says that there is none.
    pub(crate) fn wait(&self, answer: Answer) -> Result<Option<Vec<u8>>, Error> {
        let found = self.runtime.block_on(answer);
        let found = found.map_err(|error| Error::new(format!("a request: {error}")))?;
        found.map_err(Error::new)
    }

    pub(crate) fn get(&self, path: &str, max_len: usize) -> Result<Option<Vec<u8>>, Error> {
        self.wait(self.ask(path, max_len))
    }
}

impl Log {
    async fn get(&self, path: &str, max_len: usize) -> Result<Option<Vec<u8>>, String> {
        let place = |text: String| format!("{}{path}: {text}", self.address);
        let (mut attempts, mut waited) = (0, 0);
        loop {
            let answer = tokio::time::timeout(TIME, self.get_once(path, max_len)).await;
            let late = || Failure::Connection("no whole answer in time".to_owned());
            let wait = match answer.unwrap_or_else(|_| Err(late())) {
                Ok(found) => return Ok(found),
                Err(Failure::Final(text)) => return Err(place(text)),
                Err(Failure::Connection(text)) => {
                    attempts += 1;
                    if attempts == MAX_ATTEMPTS {
                        return Err(place(text));
                    }
                    1 << (attempts - 1)
                }
                Err(Failure::Busy(seconds)) => {
                    let wait = seconds.clamp(1, MAX_WAIT);
                    waited += wait;
                    if waited > MAX_WAITS {
                        return Err(place("the service has no time for this program".to_owned()));
                    }
                    wait
                }
            };
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    }

    /// Asks once. A connection from before that the service closed meanwhile is
    /// no failure: another one is taken.
    async fn get_once(&self, path: &str, max_len: usize) -> Result<Option<Vec<u8>>, Failure> {
        loop {
            let kept = self.idle.lock().map_or(None, |mut idle| idle.pop());
            let is_new = kept.is_none();
            let mut connection = match kept {
                Some(connection) => connection,
                None => self.caller.open(&self.address).await.map_err(Failure::Connection)?,
            };
            let request = Request::get(format!("{}{path}", self.address.path()))
                .header(HOST, self.address.authority())
                .body(Empty::new())
                .map_err(|error| Failure::Final(error.to_string()))?;
            let sent = match connection.ready().await {
                Ok(()) => connection.send_request(request).await,
                Err(error) => Err(error),
            };
            let answer = match sent {
                Ok(answer) => answer,
                Err(_) if !is_new => continue,
                Err(error) => return Err(Failure::Connection(error.to_string())),
            };
            let status = answer.status();
            let wait = answer.headers().get(RETRY_AFTER).and_then(|wait| wait.to_str().ok());
            let wait = wait.and_then(|wait| wait.parse().ok()).unwrap_or(1);
            if status != StatusCode::OK {
                let rest = Limited::new(answer.into_body(), MAX_REST_LEN).collect().await;
                if let (Ok(_), Ok(mut idle)) = (rest, self.idle.lock()) {
                    idle.push(connection);
                }
                return match status {
                    StatusCode::NOT_FOUND => Ok(None),
                    StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                        Err(Failure::Busy(wait))
                    }
                    _ => Err(Failure::Final(format!("the service answers {status}"))),
                };
            }
            let body = Limited::new(answer.into_body(), max_len).collect().await;
            let body = body.map_err(|error| {
                if error.is::<http_body_util::LengthLimitError>() {
                    Failure::Final("the answer is too long".to_owned())
                } else {
                    Failure::Connection(error.to_string())
                }
            })?;
            if let Ok(mut idle) = self.idle.lock() {
                idle.push(connection);
            }
            return Ok(Some(body.to_bytes().into()));
        }
    }
}
