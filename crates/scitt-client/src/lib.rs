// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! HTTP for the client of the crate [`scitt`]: registers a statement with a
//! transparency service and gives back its receipt, which is checked.
//!
//! **Experimental.** The interface can still change, and nobody independent
//! has reviewed it.
//!
//! The rules of a registration, such as when to try again, are those of
//! [`scitt::client`]. This crate sends the requests, one after the other, and
//! waits in the calling thread. The command `scitt-client` is built on it.
//!
//! ```no_run
//! use scitt::client::Options;
//! use scitt::key::PublicKey;
//! use scitt::receipt::TrustedLog;
//! use scitt_client::{Client, Roots};
//!
//! let key = PublicKey::from_pem(&std::fs::read_to_string("service.pem")?)?;
//! let log = TrustedLog::with_key(key);
//! let client = Client::new("https://log.example", &Roots::Platform)?;
//! let registered = client.register(std::fs::read("statement")?, &log, Options::default())?;
//! std::fs::write("receipt", registered.receipt())?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What it does on the network
//!
//! - It connects with `https`, TLS 1.2 or 1.3, and offers the key exchange
//!   X25519MLKEM768 first, which is meant to resist quantum computers. With
//!   `http` it talks to an address of this machine only.
//! - It follows no redirect, reads no more of an answer than a receipt can
//!   have, and stops at a deadline.
//! - It takes no proxy from the environment and uses none.

mod error;
mod http;

use std::hash::{BuildHasher as _, RandomState};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use error::Error;
use scitt::client::{
    Action, Event, FetchedKeys, Method, Now, Options, Outcome, Registration, Response, ServiceUrl,
    UncheckedReceipt,
};
use scitt::key::Algorithm;
use scitt::receipt::TrustedLog;
use scitt::statement::CoseStatement;

/// The longest wait for the public keys of a service.
const KEYS_TIMEOUT: Duration = Duration::from_secs(30);

/// Which certificate authorities may vouch for the service.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Roots {
    /// Those that the operating system trusts. The variables `SSL_CERT_FILE`
    /// and `SSL_CERT_DIR` name others.
    Platform,
    /// Only the certificates in this PEM text.
    Pem(String),
}

/// A connection to one transparency service.
#[derive(Debug)]
pub struct Client {
    service: ServiceUrl,
    http: http::Http,
}

impl Client {
    /// A client of the service at `url`. Nothing is sent.
    ///
    /// The URL is `https`. `http` is taken for a loopback address in numbers,
    /// for example `http://127.0.0.1:8080`, and for nothing else: a name such
    /// as `localhost` can lead to another machine.
    ///
    /// # Errors
    ///
    /// [`Error::Url`], [`Error::PlainHttp`] or [`Error::Roots`].
    pub fn new(url: &str, roots: &Roots) -> Result<Self, Error> {
        let service = ServiceUrl::allowing_http(url).map_err(Error::Url)?;
        let text = service.to_string();
        let roots = match text.strip_prefix("http://") {
            None => Some(roots),
            Some(rest) if is_loopback(rest) => None,
            Some(_) => return Err(Error::PlainHttp),
        };
        Ok(Self { service, http: http::Http::new(roots)? })
    }

    /// Registers `statement` and waits for the receipt, at most until
    /// [`Options::deadline`].
    ///
    /// The receipt is given back only if it shows that `log` registered this
    /// very statement. That the issuer signed the statement is not checked:
    /// [`Statement::verify`](scitt::statement::Statement::verify) does it.
    ///
    /// # Errors
    ///
    /// Every [`Error`] but those of [`new`](Self::new) and
    /// [`fetch_keys`](Self::fetch_keys).
    pub fn register(
        &self,
        statement: Vec<u8>,
        log: &TrustedLog,
        options: Options,
    ) -> Result<Registered, Error> {
        let entry = entry(&statement)?;
        let repeatable = options.repeatable;
        let registration =
            Registration::new(&self.service, statement, options).map_err(Error::Statement)?;
        self.finish(registration, repeatable, &entry, log)
    }

    /// Fetches the receipt of a statement that the service accepted earlier,
    /// from the location that came with it, and checks it as
    /// [`register`](Self::register) does.
    ///
    /// # Errors
    ///
    /// Those of [`register`](Self::register), and [`Error::Url`] if the
    /// location is not on the host of the service.
    pub fn resume(
        &self,
        statement: &[u8],
        location: &str,
        log: &TrustedLog,
        options: Options,
    ) -> Result<Registered, Error> {
        let entry = entry(statement)?;
        let registration =
            Registration::resume(&self.service, location, options).map_err(Error::Url)?;
        self.finish(registration, false, &entry, log)
    }

    /// [`resume`](Self::resume), for a receipt under one algorithm. It is for
    /// a service with several keys, and `log` needs the one for this algorithm.
    ///
    /// A service without such a receipt ends it with
    /// [`Outcome::NotAvailable`], which **says nothing about whether the
    /// statement is registered**: [`resume`](Self::resume) finds that out.
    ///
    /// # Errors
    ///
    /// Those of [`resume`](Self::resume), and [`Error::Url`] with the category
    /// `unsupported` for RSA, which signs no receipts.
    pub fn resume_with_algorithm(
        &self,
        statement: &[u8],
        location: &str,
        algorithm: Algorithm,
        log: &TrustedLog,
        options: Options,
    ) -> Result<Registered, Error> {
        let entry = entry(statement)?;
        let registration =
            Registration::resume_with_algorithm(&self.service, location, algorithm, options)
                .map_err(Error::Url)?;
        self.finish(registration, false, &entry, log)
    }

    fn finish(
        &self,
        registration: Registration,
        repeatable: bool,
        entry: &[u8],
        log: &TrustedLog,
    ) -> Result<Registered, Error> {
        let (receipt, location) = self.run(registration, repeatable)?;
        let checked = receipt.read().and_then(|read| read.verify(entry, log).map(|_| ()));
        match checked {
            Ok(()) => Ok(Registered { receipt: receipt.as_bytes().to_vec(), location }),
            Err(error) => Err(Error::Receipt { error, location }),
        }
    }

    /// Does what `registration` says until it ends.
    fn run(
        &self,
        mut registration: Registration,
        repeatable: bool,
    ) -> Result<(UncheckedReceipt, Option<String>), Error> {
        let start = Instant::now();
        let now = || Now {
            elapsed: start.elapsed(),
            unix_time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
            random: random_byte(),
        };
        let mut cause = None;
        let mut action = registration.handle(Event::Start, now());
        loop {
            action = match action {
                Action::Send(request) => match self.http.send(&request) {
                    Ok(answer) => {
                        cause = None;
                        let response = Response::new(answer.status, &answer.body)
                            .location(answer.location.as_deref())
                            .retry_after(answer.retry_after.as_deref())
                            .content_type(answer.content_type.as_deref());
                        registration.handle(Event::Response(response), now())
                    }
                    Err(failure) => {
                        let posted = request.method == Method::Post;
                        if posted && !failure.maybe_sent && !repeatable {
                            return Err(Error::NoConnection { cause: failure.cause });
                        }
                        cause = Some(failure.cause);
                        registration.handle(Event::Error, now())
                    }
                },
                Action::Wait(time) => {
                    std::thread::sleep(time);
                    registration.handle(Event::Timer, now())
                }
                Action::End(Outcome::Registered { receipt, location }) => {
                    return Ok((receipt, location));
                }
                Action::End(outcome) => return Err(Error::Ended { outcome, cause }),
            };
        }
    }

    /// Fetches the public keys of the service, once. **They are not checked:**
    /// see [`FetchedKeys`].
    ///
    /// # Errors
    ///
    /// [`Error::NoAnswer`], [`Error::KeysStatus`] or [`Error::Keys`].
    pub fn fetch_keys(&self) -> Result<FetchedKeys, Error> {
        let mut request = self.service.keys_request();
        request.time_left = Some(KEYS_TIMEOUT);
        let answer =
            self.http.send(&request).map_err(|failure| Error::NoAnswer { cause: failure.cause })?;
        if answer.status != 200 {
            return Err(Error::KeysStatus(answer.status));
        }
        FetchedKeys::read(&answer.body).map_err(Error::Keys)
    }
}

/// A registration that ended well: its receipt is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    receipt: Vec<u8>,
    location: Option<String>,
}

impl Registered {
    /// The receipt, to be stored.
    #[must_use]
    pub fn receipt(&self) -> &[u8] {
        &self.receipt
    }

    /// Where a fresh receipt can be fetched later, if the service said it.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }
}

fn entry(statement: &[u8]) -> Result<[u8; 32], Error> {
    let statement = CoseStatement::read(statement)
        .map_err(|error| Error::Statement(scitt::client::StatementError::Invalid(error)))?;
    Ok(statement.entry())
}

/// True if the text after `http://` starts with a loopback address.
fn is_loopback(rest: &str) -> bool {
    let authority = rest.split('/').next().unwrap_or_default();
    if let Some((host, _)) = authority.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        return host.parse().is_ok_and(|address: Ipv6Addr| address.is_loopback());
    }
    let host = authority.split(':').next().unwrap_or_default();
    host.parse().is_ok_and(|address: Ipv4Addr| address.is_loopback())
}

/// A byte that differs from client to client, so that they do not all come
/// back at once. It protects nothing.
fn random_byte() -> u8 {
    RandomState::new().hash_one(0).to_le_bytes()[0]
}
