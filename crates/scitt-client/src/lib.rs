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
//! use scitt_client::{Client, Settings};
//!
//! let key = PublicKey::from_pem(&std::fs::read_to_string("service.pem")?)?;
//! let log = TrustedLog::with_key(key);
//! let client = Client::new("https://log.example", &Settings::default())?;
//! let registered = client.register(std::fs::read("statement")?, &log, &Options::default())?;
//! std::fs::write("receipt", registered.receipt())?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Post-quantum by default
//!
//! What is weaker has to be named in the [`Settings`].
//!
//! - **TLS** needs a key exchange with ML-KEM
//!   ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)). It protects what
//!   somebody records today against being read later with a quantum computer.
//!   The certificate, and so the proof of who the server is, stays classical.
//! - **The receipt** has to be signed with ML-DSA
//!   ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), so that nobody
//!   can forge one in the years that the log lives.
//!
//! Many services have neither yet.
//!
//! # What it does on the network
//!
//! - It connects with `https` and TLS 1.3. With `http` it talks to an address
//!   of this machine only.
//! - It follows no redirect, reads no more of an answer than a receipt can
//!   have, and stops at a deadline.
//! - It takes no proxy from the environment and uses none.

mod error;
mod http;

use std::hash::{BuildHasher as _, RandomState};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use error::Error;
use scitt::Category;
use scitt::client::{
    Action, Event, FetchedKeys, Method, Now, Options, Outcome, Registration, Response, ServiceUrl,
    UncheckedReceipt,
};
use scitt::key::{Algorithm, PublicKey};
use scitt::receipt::TrustedLog;
use scitt::statement::CoseStatement;

/// The longest wait for the public keys of a service.
const KEYS_TIMEOUT: Duration = Duration::from_secs(30);

/// The algorithms of a post-quantum receipt, in the order in which they are
/// asked for.
const POST_QUANTUM: [Algorithm; 2] = [Algorithm::MlDsa65, Algorithm::MlDsa87];

/// Whether `key` can sign a post-quantum receipt: true for ML-DSA-65 and
/// ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). An
/// ML-DSA-44 key signs checkpoints only.
#[must_use]
pub fn signs_post_quantum_receipts(key: &PublicKey) -> bool {
    POST_QUANTUM.iter().any(|algorithm| algorithm.key_type() == key.key_type())
}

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

/// How a [`Client`] behaves. The default allows nothing that is weaker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// Who may vouch for the service: those that the system trusts.
    pub roots: Roots,
    /// Whether TLS 1.2, and TLS 1.3 with a key exchange without ML-KEM, are
    /// allowed. Off. **Who records such a connection may read it one day.**
    pub allow_classical_tls: bool,
    /// Whether a receipt with a classical signature is enough. Off.
    pub allow_classical_receipts: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { roots: Roots::Platform, allow_classical_tls: false, allow_classical_receipts: false }
    }
}

/// A connection to one transparency service.
#[derive(Debug)]
pub struct Client {
    service: ServiceUrl,
    http: http::Http,
    allow_classical_receipts: bool,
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
    pub fn new(url: &str, settings: &Settings) -> Result<Self, Error> {
        let service = ServiceUrl::allowing_http(url).map_err(Error::Url)?;
        let text = service.to_string();
        let roots = match text.strip_prefix("http://") {
            None => Some(&settings.roots),
            Some(rest) if is_loopback(rest) => None,
            Some(_) => return Err(Error::PlainHttp),
        };
        Ok(Self {
            service,
            http: http::Http::new(roots, settings.allow_classical_tls)?,
            allow_classical_receipts: settings.allow_classical_receipts,
        })
    }

    /// Registers `statement` and waits for the receipt, at most until
    /// [`Options::deadline`].
    ///
    /// The receipt is given back only if it shows that `log` registered this
    /// very statement. That the issuer signed the statement is not checked:
    /// [`Statement::verify`](scitt::statement::Statement::verify) does it.
    ///
    /// The receipt is a post-quantum one. If the first that comes is classical,
    /// another is asked for under each algorithm of the ML-DSA keys of `log`.
    /// [`Settings::allow_classical_receipts`] takes the first.
    ///
    /// # Errors
    ///
    /// [`Error::NoPostQuantumKey`] before anything is sent, and every other
    /// [`Error`] but those of [`new`](Self::new) and
    /// [`fetch_keys`](Self::fetch_keys). With [`Error::ClassicalReceipt`] the
    /// statement **is** registered.
    pub fn register(
        &self,
        statement: Vec<u8>,
        log: &TrustedLog,
        options: &Options,
    ) -> Result<Registered, Error> {
        let entry = entry(&statement)?;
        self.check_keys(log)?;
        let registration = Registration::new(&self.service, statement, options.clone())
            .map_err(Error::Statement)?;
        self.finish(registration, options, &entry, log)
    }

    /// Fetches the receipt of a statement that the service accepted earlier,
    /// from the location that came with it, and checks it as
    /// [`register`](Self::register) does.
    ///
    /// # Errors
    ///
    /// Those of [`register`](Self::register), [`Error::Unanswered`], and
    /// [`Error::Url`] if the location is not on the host of the service.
    pub fn resume(
        &self,
        statement: &[u8],
        location: &str,
        log: &TrustedLog,
        options: &Options,
    ) -> Result<Registered, Error> {
        let entry = entry(statement)?;
        self.check_keys(log)?;
        let registration =
            Registration::resume(&self.service, location, options.clone()).map_err(Error::Url)?;
        self.finish(registration, options, &entry, log)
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
    /// [`Error::NoPostQuantumKey`] for a classical algorithm that is not
    /// allowed. Those of [`resume`](Self::resume), and [`Error::Url`] with the
    /// category `unsupported` for RSA, which signs no receipts.
    pub fn resume_with_algorithm(
        &self,
        statement: &[u8],
        location: &str,
        algorithm: Algorithm,
        log: &TrustedLog,
        options: &Options,
    ) -> Result<Registered, Error> {
        if !(self.allow_classical_receipts || algorithm.is_post_quantum()) {
            return Err(Error::NoPostQuantumKey);
        }
        self.fetch(&entry(statement)?, location, algorithm, log, options)
    }

    fn fetch(
        &self,
        entry: &[u8],
        location: &str,
        algorithm: Algorithm,
        log: &TrustedLog,
        options: &Options,
    ) -> Result<Registered, Error> {
        let registration = Registration::resume_with_algorithm(
            &self.service,
            location,
            algorithm,
            options.clone(),
        )
        .map_err(Error::Url)?;
        let (receipt, location) = self.run(registration, false)?;
        check(&receipt, location, entry, log)
    }

    /// Refuses a log that can give no post-quantum receipt.
    fn check_keys(&self, log: &TrustedLog) -> Result<(), Error> {
        if self.allow_classical_receipts || log.keys().iter().any(signs_post_quantum_receipts) {
            Ok(())
        } else {
            Err(Error::NoPostQuantumKey)
        }
    }

    fn finish(
        &self,
        registration: Registration,
        options: &Options,
        entry: &[u8],
        log: &TrustedLog,
    ) -> Result<Registered, Error> {
        let start = Instant::now();
        let (receipt, location) = self.run(registration, options.repeatable)?;
        let first = check(&receipt, location.clone(), entry, log);
        // It can be under a key that the caller does not have, or under an
        // algorithm that is not known here. Then it is no failure yet.
        let no_key = matches!(
            &first,
            Err(Error::Receipt { error, .. }) if error.category() == Category::Key
        );
        let other_algorithm = receipt.read().is_ok_and(|read| {
            POST_QUANTUM.iter().all(|algorithm| algorithm.number() != read.algorithm_number())
        });
        if self.allow_classical_receipts || !(no_key || other_algorithm) {
            return first;
        }
        let mut cause = "it did not say where to ask for another".to_owned();
        for algorithm in POST_QUANTUM {
            let of_log = log.keys().iter().any(|key| key.key_type() == algorithm.key_type());
            let (true, Some(location)) = (of_log, &location) else { continue };
            let mut options = options.clone();
            options.deadline = options.deadline.saturating_sub(start.elapsed());
            match self.fetch(entry, location, algorithm, log, &options) {
                Ok(registered) => return Ok(registered),
                // The first receipt says more about the entry than these do.
                Err(Error::Unanswered { cause: reason, .. }) => {
                    cause = format!("the request for one had no answer: {reason}");
                }
                Err(Error::NoPostQuantumTls { cause: reason, .. }) => {
                    cause = Error::NoPostQuantumTls { cause: reason, location: None }.to_string();
                }
                Err(error) => cause = error.to_string(),
            }
        }
        first.and_then(|registered| Err(Error::ClassicalReceipt { registered, cause }))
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
        let mut sent = false;
        // Whether an answer of this run shows that the service has the entry.
        let mut accepted = false;
        let mut refused = false;
        let mut action = registration.handle(Event::Start, now());
        loop {
            action = match action {
                Action::Send(request) => match self.http.send(&request) {
                    Ok(answer) => {
                        cause = None;
                        sent = true;
                        accepted |= answer.status < 400;
                        let response = Response::new(answer.status, &answer.body)
                            .location(answer.location.as_deref())
                            .retry_after(answer.retry_after.as_deref())
                            .content_type(answer.content_type.as_deref());
                        registration.handle(Event::Response(response), now())
                    }
                    Err(failure) => {
                        // To try again would not change the TLS of the service.
                        // But once a request got through, there may be an
                        // entry, and only the registration knows what to say.
                        refused = failure.no_post_quantum_tls && !sent;
                        let posted = request.method == Method::Post;
                        if posted && (refused || !(failure.maybe_sent || repeatable)) {
                            return Err(failure.into_error());
                        }
                        sent |= failure.maybe_sent;
                        cause = Some(failure.cause);
                        let mut now = now();
                        if refused {
                            // The time is over, so that it ends here.
                            now.elapsed = Duration::MAX;
                        }
                        registration.handle(Event::Error, now)
                    }
                },
                Action::Wait(time) => {
                    std::thread::sleep(time);
                    registration.handle(Event::Timer, now())
                }
                Action::End(Outcome::Registered { receipt, location }) => {
                    return Ok((receipt, location));
                }
                // Only a run that began with a location gets here.
                Action::End(Outcome::Pending { location, last_problem }) if !accepted => {
                    let cause = cause
                        .or_else(|| last_problem.map(|problem| problem.to_string()))
                        .unwrap_or_else(|| "there was no time to ask".to_owned());
                    return Err(if refused {
                        Error::NoPostQuantumTls { cause, location: Some(location) }
                    } else {
                        Error::Unanswered { location, cause }
                    });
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
        let answer = self.http.send(&request).map_err(|failure| match failure.into_error() {
            Error::NoConnection { cause } => Error::NoAnswer { cause },
            error => error,
        })?;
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
    algorithm: Algorithm,
}

impl Registered {
    /// The receipt, to be stored.
    #[must_use]
    pub fn receipt(&self) -> &[u8] {
        &self.receipt
    }

    /// The algorithm of the receipt's signature.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Where a fresh receipt can be fetched later, if the service said it.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }
}

/// Checks that `log` registered `entry`.
fn check(
    receipt: &UncheckedReceipt,
    location: Option<String>,
    entry: &[u8],
    log: &TrustedLog,
) -> Result<Registered, Error> {
    let algorithm =
        receipt.read().and_then(|read| read.verify(entry, log).map(|found| found.algorithm()));
    match algorithm {
        Ok(algorithm) => {
            Ok(Registered { receipt: receipt.as_bytes().to_vec(), location, algorithm })
        }
        Err(error) => Err(Error::Receipt { error, location }),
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
