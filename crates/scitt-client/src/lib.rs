// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! HTTP for the client of the crate [`scitt`]: registers a statement with a
//! transparency service and gives back its receipt, which is checked.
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
//! - It connects with `https` and TLS 1.3. `http` has to be allowed with
//!   [`Settings::allow_http`], and then leads to this machine only.
//! - It follows no redirect, reads no more of an answer than a receipt or a
//!   `keys` statement can have, and stops at a deadline.
//! - It takes no proxy from the environment and uses none.

mod error;
mod http;
mod pem;

use std::fmt::{self, Write as _};
use std::hash::{BuildHasher as _, RandomState};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use error::Error;
use scitt::Category;
use scitt::checkpoint;
use scitt::client::{
    Action, Event, FetchedKeys, Method, Now, Options, Outcome, Registration, Request, Response,
    ServiceUrl, UncheckedReceipt,
};
use scitt::key::{Algorithm, PublicKey};
use scitt::receipt::{self, TrustedLog};
use scitt::statement::{self, CoseStatement, Statement};

/// The longest `keys` statement that is read, in bytes. Every other statement
/// has the limit [`scitt::statement::MAX_LEN`].
pub const MAX_KEYS_STATEMENT_LEN: usize = 4_194_304;

/// The longest proof file that is read, in bytes: the limit of
/// [`scitt::log_proof`].
pub const MAX_LOG_PROOF_LEN: usize = 262_144;

/// What a service answers to [`Client::fetch_log_proof`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchedProof {
    /// A file, not checked.
    Found(Vec<u8>),
    /// The service says that the entry is there, and that too few witnesses have
    /// signed a checkpoint with it yet (status 204).
    NotYet {
        /// When to ask again, if the service says it in seconds.
        retry_after: Option<Duration>,
    },
    /// The service has none (status 404): there is no such entry, or it is
    /// another kind of service.
    None,
}

/// The longest answer with 256 statements that is read, in bytes.
const MAX_STATEMENTS_LEN: usize = 256 * (statement::MAX_LEN + 32);

const COSE: &[(&str, &str)] = &[("Accept", "application/cose")];
const ANY: &[(&str, &str)] = &[("Accept", "*/*")];

/// The longest wait for the answer to a request outside a registration.
const KEYS_TIMEOUT: Duration = Duration::from_secs(30);

/// The algorithms of a post-quantum receipt, in the order in which they are
/// asked for.
const POST_QUANTUM: [Algorithm; 2] = [Algorithm::MlDsa65, Algorithm::MlDsa87];

/// The algorithms of a classical receipt, in the same order.
const CLASSICAL: [Algorithm; 3] = [Algorithm::Es256, Algorithm::Es384, Algorithm::Ed25519];

/// Whether `key` can sign a post-quantum receipt: true for ML-DSA-65 and
/// ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). An
/// ML-DSA-44 key signs checkpoints only.
#[must_use]
pub fn signs_post_quantum_receipts(key: &PublicKey) -> bool {
    POST_QUANTUM.iter().any(|algorithm| algorithm.key_type() == key.key_type())
}

/// Which certificate authorities may vouch for the service.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Roots {
    /// Those that the operating system trusts. The variables `SSL_CERT_FILE`
    /// and `SSL_CERT_DIR` name others.
    Platform,
    /// Only the certificates in this PEM text.
    Pem(String),
}

impl fmt::Debug for Roots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Platform => "Platform",
            Self::Pem(_) => "Pem(..)",
        })
    }
}

/// Something public that a service can have. The first is in RFC 10103, and the
/// others are what a scitt-server has besides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Resource<'a> {
    /// A fresh receipt for the entry with this name, the last part of its
    /// location.
    Receipt(&'a str),
    /// The statement of the entry with this name, in the form that is
    /// registered.
    Statement(&'a str),
    /// The newest checkpoint of the log that enough witnesses have signed, if its
    /// policy names some.
    Checkpoint,
    /// The newest checkpoint of all. A service without witnesses need not have it.
    NewestCheckpoint,
    /// The checkpoint of this size, if the log had one.
    CheckpointOf(u64),
    /// 256 statements with their times, from the index 256 times this number.
    Statements(u64),
}

/// How a [`Client`] behaves. The default allows nothing that is weaker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::struct_excessive_bools, reason = "each is an option of its own")]
pub struct Settings {
    /// Who may vouch for the service: those that the system trusts.
    pub roots: Roots,
    /// Whether TLS 1.2, and TLS 1.3 with a key exchange without ML-KEM, are
    /// allowed. Off. **Who records such a connection may read it one day.**
    pub allow_classical_tls: bool,
    /// Whether the certificate of the service, and all who vouch for it, have to sign
    /// with ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). Off,
    /// because as far as we know no public authority issues such certificates: it
    /// goes with [`Roots::Pem`]. **While it is off, somebody who can break classical
    /// signatures can take the place of the service**, also where the service has
    /// a certificate with ML-DSA. With it an `http` URL is refused.
    pub require_post_quantum_certificate: bool,
    /// Whether an `http` URL is taken for a service on this machine: one with a
    /// loopback address, or with the name `localhost` if every address of it is
    /// a loopback one. Off. **Nothing is encrypted then, and nobody vouches for
    /// the service**: while it is down, any local program can take its port and
    /// answer in its place.
    pub allow_http: bool,
    /// Whether a receipt with a classical signature is enough. Off.
    pub allow_classical_receipts: bool,
    /// The keys of the service that are withdrawn: stolen, or in doubt. **A
    /// receipt under one of them proves nothing by itself**, whatever time it
    /// has in it, so another is asked for. That is so whether the [`TrustedLog`]
    /// has the key or not. Empty.
    pub withdrawn_keys: Vec<PublicKey>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            roots: Roots::Platform,
            allow_classical_tls: false,
            require_post_quantum_certificate: false,
            allow_http: false,
            allow_classical_receipts: false,
            withdrawn_keys: Vec::new(),
        }
    }
}

/// A connection to one transparency service.
#[derive(Debug)]
pub struct Client {
    service: ServiceUrl,
    http: http::Http,
    allow_classical_receipts: bool,
    /// Chosen by the `kid` of a receipt, to say under which it is.
    withdrawn: TrustedLog,
}

impl Client {
    /// A client of the service at `url`. Nothing is sent.
    ///
    /// The URL is `https`. [`Settings::allow_http`] says when `http` is taken.
    ///
    /// # Errors
    ///
    /// [`Error::Url`], [`Error::PlainHttp`] or [`Error::Roots`].
    pub fn new(url: &str, settings: &Settings) -> Result<Self, Error> {
        let service = ServiceUrl::allowing_http(url).map_err(Error::Url)?;
        let text = service.to_string();
        let plain = settings.allow_http && !settings.require_post_quantum_certificate;
        let is_https = match text.strip_prefix("http://") {
            None => true,
            Some(rest) if plain && is_this_machine(rest) => false,
            Some(_) => return Err(Error::PlainHttp),
        };
        Ok(Self {
            service,
            http: http::Http::new(is_https, settings)?,
            allow_classical_receipts: settings.allow_classical_receipts,
            withdrawn: TrustedLog::with_keys(settings.withdrawn_keys.clone()),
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
    /// [`Settings::allow_classical_receipts`] takes the first. Another is asked
    /// for, too, if the first is under one of [`Settings::withdrawn_keys`].
    ///
    /// # Errors
    ///
    /// [`Error::NoPostQuantumKey`] and [`Error::OnlyWithdrawnKeys`] before
    /// anything is sent, and every other [`Error`] but those of
    /// [`new`](Self::new), [`fetch_keys`](Self::fetch_keys) and
    /// [`fetch_keys_statement`](Self::fetch_keys_statement). With
    /// [`Error::ClassicalReceipt`] the statement **is** registered.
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
    /// allowed, and [`Error::OnlyWithdrawnKeys`] if every key of `log` for this
    /// algorithm is withdrawn. Those of [`resume`](Self::resume), and
    /// [`Error::Url`] with the category `unsupported` for RSA, which signs no
    /// receipts.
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
        let of_algorithm = |key: &PublicKey| key.key_type() == algorithm.key_type();
        self.check_withdrawn(log, of_algorithm)?;
        let entry = entry(statement)?;
        let start = Instant::now();
        let first = self.fetch(&entry, location, algorithm, log, options);
        if !matches!(first, Err(Error::WithdrawnKey { .. })) {
            return first;
        }
        self.another(first, Some(location), &[algorithm], (start, options), &entry, log)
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
        self.check(&receipt, location, entry, log)
    }

    /// Refuses a log that can give no receipt that is good enough.
    fn check_keys(&self, log: &TrustedLog) -> Result<(), Error> {
        let good_enough =
            |key: &PublicKey| self.allow_classical_receipts || signs_post_quantum_receipts(key);
        if !log.keys().iter().any(good_enough) && !self.allow_classical_receipts {
            return Err(Error::NoPostQuantumKey);
        }
        self.check_withdrawn(log, good_enough)
    }

    /// Refuses a log if it has keys that are `fit`, and all are withdrawn.
    fn check_withdrawn(
        &self,
        log: &TrustedLog,
        fit: impl Fn(&PublicKey) -> bool,
    ) -> Result<(), Error> {
        let mut fit = log.keys().iter().filter(|key| fit(key)).peekable();
        if fit.peek().is_some() && fit.all(|key| self.is_withdrawn(key)) {
            return Err(Error::OnlyWithdrawnKeys);
        }
        Ok(())
    }

    fn is_withdrawn(&self, key: &PublicKey) -> bool {
        self.withdrawn.keys().contains(key)
    }

    /// Checks that `log` registered `entry`, and not under a withdrawn key.
    fn check(
        &self,
        receipt: &UncheckedReceipt,
        location: Option<String>,
        entry: &[u8],
        log: &TrustedLog,
    ) -> Result<Registered, Error> {
        let read = match receipt.read() {
            Ok(read) => read,
            Err(error) => return Err(Error::Receipt { error, location }),
        };
        let found = match read.verify(entry, log) {
            Ok(found) if !self.is_withdrawn(found.key()) => {
                let (receipt, algorithm) = (receipt.as_bytes().to_vec(), found.algorithm());
                return Ok(Registered { receipt, location, algorithm });
            }
            // It names another log, whatever key it is under.
            Err(error) if error.category() == Category::Issuer => Err(error),
            // The caller need not have the key to hear that it is withdrawn.
            Err(error) => read.verify(entry, &self.withdrawn).map_err(|_| error),
            found => found,
        };
        match found {
            Ok(found) => {
                let cause = "no other receipt was asked for".to_owned();
                Err(Error::WithdrawnKey { key: found.key().thumbprint(), location, cause })
            }
            Err(error) => Err(Error::Receipt { error, location }),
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
        let first = self.check(&receipt, location.clone(), entry, log);
        // It can be under a key that the caller does not have, or under an
        // algorithm that is not known here. Then it is no failure yet.
        let no_key = matches!(
            &first,
            Err(Error::Receipt { error, .. }) if error.category() == Category::Key
        );
        let other_algorithm = receipt.read().is_ok_and(|read| {
            POST_QUANTUM.iter().all(|algorithm| algorithm.number() != read.algorithm_number())
        });
        let too_weak = !self.allow_classical_receipts && (no_key || other_algorithm);
        if !(too_weak || matches!(first, Err(Error::WithdrawnKey { .. }))) {
            return first;
        }
        let classical: &[Algorithm] = if self.allow_classical_receipts { &CLASSICAL } else { &[] };
        let algorithms = [&POST_QUANTUM[..], classical].concat();
        self.another(first, location.as_deref(), &algorithms, (start, options), entry, log)
    }

    /// Asks for a receipt under each of `algorithms` for which `log` has a key
    /// that is not withdrawn, because `first` is not good enough. The time runs
    /// since `start`.
    fn another(
        &self,
        mut first: Result<Registered, Error>,
        location: Option<&str>,
        algorithms: &[Algorithm],
        (start, options): (Instant, &Options),
        entry: &[u8],
        log: &TrustedLog,
    ) -> Result<Registered, Error> {
        let mut cause = "it did not say where to ask for another".to_owned();
        for &algorithm in algorithms {
            let mut keys = log.keys().iter().filter(|key| key.key_type() == algorithm.key_type());
            let has_key = keys.any(|key| !self.is_withdrawn(key));
            let (true, Some(location)) = (has_key, location) else { continue };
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
                Err(Error::NoPostQuantumCertificate { cause: reason, .. }) => {
                    let error = Error::NoPostQuantumCertificate { cause: reason, location: None };
                    cause = error.to_string();
                }
                Err(error @ Error::WithdrawnKey { .. }) => {
                    cause = String::from("the other one is under a withdrawn key, too");
                    // A receipt that nothing was known about says less.
                    if matches!(first, Err(Error::Receipt { .. })) {
                        first = Err(error);
                    }
                }
                Err(error) => cause = error.to_string(),
            }
        }
        match first {
            Ok(registered) => Err(Error::ClassicalReceipt { registered, cause }),
            Err(Error::WithdrawnKey { key, location, .. }) => {
                Err(Error::WithdrawnKey { key, location, cause })
            }
            Err(error) => Err(error),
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
        let mut sent = false;
        // Whether an answer of this run shows that the service has the entry.
        let mut accepted = false;
        // The TLS of the service is not what the settings demand.
        let mut refused = None;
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
                        let is_refused = failure.is_refusal() && !sent;
                        let posted = request.method == Method::Post;
                        if posted && (is_refused || !(failure.maybe_sent || repeatable)) {
                            return Err(failure.into_error());
                        }
                        sent |= failure.maybe_sent;
                        let mut now = now();
                        if is_refused {
                            refused = Some(failure);
                            // The time is over, so that it ends here.
                            now.elapsed = Duration::MAX;
                        } else {
                            cause = Some(failure.cause);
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
                    if let Some(failure) = refused {
                        return Err(failure.into_refusal(Some(location)));
                    }
                    let cause = cause
                        .or_else(|| last_problem.map(|problem| problem.to_string()))
                        .unwrap_or_else(|| "there was no time to ask".to_owned());
                    return Err(Error::Unanswered { location, cause });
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
        let answer = self.get_once(self.service.keys_request())?;
        if answer.status != 200 {
            return Err(Error::KeysStatus(answer.status));
        }
        FetchedKeys::read(&answer.body).map_err(Error::Keys)
    }

    /// Fetches the signed statement in which the operator of a scitt-server says
    /// which keys sign receipts, and which are retired or withdrawn, once. It
    /// comes byte for byte as the service sent it. `None` is a service that
    /// gives none: the status is 404, or another 4xx but for 408 and 429, or it
    /// is 200 and the content type is not `application/cose`.
    ///
    /// **Nothing but its form as a statement is checked**: not who signed it, not
    /// what it says, and not whether there is a newer one.
    ///
    /// # Errors
    ///
    /// [`Error::NoAnswer`], [`Error::KeysStatementStatus`], or
    /// [`Error::KeysStatement`] if the answer is no statement or has over
    /// [`MAX_KEYS_STATEMENT_LEN`] bytes.
    pub fn fetch_keys_statement(&self) -> Result<Option<Vec<u8>>, Error> {
        self.fetch_own_statement("keys", Error::KeysStatementStatus, Error::KeysStatement)
    }

    /// Fetches the signed statement with the policy of a scitt-server, as
    /// [`fetch_keys_statement`](Self::fetch_keys_statement) does it for its
    /// keys. **Nothing but its form as a statement is checked.**
    ///
    /// # Errors
    ///
    /// [`Error::NoAnswer`], [`Error::PolicyStatementStatus`], or
    /// [`Error::PolicyStatement`] if the answer is no statement or has over
    /// [`MAX_KEYS_STATEMENT_LEN`] bytes.
    pub fn fetch_policy_statement(&self) -> Result<Option<Vec<u8>>, Error> {
        self.fetch_own_statement("policy", Error::PolicyStatementStatus, Error::PolicyStatement)
    }

    fn fetch_own_statement(
        &self,
        name: &str,
        no_answer: fn(u16) -> Error,
        malformed: fn(scitt::Error) -> Error,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut request = self.service.keys_request();
        request.url = format!("{}/{name}", self.service);
        request.headers = COSE;
        request.max_answer_len = MAX_KEYS_STATEMENT_LEN + 1;
        let answer = self.get_once(request)?;
        match answer.status {
            200 if answer.content_type.as_deref().is_some_and(is_cose) => {}
            status @ (408 | 429) => return Err(no_answer(status)),
            // With 200, another service has something else at this path.
            200 | 400..=499 => return Ok(None),
            status => return Err(no_answer(status)),
        }
        Statement::read_within(&answer.body, MAX_KEYS_STATEMENT_LEN).map_err(malformed)?;
        Ok(Some(answer.body))
    }

    /// Fetches something public, once. **Nothing of it is checked.** `None` if the
    /// service does not have it: the status is 404, or another 4xx but for 408 and
    /// 429.
    ///
    /// # Errors
    ///
    /// [`Error::EntryId`] before anything is sent, [`Error::NoAnswer`],
    /// [`Error::NoPostQuantumTls`], [`Error::Status`] or [`Error::TooLong`].
    pub fn get(&self, resource: Resource<'_>) -> Result<Option<Vec<u8>>, Error> {
        let (path, accept, max_len): (String, &'static [_], _) = match resource {
            Resource::Receipt(id) => (format!("entries/{}", entry_id(id)?), COSE, receipt::MAX_LEN),
            Resource::Statement(id) => {
                (format!("entries/{}/statement", entry_id(id)?), COSE, statement::MAX_LEN)
            }
            Resource::Checkpoint => ("tlog/1/checkpoint".to_owned(), ANY, checkpoint::MAX_LEN),
            Resource::NewestCheckpoint => {
                ("tlog/1/checkpoint/newest".to_owned(), ANY, checkpoint::MAX_LEN)
            }
            Resource::CheckpointOf(size) => {
                (format!("tlog/1/checkpoint/{size}"), ANY, checkpoint::MAX_LEN)
            }
            Resource::Statements(number) => {
                (format!("tlog/1/statements/{number}"), ANY, MAX_STATEMENTS_LEN)
            }
        };
        let mut request = self.service.keys_request();
        request.url = format!("{}/{path}", self.service);
        request.headers = accept;
        request.max_answer_len = max_len + 1;
        let answer = self.get_once(request)?;
        match answer.status {
            200 if answer.body.len() > max_len => Err(Error::TooLong),
            200 => Ok(Some(answer.body)),
            status @ (408 | 429) => Err(Error::Status(status)),
            400..=499 => Ok(None),
            status => Err(Error::Status(status)),
        }
    }

    /// Fetches the [proof file](scitt::log_proof) of the entry with this hash
    /// from a scitt-server, once.
    ///
    /// **Nothing is checked**, not even the form:
    /// [`LogProof::read`](scitt::log_proof::LogProof::read) and
    /// [`LogProof::verify`](scitt::log_proof::LogProof::verify) do it. A file
    /// with more than [`MAX_LOG_PROOF_LEN`] bytes comes cut, one byte longer
    /// than that.
    ///
    /// # Errors
    ///
    /// [`Error::NoAnswer`] and [`Error::LogProofStatus`].
    pub fn fetch_log_proof(&self, entry: &[u8; 32]) -> Result<FetchedProof, Error> {
        let id = entry.iter().fold(String::with_capacity(64), |mut id, byte| {
            let _ = write!(id, "{byte:02x}");
            id
        });
        let mut request = self.service.keys_request();
        request.url = format!("{}/entries/{id}/tlog-proof", self.service);
        request.headers = &[("Accept", "text/plain")];
        request.max_answer_len = MAX_LOG_PROOF_LEN + 1;
        let answer = self.get_once(request)?;
        match answer.status {
            200 => Ok(FetchedProof::Found(answer.body)),
            204 => {
                let seconds = answer.retry_after.and_then(|seconds| seconds.trim().parse().ok());
                Ok(FetchedProof::NotYet { retry_after: seconds.map(Duration::from_secs) })
            }
            404 => Ok(FetchedProof::None),
            status => Err(Error::LogProofStatus(status)),
        }
    }

    /// Sends a request that is outside a registration.
    fn get_once(&self, mut request: Request<'_>) -> Result<http::Answer, Error> {
        request.time_left = Some(KEYS_TIMEOUT);
        self.http.send(&request).map_err(|failure| match failure.into_error() {
            Error::NoConnection { cause } => Error::NoAnswer { cause },
            error => error,
        })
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

/// The name of an entry, if it is one part of a path without anything to encode.
fn entry_id(id: &str) -> Result<&str, Error> {
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte);
    let good = (1..=256).contains(&id.len()) && id.bytes().all(safe) && id != "." && id != "..";
    if good { Ok(id) } else { Err(Error::EntryId) }
}

fn entry(statement: &[u8]) -> Result<[u8; 32], Error> {
    let statement = CoseStatement::read(statement)
        .map_err(|error| Error::Statement(scitt::client::StatementError::Invalid(error)))?;
    Ok(statement.entry())
}

/// True for `application/cose`, with or without parameters.
fn is_cose(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or_default();
    media_type.trim().eq_ignore_ascii_case("application/cose")
}

/// True if the text after `http://` starts with a loopback address, or with
/// `localhost`, whose addresses are looked at before the connection.
fn is_this_machine(rest: &str) -> bool {
    let authority = rest.split('/').next().unwrap_or_default();
    let bracketed = authority.strip_prefix('[').and_then(|rest| rest.split_once(']'));
    let host = match bracketed {
        Some((host, _)) => host,
        None => authority.split(':').next().unwrap_or_default(),
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse().is_ok_and(|address: IpAddr| address.to_canonical().is_loopback())
}

/// A byte that differs from client to client, so that they do not all come
/// back at once. It protects nothing.
fn random_byte() -> u8 {
    RandomState::new().hash_one(0).to_le_bytes()[0]
}
