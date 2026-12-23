// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A client of the
//! [SCITT Reference APIs](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11)
//! that does no input or output.
//!
//! A [`Registration`] says what to do next: send a request, wait, or stop. The
//! caller does it, with its own HTTP library, blocking or not, and says what
//! happened. So the same rules for retries, polling and `Location` serve every
//! program.
//!
//! ```
//! use std::time::{Duration, SystemTime, UNIX_EPOCH};
//! use scitt::client::{Action, Event, Now, Options, Outcome, Registration, Request, Response, ServiceUrl};
//!
//! /// Runs a registration. `send` makes one HTTP request and returns the
//! /// status, a function for the headers, and the body. It gives up after
//! /// `request.time_left`, reads at most `request.max_answer_len` bytes of the
//! /// body, and follows no redirect.
//! fn run<H: Fn(&str) -> Option<String>>(
//!     mut registration: Registration,
//!     mut send: impl FnMut(&Request<'_>) -> std::io::Result<(u16, H, Vec<u8>)>,
//! ) -> Outcome {
//!     let start = SystemTime::now();
//!     let now = || Now {
//!         elapsed: start.elapsed().unwrap_or_default(),
//!         unix_time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
//!         random: 0x80, // A random byte in a real program.
//!     };
//!     let mut action = registration.handle(Event::Start, now());
//!     loop {
//!         action = match action {
//!             Action::Send(request) => match send(&request) {
//!                 Ok((status, header, body)) => {
//!                     let (location, retry_after) = (header("location"), header("retry-after"));
//!                     let content_type = header("content-type");
//!                     let response = Response::new(status, &body)
//!                         .location(location.as_deref())
//!                         .retry_after(retry_after.as_deref())
//!                         .content_type(content_type.as_deref());
//!                     registration.handle(Event::Response(response), now())
//!                 }
//!                 Err(_) => registration.handle(Event::Error, now()),
//!             },
//!             Action::Wait(time) => {
//!                 std::thread::sleep(time);
//!                 registration.handle(Event::Timer, now())
//!             }
//!             Action::End(outcome) => return outcome,
//!         };
//!     }
//! }
//! # use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
//! # use scitt::key::{Algorithm, KeyType, PublicKey};
//! # use scitt::statement::{Draft, HashAlgorithm};
//! # let pair = Ed25519KeyPair::generate()?;
//! # let key = PublicKey::from_raw(KeyType::Ed25519, pair.public_key().as_ref())?;
//! # let draft = Draft::hash_envelope("i", "s", HashAlgorithm::Sha256, &[0; 32])?.key(&key);
//! # let unsigned = draft.prepare(Algorithm::Ed25519)?;
//! # let statement = unsigned.finish(pair.sign(&unsigned.to_be_signed()).as_ref())?;
//!
//! let service = ServiceUrl::new("https://log.example")?;
//! let registration = Registration::new(&service, statement, Options::default())?;
//! // A service that answers at once.
//! let outcome = run(registration, |request| {
//!     assert_eq!(request.url, "https://log.example/entries");
//!     assert!(request.time_left <= Some(Duration::from_secs(60)));
//!     Ok((201, |_: &str| None, b"a receipt".to_vec()))
//! });
//! let Outcome::Registered { receipt, .. } = outcome else { panic!("{outcome:?}") };
//! assert_eq!(receipt.as_bytes(), b"a receipt"); // Not checked yet.
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What the caller must do
//!
//! - **Not follow redirects.** Its HTTP library must be told so. A credential
//!   in a header would otherwise reach another host.
//! - **End a request after [`Request::time_left`]** and stop reading an answer
//!   at [`Request::max_answer_len`]. A service can answer slowly, or without
//!   end.
//! - Check the receipt with [`Receipt::verify_statement`]. A service, or
//!   anybody between, can send anything.

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::cbor::{self, Value};
use crate::key::{Algorithm, PublicKey};
use crate::receipt::{self, Receipt};
use crate::statement::{HashOnlyProfile, ProfileError, Statement};
use crate::url::{Scheme, Url};
use crate::{Category, Error, http_date};

/// The first wait without a `Retry-After`. It doubles each time.
const FIRST_WAIT: Duration = Duration::from_millis(250);

/// The longest wait without a `Retry-After`.
const LONGEST_WAIT: Duration = Duration::from_secs(30);

/// The longest problem that is read as one, in bytes.
const MAX_PROBLEM_LEN: usize = 16_384;

/// The most characters of an answer that is not a problem.
const MAX_QUOTED_CHARS: usize = 200;

/// The longest key set read, in bytes. A log serves its old keys for ever, and
/// one for ML-DSA-65 has 2 KB.
const MAX_KEY_SET_LEN: usize = 4_194_304;

/// The most keys in a key set.
const MAX_KEYS: usize = 2_048;

/// The longest answer with one key that is read, in bytes.
const MAX_KEY_LEN: usize = 65_536;

const POST_HEADERS: &[(&str, &str)] =
    &[("Content-Type", "application/cose"), ("Accept", "application/cose")];
const GET_HEADERS: &[(&str, &str)] = &[("Accept", "application/cose")];
const KEY_HEADERS: &[(&str, &str)] = &[("Accept", "application/cbor")];

/// The address of a transparency service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUrl(Url);

impl ServiceUrl {
    /// An `https` URL. It can have a path, below which the service then is.
    ///
    /// # Errors
    ///
    /// [`Category::Url`] if it is not one, or if it has user information, a
    /// query or a fragment.
    pub fn new(url: &str) -> Result<Self, Error> {
        let service = Self::allowing_http(url)?;
        if service.0.scheme() == Scheme::Https {
            Ok(service)
        } else {
            Err(url_error("the URL of the service is not https"))
        }
    }

    /// An `https` or `http` URL. **With `http` everybody on the way can read
    /// and change what is sent**: for tests, and for a service on the same
    /// machine.
    ///
    /// # Errors
    ///
    /// Those of [`new`](Self::new).
    pub fn allowing_http(url: &str) -> Result<Self, Error> {
        if url.contains(['?', '#']) {
            return Err(url_error("the URL of the service has a query or a fragment"));
        }
        let url = Url::parse(url).ok_or(url_error("the URL of the service has a wrong form"))?;
        let (path, _) = url.path_and_query();
        Ok(Self(url.with_path(path.trim_end_matches('/'))))
    }

    fn entries(&self) -> Url {
        let (path, _) = self.0.path_and_query();
        self.0.with_path(&format!("{path}/entries"))
    }

    /// A `location` that the service gave, or a caller kept, as a URL on this
    /// service's host. `None` if it is on another one.
    fn locate(&self, location: &str) -> Option<Url> {
        self.entries().resolve(location).filter(|url| url.has_origin_of(&self.0))
    }

    /// The request for the public keys of the service. Read the answer with
    /// [`FetchedKeys::read`].
    #[must_use]
    pub fn keys_request(&self) -> Request<'static> {
        self.key_request_at("/.well-known/scitt-keys", MAX_KEY_SET_LEN)
    }

    /// The request for the key with the `kid` of a receipt. Read the answer,
    /// if it has the status 200, with [`FetchedKeys::read_one`].
    #[must_use]
    pub fn key_request(&self, id: &[u8]) -> Request<'static> {
        let path = format!("/.well-known/scitt-keys/{}", URL_SAFE_NO_PAD.encode(id));
        self.key_request_at(&path, MAX_KEY_LEN)
    }

    fn key_request_at(&self, path: &str, max_len: usize) -> Request<'static> {
        Request {
            method: Method::Get,
            url: self.0.with_path(path).to_string(),
            headers: KEY_HEADERS,
            body: &[],
            max_answer_len: max_len + 1,
            time_left: None,
        }
    }
}

impl fmt::Display for ServiceUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

const OTHER_HOST: Error = url_error("the location is not on the host of the service");

const fn url_error(rule: &'static str) -> Error {
    Error::new(Category::Url, rule)
}

/// How a [`Registration`] behaves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// The time after which no request is sent: 60 seconds.
    pub deadline: Duration,
    /// The most requests that send the statement: 4.
    pub max_posts: u32,
    /// The most requests for the receipt: 16.
    pub max_polls: u32,
    /// Whether the statement is sent again after a request with an unknown
    /// end. Off, because the draft does not promise that a service registers
    /// the same bytes only once.
    pub repeatable: bool,
    /// Whether the answers of draft 09 are understood, in which a running
    /// registration is a 303 or a 302. Off.
    ///
    /// Microsoft's scitt-ccf-ledger answers so, but only if the query of every
    /// request has `api-version=2026-03-26`. The program that sends the
    /// requests has to add it.
    pub draft_09: bool,
    /// The rules that the statement must meet before it is sent. `None`
    /// allows statements with content.
    pub profile: Option<HashOnlyProfile>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(60),
            max_posts: 4,
            max_polls: 16,
            repeatable: false,
            draft_09: false,
            profile: Some(HashOnlyProfile::default()),
        }
    }
}

/// Why a statement is not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementError {
    /// It is not a statement.
    Invalid(Error),
    /// It does not meet [`Options::profile`].
    Profile(ProfileError),
}

impl fmt::Display for StatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::Profile(error) => write!(f, "the statement breaks the rule {error}"),
        }
    }
}

impl std::error::Error for StatementError {}

/// The clocks and the dice, which the caller has.
#[expect(clippy::exhaustive_structs, reason = "the caller makes it at every event")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// The time since the start of the registration, by a clock that does not
    /// jump.
    pub elapsed: Duration,
    /// The time of day since the start of 1970 UTC. It counts only for a
    /// `Retry-After` with a date.
    pub unix_time: Duration,
    /// A random byte.
    pub random: u8,
}

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<'a> {
    /// Nothing yet: the first event.
    Start,
    /// The time to wait is over.
    Timer,
    /// The service answered.
    Response(Response<'a>),
    /// No complete answer came: no connection, a timeout, or an answer cut
    /// off.
    Error,
}

/// The answer to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response<'a> {
    status: u16,
    body: &'a [u8],
    location: Option<&'a str>,
    retry_after: Option<&'a str>,
    content_type: Option<&'a str>,
}

impl<'a> Response<'a> {
    /// An answer without the headers that count.
    #[must_use]
    pub const fn new(status: u16, body: &'a [u8]) -> Self {
        Self { status, body, location: None, retry_after: None, content_type: None }
    }

    /// With this `Location` header.
    #[must_use]
    pub const fn location(mut self, value: Option<&'a str>) -> Self {
        self.location = value;
        self
    }

    /// With this `Retry-After` header.
    #[must_use]
    pub const fn retry_after(mut self, value: Option<&'a str>) -> Self {
        self.retry_after = value;
        self
    }

    /// With this `Content-Type` header.
    #[must_use]
    pub const fn content_type(mut self, value: Option<&'a str>) -> Self {
        self.content_type = value;
        self
    }
}

/// What to do next. There will be no fourth action in this version, so a
/// caller can match them all.
#[expect(clippy::exhaustive_enums, reason = "a caller has to do every action")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action<'a> {
    /// Send this request, then say how it ended: [`Event::Response`] or
    /// [`Event::Error`].
    Send(Request<'a>),
    /// Wait this long, then say [`Event::Timer`].
    Wait(Duration),
    /// Nothing more.
    End(Outcome),
}

/// The method of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
}

impl Method {
    /// The method as HTTP writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// An HTTP request. The caller can add headers, such as `Authorization`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request<'a> {
    /// The method.
    pub method: Method,
    /// The absolute URL. It is on the host of the [`ServiceUrl`].
    pub url: String,
    /// Names and values.
    pub headers: &'static [(&'static str, &'static str)],
    /// The body, empty for a `GET`.
    pub body: &'a [u8],
    /// The most bytes of the answer's body to read. One that is longer is cut
    /// there and handed over.
    pub max_answer_len: usize,
    /// The time until [`Options::deadline`]: how long to wait for the whole
    /// answer. It is never zero. `None` for a request outside a registration.
    pub time_left: Option<Duration>,
}

/// A receipt as the service sent it. **Nobody has checked it.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncheckedReceipt(Vec<u8>);

impl UncheckedReceipt {
    /// The bytes, to be stored.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Reads the receipt. [`Receipt::verify_statement`] then checks it.
    ///
    /// # Errors
    ///
    /// Those of [`Receipt::read`].
    pub fn read(&self) -> Result<Receipt, Error> {
        Receipt::read(&self.0)
    }
}

/// How a registration ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// A receipt came.
    Registered {
        /// The receipt, not checked.
        receipt: UncheckedReceipt,
        /// Where a fresh receipt can be fetched later, if the service said it.
        location: Option<String>,
    },
    /// The service accepted the statement, and time or polls ran out before
    /// the receipt came. [`Registration::resume`] goes on from the location.
    Pending {
        /// Where the receipt will be.
        location: String,
        /// The last problem that the service sent, if any.
        last_problem: Option<Problem>,
    },
    /// The service refused the statement.
    Refused {
        /// Its reason.
        problem: Problem,
    },
    /// The service accepted the statement and then did not register it.
    Failed {
        /// Where the receipt would have been.
        location: String,
        /// The reason.
        problem: Problem,
    },
    /// The service was too busy at every attempt. The statement is not
    /// registered.
    NotRegistered {
        /// The last problem that it sent.
        last_problem: Option<Problem>,
    },
    /// The statement may be registered or not: a request had no answer that
    /// says so. A service that finds entries by the hash of the statement can
    /// be asked.
    Unknown {
        /// The last problem that the service sent, if any.
        last_problem: Option<Problem>,
    },
    /// The service gave no receipt under the algorithm that
    /// [`Registration::resume_with_algorithm`] asked for.
    ///
    /// **This says nothing about whether the statement is registered.** To
    /// know that, ask again with [`Registration::resume`].
    NotAvailable {
        /// The location that the run started from.
        location: String,
        /// What came instead.
        reason: Unavailable,
    },
    /// The service does not keep to the protocol.
    Protocol {
        /// What it did.
        reason: ProtocolError,
        /// Where the receipt was looked for, if the service had accepted the
        /// statement.
        location: Option<String>,
    },
}

/// What a service gave instead of a receipt under the algorithm asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    /// A receipt under another algorithm. A service that does not know the
    /// parameter `alg` may ignore it.
    OtherAlgorithm {
        /// The receipt, not checked.
        receipt: UncheckedReceipt,
        /// The number of the algorithm that it states, in the
        /// [registry of COSE](https://www.iana.org/assignments/cose/cose.xhtml#algorithms).
        algorithm: i64,
    },
    /// An error, for example 404.
    Problem(Problem),
}

/// How a service broke the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProtocolError {
    /// It accepted the statement and did not say where the receipt will be.
    NoLocation,
    /// The receipt is said to be on another host, or the `Location` is no URL.
    LocationOrigin,
    /// The answer is not a receipt: empty, too long, or of another type.
    NotAReceipt,
    /// The status has no meaning here.
    Status,
}

impl ProtocolError {
    /// The word for it, for example `no-location`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoLocation => "no-location",
            Self::LocationOrigin => "location-origin",
            Self::NotAReceipt => "not-a-receipt",
            Self::Status => "status",
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ProtocolError {}

/// An error of the service: its status, and what the
/// [problem details](https://www.rfc-editor.org/rfc/rfc9290.html) in the body
/// say. **The texts are the service's.** Control characters in them are
/// replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Problem {
    /// The HTTP status.
    pub status: u16,
    /// The title.
    pub title: Option<String>,
    /// The detail; the start of the body if that has no problem details.
    pub detail: Option<String>,
}

impl Problem {
    fn read(response: &Response<'_>) -> Self {
        let status = response.status;
        let details = if response.body.len() > MAX_PROBLEM_LEN {
            None
        } else {
            cbor::read_problem(response.body)
        };
        if let Some((title, detail)) = details {
            return Self {
                status,
                title: title.as_deref().map(clean),
                detail: detail.as_deref().map(clean),
            };
        }
        // A character has at most 4 bytes.
        let start = &response.body[..response.body.len().min(4 * MAX_QUOTED_CHARS)];
        let quoted: String =
            String::from_utf8_lossy(start).chars().take(MAX_QUOTED_CHARS).collect();
        let detail = (!quoted.is_empty()).then(|| clean(&quoted));
        Self { status, title: None, detail }
    }
}

/// `text` with every control character replaced.
fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { char::REPLACEMENT_CHARACTER } else { c }).collect()
}

/// For example `400 Rejected: the issuer is not known`.
impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.status)?;
        match (&self.title, &self.detail) {
            (Some(title), Some(detail)) => write!(f, " {title}: {detail}"),
            (Some(text), None) | (None, Some(text)) => write!(f, " {text}"),
            (None, None) => Ok(()),
        }
    }
}

/// The registration of one statement: what has happened so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    service: ServiceUrl,
    statement: Vec<u8>,
    options: Options,
    /// Where the receipt will be. With one, the registration polls.
    location: Option<String>,
    /// The one algorithm that the receipt may have, if the caller asked for it.
    wanted: Option<Wanted>,
    /// The requests sent, and the waits made, since the start or since the
    /// first poll.
    sent: u32,
    waits: u32,
    /// Whether a request that sent the statement had an unknown end.
    in_doubt: bool,
    last_problem: Option<Problem>,
    next: Next,
}

/// An algorithm that the caller asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wanted {
    algorithm: Algorithm,
    /// The location with the algorithm in its query.
    url: String,
}

/// What the caller was told to do last.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Next {
    Start,
    Send,
    Wait(Duration),
    End(Outcome),
}

impl Registration {
    /// A registration of `statement` with `service`.
    ///
    /// # Errors
    ///
    /// [`StatementError`] if the bytes are not a statement that this crate
    /// reads, or if they do not meet [`Options::profile`]. Then nothing is
    /// sent.
    pub fn new(
        service: &ServiceUrl,
        statement: Vec<u8>,
        options: Options,
    ) -> Result<Self, StatementError> {
        let read = Statement::read(&statement).map_err(StatementError::Invalid)?;
        if let Some(profile) = &options.profile {
            profile.check(&read).map_err(StatementError::Profile)?;
        }
        Ok(Self::at(service, statement, None, options))
    }

    /// A registration that was accepted earlier, from the location of
    /// [`Outcome::Pending`]. It also fetches a fresh receipt for a statement
    /// that is registered.
    ///
    /// # Errors
    ///
    /// [`Category::Url`] if the location is not on the host of the service.
    pub fn resume(service: &ServiceUrl, location: &str, options: Options) -> Result<Self, Error> {
        let location = service.locate(location).ok_or(OTHER_HOST)?;
        Ok(Self::at(service, Vec::new(), Some(location.to_string()), options))
    }

    /// [`resume`](Self::resume), for a receipt under one algorithm. It is for
    /// a service with several keys, such as one that also signs with
    /// [`Algorithm::MlDsa65`]: what it gives without being asked is a receipt
    /// under its first key.
    ///
    /// The algorithm is in the query of the request, as `alg` with its
    /// [`number`](Algorithm::number). A service without such a receipt ends
    /// the run with [`Outcome::NotAvailable`]. The location in an outcome is
    /// always the one given here, without the algorithm.
    ///
    /// The algorithm that a receipt states is compared here, and nothing else
    /// in it is checked.
    ///
    /// # Errors
    ///
    /// [`Category::Url`] if the location is not on the host of the service,
    /// and [`Category::Unsupported`] for RSA, which signs no receipts.
    pub fn resume_with_algorithm(
        service: &ServiceUrl,
        location: &str,
        algorithm: Algorithm,
        options: Options,
    ) -> Result<Self, Error> {
        algorithm.check_for_receipt()?;
        let location = service.locate(location).ok_or(OTHER_HOST)?;
        let url = location.with_parameter("alg", &algorithm.number().to_string()).to_string();
        let mut run = Self::at(service, Vec::new(), Some(location.to_string()), options);
        run.wanted = Some(Wanted { algorithm, url });
        Ok(run)
    }

    fn at(
        service: &ServiceUrl,
        statement: Vec<u8>,
        location: Option<String>,
        options: Options,
    ) -> Self {
        Self {
            service: service.clone(),
            statement,
            options,
            location,
            wanted: None,
            sent: 0,
            waits: 0,
            in_doubt: false,
            last_problem: None,
            next: Next::Start,
        }
    }

    /// Takes in what happened and says what to do next.
    ///
    /// An event that cannot have happened, such as an answer while the caller
    /// waits, changes nothing: the last action is given again.
    pub fn handle(&mut self, event: Event<'_>, now: Now) -> Action<'_> {
        self.next = match (std::mem::replace(&mut self.next, Next::Start), event) {
            (Next::Start, Event::Start) | (Next::Wait(_), Event::Timer) => self.send(now),
            (Next::Send, Event::Response(response)) => self.answered(&response, now),
            (Next::Send, Event::Error) => self.unclear(None, now),
            // Without the first event there is nothing to give again.
            (Next::Start, _) => Next::Start,
            (last, _) => last,
        };
        match &self.next {
            Next::Start => Action::Wait(Duration::ZERO),
            Next::Send => Action::Send(self.request(now)),
            Next::Wait(time) => Action::Wait(*time),
            Next::End(outcome) => Action::End(outcome.clone()),
        }
    }

    /// Sends the next request, unless the caller came too late.
    fn send(&mut self, now: Now) -> Next {
        if now.elapsed >= self.options.deadline {
            return self.gave_up();
        }
        self.sent += 1;
        Next::Send
    }

    fn request(&self, now: Now) -> Request<'_> {
        let (method, url, headers, body) = if let Some(location) = &self.location {
            let url = self.wanted.as_ref().map_or(location, |wanted| &wanted.url);
            (Method::Get, url.clone(), GET_HEADERS, &[][..])
        } else {
            let url = self.service.entries().to_string();
            (Method::Post, url, POST_HEADERS, self.statement.as_slice())
        };
        Request {
            method,
            url,
            headers,
            body,
            max_answer_len: receipt::MAX_LEN + 1,
            time_left: Some(self.options.deadline.saturating_sub(now.elapsed)),
        }
    }

    fn answered(&mut self, response: &Response<'_>, now: Now) -> Next {
        let status = response.status;
        if matches!(status, 408 | 429 | 500..) {
            self.last_problem = Some(Problem::read(response));
        }
        let draft_09 = self.options.draft_09;
        if self.location.is_some() {
            return match status {
                200 => self.receipt(response),
                202 | 204 | 408 | 429 | 500.. => self.again(response.retry_after, now),
                302 if draft_09 => self.again(response.retry_after, now),
                400..=499 => self.refused(response),
                _ => self.protocol(ProtocolError::Status),
            };
        }
        match status {
            200 | 201 => {
                // A location on another host is dropped: the receipt is here.
                let location = response.location.and_then(|found| self.service.locate(found));
                self.location = location.map(|url| url.to_string());
                self.receipt(response)
            }
            202 => self.accepted(response, now),
            303 if draft_09 => self.accepted(response, now),
            429 | 503 => self.again(response.retry_after, now),
            408 | 500.. => self.unclear(response.retry_after, now),
            400..=499 => self.refused(response),
            _ => self.protocol(ProtocolError::Status),
        }
    }

    /// The service will have the receipt at a location.
    fn accepted(&mut self, response: &Response<'_>, now: Now) -> Next {
        let Some(location) = response.location else {
            return self.protocol(ProtocolError::NoLocation);
        };
        let Some(location) = self.service.locate(location) else {
            return self.protocol(ProtocolError::LocationOrigin);
        };
        self.location = Some(location.to_string());
        self.sent = 0;
        self.waits = 0;
        self.last_problem = None;
        self.again(response.retry_after, now)
    }

    /// Nobody knows how the last request ended.
    fn unclear(&mut self, retry_after: Option<&str>, now: Now) -> Next {
        if self.location.is_none() {
            self.in_doubt = true;
            if !self.options.repeatable {
                return self.gave_up();
            }
        }
        self.again(retry_after, now)
    }

    /// Waits for the next request, if there may be one.
    fn again(&mut self, retry_after: Option<&str>, now: Now) -> Next {
        let wait = retry_after
            .and_then(|value| read_retry_after(value, now.unix_time))
            .unwrap_or_else(|| backoff(self.waits, now.random));
        self.waits += 1;
        let limit =
            if self.location.is_some() { self.options.max_polls } else { self.options.max_posts };
        if self.sent >= limit || now.elapsed.saturating_add(wait) >= self.options.deadline {
            return self.gave_up();
        }
        Next::Wait(wait)
    }

    fn gave_up(&mut self) -> Next {
        let last_problem = self.last_problem.take();
        Next::End(match self.location.take() {
            Some(location) => Outcome::Pending { location, last_problem },
            None if self.in_doubt => Outcome::Unknown { last_problem },
            None => Outcome::NotRegistered { last_problem },
        })
    }

    fn refused(&mut self, response: &Response<'_>) -> Next {
        let problem = Problem::read(response);
        Next::End(match self.location.take() {
            Some(location) if self.wanted.is_some() => {
                Outcome::NotAvailable { location, reason: Unavailable::Problem(problem) }
            }
            Some(location) => Outcome::Failed { location, problem },
            None => Outcome::Refused { problem },
        })
    }

    fn receipt(&mut self, response: &Response<'_>) -> Next {
        let kind = response.content_type.map(|value| {
            let (kind, _) = value.split_once(';').unwrap_or((value, ""));
            kind.trim().to_ascii_lowercase()
        });
        let kind_ok = kind.is_none_or(|kind| {
            matches!(kind.as_str(), "application/cose" | "application/scitt-receipt+cose")
        });
        if !kind_ok || response.body.is_empty() || response.body.len() > receipt::MAX_LEN {
            return self.protocol(ProtocolError::NotAReceipt);
        }
        let receipt = UncheckedReceipt(response.body.to_vec());
        if let Some(wanted) = &self.wanted {
            let Ok(algorithm) = receipt::stated_algorithm(response.body) else {
                return self.protocol(ProtocolError::NotAReceipt);
            };
            if algorithm != wanted.algorithm.number() {
                let location = self.location.take().unwrap_or_default();
                let reason = Unavailable::OtherAlgorithm { receipt, algorithm };
                return Next::End(Outcome::NotAvailable { location, reason });
            }
        }
        Next::End(Outcome::Registered { receipt, location: self.location.take() })
    }

    fn protocol(&mut self, reason: ProtocolError) -> Next {
        Next::End(Outcome::Protocol { reason, location: self.location.take() })
    }
}

/// The wait after `waits` others: it doubles from 250 ms to at most 30 s, and
/// `random` makes it between half and all of that.
fn backoff(waits: u32, random: u8) -> Duration {
    let factor = 1_u32.checked_shl(waits).unwrap_or(u32::MAX);
    let full = FIRST_WAIT.saturating_mul(factor).min(LONGEST_WAIT).as_millis();
    let wait = full / 2 + full * u128::from(random) / 510;
    // At most 30,000.
    Duration::from_millis(u64::try_from(wait).unwrap_or(u64::MAX))
}

/// The wait of a `Retry-After` header: seconds, or a date. A number too large
/// for the type is a wait without end.
fn read_retry_after(value: &str, unix_time: Duration) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(value.parse().map_or(Duration::MAX, Duration::from_secs));
    }
    let date = http_date::parse(value, unix_time.as_secs())?;
    Some(Duration::from_secs(date).saturating_sub(unix_time))
}

/// Keys that a service sent. **They are not trusted.**
///
/// Whoever can forge a receipt of the service can also send its key. Compare
/// the [thumbprint](PublicKey::thumbprint) with one that came another way, from
/// the operator for example, or keep the keys of the first time and look at
/// every change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedKeys {
    keys: Vec<PublicKey>,
    skipped: usize,
}

impl FetchedKeys {
    /// Reads a COSE key set, the answer to [`ServiceUrl::keys_request`]. Keys
    /// of a type that this crate does not have are skipped.
    ///
    /// # Errors
    ///
    /// [`Category::Limit`] for more than 4,194,304 bytes or 2,048 keys,
    /// [`Category::Encoding`], and [`Category::Key`] if it is not an array of
    /// maps, or if a key is a wrong one of its type or has its private part
    /// with it.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        if body.len() > MAX_KEY_SET_LEN {
            return Err(Error::new(Category::Limit, "the key set is too long"));
        }
        let error = Error::new(Category::Key, "a COSE key set is an array of maps");
        let Value::Array(set) = cbor::read(body)? else {
            return Err(error);
        };
        if set.len() > MAX_KEYS {
            return Err(Error::new(Category::Limit, "the key set has too many keys"));
        }
        let mut found = Self { keys: Vec::new(), skipped: 0 };
        for key in &set {
            let Value::Map(key) = key else {
                return Err(error);
            };
            match PublicKey::from_known_cose_map(key)? {
                Some(key) => found.keys.push(key),
                None => found.skipped += 1,
            }
        }
        Ok(found)
    }

    /// Reads one COSE key, the answer to [`ServiceUrl::key_request`].
    ///
    /// # Errors
    ///
    /// Those of [`PublicKey::from_cose_key`], and [`Category::Limit`] for more
    /// than 65,536 bytes.
    pub fn read_one(body: &[u8]) -> Result<Self, Error> {
        if body.len() > MAX_KEY_LEN {
            return Err(Error::new(Category::Limit, "the key is too long"));
        }
        Ok(Self { keys: vec![PublicKey::from_cose_key(body)?], skipped: 0 })
    }

    /// The keys, to look at them.
    #[must_use]
    pub fn untrusted(&self) -> &[PublicKey] {
        &self.keys
    }

    /// How many keys were skipped.
    #[must_use]
    pub const fn skipped(&self) -> usize {
        self.skipped
    }

    /// The keys as trusted ones, for
    /// [`TrustedLog::with_keys`](receipt::TrustedLog::with_keys). **Call this
    /// only after comparing them.**
    #[must_use]
    pub fn into_trusted(self) -> Vec<PublicKey> {
        self.keys
    }
}
