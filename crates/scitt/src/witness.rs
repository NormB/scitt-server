// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The decision of a witness on the request of a log, by
//! [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0), without input or
//! output.
//!
//! A witness signs a checkpoint only if it extends the one that it signed
//! before for the same log. So a log cannot get its signature on two versions
//! of itself. The side of the log is in [`checkpoint`](crate::checkpoint).
//!
//! The steps are types, and each is the only way to the next:
//!
//! 1. [`Witness::read`] reads the body of a request and checks that a known
//!    log signed the checkpoint. It needs no state.
//! 2. [`Request::check`] compares the checkpoint with the [`Latest`] one of
//!    that log.
//! 3. [`Unsigned::sign`] asks the caller for the signatures of the witness.
//! 4. [`Unstored::store`] gives the caller the new state **to store**, and
//!    only then returns the answer.
//!
//! ```
//! use std::io::Write;
//! use scitt::checkpoint::{Fork, KeyLine, SignedCheckpoint};
//! use scitt::witness::{Latest, Witness};
//!
//! /// Answers a request with a status and a body. `latest` is that of the log
//! /// which the request names; a real witness finds it, and locks it, by
//! /// `request.origin()`.
//! fn answer(
//!     witness: &Witness,
//!     body: &[u8],
//!     latest: &mut Latest,
//!     now: u64,
//!     sign: impl Fn(&KeyLine, &[u8]) -> Vec<u8>,
//!     keep_fork: impl Fn(&Fork),
//!     keep_suspect: impl Fn(&SignedCheckpoint),
//! ) -> Result<(u16, String), Box<dyn std::error::Error>> {
//!     let checked = witness.read(body).and_then(|request| request.check(latest, now));
//!     let unsigned = match checked {
//!         Ok(unsigned) => unsigned,
//!         Err(refusal) => {
//!             refusal.fork().into_iter().for_each(keep_fork);
//!             refusal.suspect().into_iter().for_each(keep_suspect);
//!             return Ok((refusal.status(), refusal.body()));
//!         }
//!     };
//!     let unstored = unsigned.sign(|key, message| Ok::<_, scitt::Error>(sign(key, message)))?;
//!     let answer = unstored.store(|text| {
//!         let mut file = std::fs::File::create("latest.new")?;
//!         file.write_all(text.as_bytes())?;
//!         file.sync_all()?;
//!         std::fs::rename("latest.new", "latest")?;
//!         std::fs::File::open(".")?.sync_all()
//!     })?;
//!     Ok((200, answer))
//! }
//! ```
//!
//! While a new state is not stored, [`Latest`] is borrowed, so no other
//! request can be compared with the old one. One after the other compiles:
//!
//! ```
//! # use scitt::witness::{Latest, Refusal, Request};
//! fn two(first: Request, second: Request, latest: &mut Latest) -> Result<(), Refusal> {
//!     let first = first.check(latest, 1)?;
//!     drop(first);
//!     let second = second.check(latest, 1)?;
//!     drop(second);
//!     Ok(())
//! }
//! ```
//!
//! With the same lines in another order, both at once, it does not:
//!
//! ```compile_fail,E0499
//! # use scitt::witness::{Latest, Refusal, Request};
//! fn two(first: Request, second: Request, latest: &mut Latest) -> Result<(), Refusal> {
//!     let first = first.check(latest, 1)?;
//!     let second = second.check(latest, 1)?;
//!     drop(first);
//!     drop(second);
//!     Ok(())
//! }
//! ```
//!
//! # What the caller must do
//!
//! - **Have one [`Latest`] for each log**, and lock it from
//!   [`Request::check`] to the end of [`Unstored::store`].
//! - **Sync what it stores to the disk.** If that fails, nobody knows what the
//!   disk has: stop, and read the state again at the next start.
//! - **Never go back to an older copy of the state**, and call
//!   [`Witness::first`] only for a log that the witness never signed for. A
//!   state that cannot be read is not such a case. Otherwise the witness can
//!   sign a second version of a log.
//! - Keep what [`Refusal::fork`] and [`Refusal::suspect`] hand over.

use std::fmt;
use std::sync::Arc;

use crate::checkpoint::{Fork, KeyLine, SignatureType, SignedCheckpoint, check_witness_keys};
use crate::checkpoint::{note, read_hash, read_number, read_text};
use crate::tree::{self, EMPTY_ROOT, Hash};
use crate::{Category, Error, crypto};

/// The longest request read, in bytes.
///
/// It leaves room in [`checkpoint::MAX_LEN`](crate::checkpoint::MAX_LEN) for
/// the signatures of the witness: what is stored can be read again.
pub const MAX_REQUEST_LEN: usize = 131_072;

/// The most hashes in a request.
const MAX_PATH_LEN: usize = 63;

/// The most keys of a witness.
const MAX_KEYS: usize = 16;

/// The most seconds between two signatures for a log, 366 days, unless the
/// operator [confirms the clock](Latest::confirm_clock).
pub const MAX_CLOCK_STEP: u64 = 366 * 24 * 60 * 60;

/// The end of the year 9999. A time in milliseconds is above it.
const MAX_TIME: u64 = 253_402_300_799;

/// Why a witness does not sign a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// 413: the request is longer than [`MAX_REQUEST_LEN`].
    TooLong,
    /// 400: the request has another form, or its older size is above that of
    /// the checkpoint.
    Malformed(Error),
    /// 404: the witness does not know the log.
    UnknownLog,
    /// 403: no known key of the log signed the checkpoint, or a signature by
    /// one does not verify.
    Signature,
    /// 409: the request starts from another size than that of the checkpoint
    /// which the witness signed last.
    #[non_exhaustive]
    Conflict {
        /// The size of the last checkpoint, 0 if there is none.
        size: u64,
        /// The last checkpoint and the one of the request, if they have the
        /// same size and different roots.
        fork: Option<Box<Fork>>,
    },
    /// 422: the checkpoint is of a tree without entries and has another root
    /// than such a tree.
    EmptyTree,
    /// 422: the log signed two roots for one size.
    Fork(Box<Fork>),
    /// 422: the path does not show that the checkpoint extends the last one,
    /// or there is a path where none belongs.
    #[non_exhaustive]
    Path {
        /// The checkpoint, if it is larger than the last one. The log signed
        /// it. **It proves nothing against the log: the path can be wrong.**
        /// It is worth keeping, because a right path cannot exist if the log
        /// was changed. Others can send a good checkpoint with a wrong path
        /// too, so a caller who keeps a few keeps one for each size and root.
        suspect: Option<Box<SignedCheckpoint>>,
    },
    /// 503: the clock is behind the time of the last signature for this log.
    ClockBehind,
    /// 503: the clock is more than [`MAX_CLOCK_STEP`] after the last signature
    /// for this log, or after the year 9999. If it is right, the operator can
    /// [confirm it](Latest::confirm_clock).
    ClockAhead,
    /// 500: the [`Latest`] given is that of another log, or was made by another
    /// [`Witness`]. This is a mistake of the caller.
    WrongState,
}

impl Refusal {
    /// The HTTP status of the answer.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Malformed(_) => 400,
            Self::Signature => 403,
            Self::UnknownLog => 404,
            Self::Conflict { .. } => 409,
            Self::TooLong => 413,
            Self::EmptyTree | Self::Fork(_) | Self::Path { .. } => 422,
            Self::WrongState => 500,
            Self::ClockBehind | Self::ClockAhead => 503,
        }
    }

    /// The body of the answer: the size for 409, else a line of text for
    /// people.
    #[must_use]
    pub fn body(&self) -> String {
        match self {
            Self::Conflict { size, .. } => format!("{size}\n"),
            other => format!("{other}\n"),
        }
    }

    /// The `Content-Type` of the answer.
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        match self {
            Self::Conflict { .. } => "text/x.tlog.size",
            _ => "text/plain; charset=utf-8",
        }
    }

    /// Two checkpoints of one size with different roots, both signed by the
    /// log: **it showed two versions of itself**. Keep them.
    #[must_use]
    pub fn fork(&self) -> Option<&Fork> {
        match self {
            Self::Fork(fork) | Self::Conflict { fork: Some(fork), .. } => Some(fork),
            _ => None,
        }
    }

    /// A larger checkpoint that the log signed and whose path is wrong. It is
    /// no proof of anything: see [`Path`](Self::Path).
    #[must_use]
    pub fn suspect(&self) -> Option<&SignedCheckpoint> {
        match self {
            Self::Path { suspect, .. } => suspect.as_deref(),
            _ => None,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the request is too long",
            Self::Malformed(error) => return error.fmt(f),
            Self::UnknownLog => "the log is not known here",
            Self::Signature => "the log did not sign the checkpoint",
            Self::Conflict { size, .. } => {
                return write!(f, "the last checkpoint signed here has the size {size}");
            }
            Self::EmptyTree => "a tree without entries has another root",
            Self::Fork(_) => "the last checkpoint signed here has this size and another root",
            Self::Path { .. } => "the path does not show that the checkpoint extends the last one",
            Self::ClockBehind => "the clock of the witness is behind its last signature",
            Self::ClockAhead => "the clock of the witness is far after its last signature",
            Self::WrongState => "the witness compared the request with a wrong state",
        })
    }
}

impl std::error::Error for Refusal {}

/// Why a text is not the state of a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateError {
    /// The witness does not know the log.
    UnknownLog,
    /// The text is no signed checkpoint.
    Malformed(Error),
    /// The checkpoint is of another log.
    OtherLog,
    /// No known key of the log signed it, or a signature by one does not
    /// verify.
    LogSignature,
    /// There is no signature by a key of this witness. For a checkpoint that
    /// somebody serves this is a normal case.
    NotOurs,
    /// There is a signature with the name and key id of this witness, and it
    /// does not verify.
    FalseSignature,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownLog => "the witness does not know the log",
            Self::Malformed(error) => return error.fmt(f),
            Self::OtherLog => "the checkpoint is of another log",
            Self::LogSignature => "the log did not sign the checkpoint with a known key",
            Self::NotOurs => "this witness did not sign the checkpoint",
            Self::FalseSignature => "a signature in the name of this witness does not verify",
        })
    }
}

impl std::error::Error for StateError {}

/// The keys of a witness, and those of the logs that it knows.
///
/// A clone is the same witness. One that is made again, with other keys for
/// example, has to read each [`Latest`] again.
#[derive(Debug, Clone)]
pub struct Witness {
    keys: Arc<Keys>,
}

#[derive(Debug)]
struct Keys {
    own: Vec<KeyLine>,
    /// Those that count.
    logs: Vec<KeyLine>,
}

impl Witness {
    /// A witness that signs with each of `keys`. The name of each key in
    /// `logs` is the origin of a log; a log can have several.
    ///
    /// **If a log has a post-quantum key (ML-DSA, FIPS 204) here, its classical
    /// ones do not count**, as if they were not given: whoever has a classical
    /// key could else lead the witness to another log.
    /// [`classical_logs`](Self::classical_logs) names the logs without one.
    ///
    /// ML-DSA-44 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) is the
    /// post-quantum choice for `keys`, and the one that tlog-witness advises.
    ///
    /// # Errors
    ///
    /// [`Category::Key`] if there is no key, if one is of the type
    /// [`Ed25519`](crate::checkpoint::SignatureType::Ed25519), which signs no
    /// time, if the keys have different names, if two are the same or have the
    /// same key id, or if a log has the name or a key of the witness. [`Category::Limit`] if there
    /// are more than 16 keys.
    pub fn new(keys: Vec<KeyLine>, logs: Vec<KeyLine>) -> Result<Self, Error> {
        let error = |rule| Err(Error::new(Category::Key, rule));
        let Some(first) = keys.first() else {
            return error("a witness needs a key");
        };
        if keys.len() > MAX_KEYS {
            return Err(Error::new(Category::Limit, "the witness has too many keys"));
        }
        check_witness_keys(&keys)?;
        if keys.iter().any(|key| key.name() != first.name()) {
            return error("the keys of the witness have different names");
        }
        if (1..keys.len()).any(|n| keys[..n].iter().any(|key| key.has_id_of(&keys[n]))) {
            return error("two keys of the witness have the same key id");
        }
        let is_own = |log: &KeyLine| {
            log.name() == first.name() || keys.iter().any(|key| key.key() == log.key())
        };
        if logs.iter().any(is_own) {
            return error("a log has the name or a key of the witness");
        }
        let is_post_quantum = |log: &KeyLine| log.signature_type().is_post_quantum();
        let strong = logs.iter().filter(|log| is_post_quantum(log));
        let strong: Vec<String> = strong.map(|log| log.name().to_owned()).collect();
        let mut logs = logs;
        logs.retain(|log| is_post_quantum(log) || !strong.iter().any(|name| name == log.name()));
        Ok(Self { keys: Arc::new(Keys { own: keys, logs }) })
    }

    /// The key lines of the logs that have only classical keys here. Whoever
    /// breaks or steals such a key can lead the witness to another log: say so
    /// to the operator.
    pub fn classical_logs(&self) -> impl Iterator<Item = &KeyLine> {
        self.keys.logs.iter().filter(|log| !log.signature_type().is_post_quantum())
    }

    /// The state of the log `origin` **if this witness never signed a
    /// checkpoint of it**. If there may be a stored state that cannot be read
    /// now, do not call this: the witness could sign a second version of the
    /// log.
    ///
    /// # Errors
    ///
    /// [`StateError::UnknownLog`].
    pub fn first(&self, origin: &str) -> Result<Latest, StateError> {
        self.state(origin, None)
    }

    /// The state of the log `origin` from `stored`, the text that
    /// [`Unstored::store`] gave last for this log.
    ///
    /// # Errors
    ///
    /// Any [`StateError`]. The text has to carry a signature by a key of the log
    /// that counts, and one by this witness.
    pub fn latest(&self, origin: &str, stored: &[u8]) -> Result<Latest, StateError> {
        self.check_known(origin)?;
        let signed = read_of(origin, stored)?;
        let time = self.own_time(&signed)?;
        let verified = signed.verify(&self.keys.logs, &[]).map_err(|_| StateError::LogSignature)?;
        self.state(origin, Some(Last { note: verified.into_note(&self.keys.own), time }))
    }

    /// Reads a checkpoint of the log `origin` that a log or a witness serves,
    /// and says what this witness signed there. If that is newer than its state,
    /// or another version, the state is an old copy.
    ///
    /// The result is no [`Latest`]: there can be a still newer one that nobody
    /// shows. Whether the log signed the checkpoint is not checked, because the
    /// signature of the witness alone shows what it signed.
    ///
    /// # Errors
    ///
    /// Any [`StateError`] but [`StateError::LogSignature`].
    pub fn read_served(&self, origin: &str, served: &[u8]) -> Result<Served, StateError> {
        self.check_known(origin)?;
        let signed = read_of(origin, served)?;
        let time = self.own_time(&signed)?;
        let checkpoint = signed.checkpoint();
        Ok(Served { size: checkpoint.size(), root: *checkpoint.root(), time })
    }

    fn state(&self, origin: &str, last: Option<Last>) -> Result<Latest, StateError> {
        self.check_known(origin)?;
        let keys = Arc::clone(&self.keys);
        Ok(Latest { keys, origin: origin.to_owned(), last, confirmed: 0 })
    }

    fn check_known(&self, origin: &str) -> Result<(), StateError> {
        let is_known = self.keys.logs.iter().any(|log| log.name() == origin);
        if is_known { Ok(()) } else { Err(StateError::UnknownLog) }
    }

    /// The time of the newest signature by this witness.
    fn own_time(&self, signed: &SignedCheckpoint) -> Result<u64, StateError> {
        let times = signed.times(&self.keys.own).map_err(|_| StateError::FalseSignature)?;
        times.into_iter().max().ok_or(StateError::NotOurs)
    }

    /// Reads the body of an `add-checkpoint` request, and checks that a known
    /// log signed the checkpoint.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLong`], [`Refusal::Malformed`], [`Refusal::UnknownLog`]
    /// and [`Refusal::Signature`], in this order. Extension lines that no key of
    /// the log signs are [`Refusal::Malformed`] too, after
    /// [`Refusal::UnknownLog`].
    pub fn read(&self, body: &[u8]) -> Result<Request, Refusal> {
        if body.len() > MAX_REQUEST_LEN {
            return Err(Refusal::TooLong);
        }
        let (older_size, path, signed) = read_body(body).map_err(Refusal::Malformed)?;
        let logs = &self.keys.logs;
        let checkpoint = signed.checkpoint();
        let mut of_log = logs.iter().filter(|log| log.name() == checkpoint.origin()).peekable();
        if of_log.peek().is_none() {
            return Err(Refusal::UnknownLog);
        }
        // An ML-DSA signature does not cover them, so anybody could add some.
        // If one key of a log is of that type, all that count are.
        if !checkpoint.extensions().is_empty()
            && of_log.any(|log| log.signature_type() == SignatureType::MlDsa44Cosignature)
        {
            return Err(Refusal::Malformed(note("no signature covers the extension lines")));
        }
        let verified = signed.verify(logs, &[]).map_err(|_| Refusal::Signature)?;
        let keys = Arc::clone(&self.keys);
        Ok(Request { keys, older_size, path, note: verified.into_note(&[]) })
    }
}

/// Reads a checkpoint of the log `origin`.
fn read_of(origin: &str, text: &[u8]) -> Result<SignedCheckpoint, StateError> {
    let signed = SignedCheckpoint::read(text).map_err(StateError::Malformed)?;
    if signed.checkpoint().origin() == origin { Ok(signed) } else { Err(StateError::OtherLog) }
}

/// What this witness signed on a checkpoint that somebody serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Served {
    /// The number of entries.
    pub size: u64,
    /// The root of the tree.
    pub root: Hash,
    /// The time of the newest signature by this witness.
    pub time: u64,
}

/// The older size, the path and the checkpoint of a request.
fn read_body(body: &[u8]) -> Result<(u64, Vec<Hash>, SignedCheckpoint), Error> {
    let text = read_text(body)?;
    let (head, checkpoint) =
        text.split_once("\n\n").ok_or(note("the request has no checkpoint"))?;
    let mut lines = head.split('\n');
    let older_size = lines
        .next()
        .and_then(|line| read_number(line.strip_prefix("old ")?))
        .ok_or(note("the first line is not that of an older size"))?;
    let mut path = Vec::new();
    for line in lines {
        if path.len() == MAX_PATH_LEN {
            return Err(note("the path has more than 63 hashes"));
        }
        path.push(read_hash(line).ok_or(note("a line of the path is not a hash in base64"))?);
    }
    let signed = SignedCheckpoint::read_with_any_root(checkpoint.as_bytes())?;
    if older_size > signed.checkpoint().size() {
        return Err(note("the older size is above that of the checkpoint"));
    }
    Ok((older_size, path, signed))
}

/// What a witness knows of one log: the checkpoint that it signed last, if
/// there is one.
///
/// It comes from [`Witness::first`] or [`Witness::latest`] and changes only in [`Unstored::store`].
/// It cannot be cloned: a request that is compared with an old copy could get a
/// signature on a second version of the log.
#[derive(Debug)]
pub struct Latest {
    /// Those of the witness that made it.
    keys: Arc<Keys>,
    origin: String,
    last: Option<Last>,
    /// A time that the operator confirmed, or 0.
    confirmed: u64,
}

#[derive(Debug)]
struct Last {
    /// With the signatures of the log and of the witness.
    note: SignedCheckpoint,
    time: u64,
}

impl Latest {
    /// The name of the log.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The last checkpoint with the signatures of the log and of the witness:
    /// what a witness serves under [`monitoring_path`].
    #[must_use]
    pub fn note(&self) -> Option<&SignedCheckpoint> {
        self.last.as_ref().map(|last| &last.note)
    }

    /// The time of the last signature of the witness, in seconds since 1970.
    #[must_use]
    pub fn time(&self) -> Option<u64> {
        self.last.as_ref().map(|last| last.time)
    }

    /// Takes `now` for a right time, because **the operator has looked at the
    /// clock**: [`MAX_CLOCK_STEP`] then counts from it. This is for a log that
    /// was silent for longer than that.
    ///
    /// It does not help if the last signature has a time that is too late. The
    /// witness must not sign an earlier one, so the operator waits, or makes a
    /// new witness with another name and key.
    pub const fn confirm_clock(&mut self, now: u64) {
        self.confirmed = now;
    }
}

/// A request whose checkpoint a known log signed. Whether it extends the last
/// one is **not** checked.
#[derive(Debug)]
pub struct Request {
    keys: Arc<Keys>,
    older_size: u64,
    path: Vec<Hash>,
    /// With the signatures of the log alone.
    note: SignedCheckpoint,
}

impl Request {
    /// The name of the log. It tells which [`Latest`] belongs to the request.
    #[must_use]
    pub fn origin(&self) -> &str {
        self.note.checkpoint().origin()
    }

    /// Checks that the checkpoint extends the `latest` one of the same log.
    /// `now` is the time of the signatures, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`Refusal::Conflict`], [`Refusal::EmptyTree`], [`Refusal::Fork`],
    /// [`Refusal::Path`], and [`Refusal::ClockBehind`] or
    /// [`Refusal::ClockAhead`], in this order. [`Refusal::WrongState`] before
    /// all if `latest` is not that of this log and this witness.
    pub fn check(self, latest: &mut Latest, now: u64) -> Result<Unsigned<'_>, Refusal> {
        let newer = self.note.checkpoint();
        if latest.origin != newer.origin() || !Arc::ptr_eq(&latest.keys, &self.keys) {
            return Err(Refusal::WrongState);
        }
        let last = latest.last.as_ref();
        let (size, root) = last.map_or((0, &EMPTY_ROOT), |last| {
            let checkpoint = last.note.checkpoint();
            (checkpoint.size(), checkpoint.root())
        });
        let is_fork = newer.size() == size && newer.root() != root;
        let fork = last
            .filter(|_| is_fork)
            .map(|last| Box::new(Fork { first: last.note.clone(), second: self.note.clone() }));
        if self.older_size != size {
            return Err(Refusal::Conflict { size, fork });
        }
        if newer.check_root().is_err() {
            return Err(Refusal::EmptyTree);
        }
        if let Some(fork) = fork {
            return Err(Refusal::Fork(fork));
        }
        if tree::verify_consistency(size, newer.size(), &self.path, root, newer.root()).is_err() {
            let is_suspect = size > 0 && newer.size() > size;
            return Err(Refusal::Path { suspect: is_suspect.then(|| Box::new(self.note)) });
        }
        // The time 0 is not one: an ML-DSA signature with it is not one of a
        // checkpoint.
        if now < last.map_or(1, |last| last.time) {
            return Err(Refusal::ClockBehind);
        }
        let step = last.map_or(0, |last| now.saturating_sub(last.time.max(latest.confirmed)));
        if now > MAX_TIME || step > MAX_CLOCK_STEP {
            return Err(Refusal::ClockAhead);
        }
        if let Some(last) = last.filter(|last| last.time == now && last.note.checkpoint() == newer)
        {
            let answer = last.note.lines_by(&self.keys.own);
            if answer.lines().count() == self.keys.own.len() {
                return Ok(Unsigned(Step::Again(answer)));
            }
        }
        Ok(Unsigned(Step::New(ToSign { latest, note: self.note, time: now })))
    }
}

/// What comes next.
#[derive(Debug)]
enum Step<T> {
    New(T),
    /// Nothing: this answer is stored already.
    Again(String),
}

/// A checkpoint that the witness may sign.
///
/// If it is the last one again, in the second in which it was signed, the
/// signatures would say nothing new. Then neither the function given to
/// [`sign`](Self::sign) nor the one given to [`Unstored::store`] is called, and
/// the answer is the one that is stored. So somebody who sends a public
/// checkpoint again and again costs one signature a second at most, and does
/// not keep the log from its answer.
#[derive(Debug)]
#[must_use = "the witness has not signed yet"]
pub struct Unsigned<'l>(Step<ToSign<'l>>);

#[derive(Debug)]
struct ToSign<'l> {
    latest: &'l mut Latest,
    note: SignedCheckpoint,
    time: u64,
}

impl<'l> Unsigned<'l> {
    /// Asks `sign` for the signature of each key of the witness over the bytes
    /// given, and checks it.
    ///
    /// # Errors
    ///
    /// The first error of `sign`, and [`Category::Signature`] if what it
    /// returns is not a signature by that key. The state is then unchanged.
    pub fn sign<E: From<Error>>(
        self,
        mut sign: impl FnMut(&KeyLine, &[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Unstored<'l>, E> {
        let ToSign { latest, mut note, time } = match self.0 {
            Step::New(new) => new,
            Step::Again(answer) => return Ok(Unstored(Step::Again(answer))),
        };
        for key in &latest.keys.own {
            let message = note.checkpoint().to_be_signed(key, time);
            let signature = sign(key, &message)?;
            key.key().verify_raw(&message, &signature)?;
            note.add_signature(key, time, &signature)?;
        }
        let answer = note.lines_by(&latest.keys.own);
        Ok(Unstored(Step::New(Signed { latest, last: Last { note, time }, answer })))
    }
}

/// A new state with the signatures of the witness, which **must not leave
/// before the state is stored**.
#[derive(Debug)]
#[must_use = "the answer comes after the new state is stored"]
pub struct Unstored<'l>(Step<Signed<'l>>);

struct Signed<'l> {
    latest: &'l mut Latest,
    last: Last,
    answer: String,
}

/// Without the signatures: they must not get into a log file either before the
/// state is stored.
impl fmt::Debug for Signed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signed")
            .field("checkpoint", self.last.note.checkpoint())
            .field("time", &self.last.time)
            .finish_non_exhaustive()
    }
}

impl Unstored<'_> {
    /// Gives `store` the new state as a text, and returns the body of the
    /// answer with the status 200.
    ///
    /// `store` has to replace the text of this log, and to return only when the
    /// new one is **synced to the disk**. [`Witness::latest`] reads it at the
    /// next start.
    ///
    /// # Errors
    ///
    /// That of `store`. There is no answer then, and the [`Latest`] in memory
    /// is unchanged. Which one the disk has, nobody knows: stop, and read it
    /// again.
    pub fn store<E>(self, store: impl FnOnce(&str) -> Result<(), E>) -> Result<String, E> {
        let Signed { latest, last, answer } = match self.0 {
            Step::New(new) => new,
            Step::Again(answer) => return Ok(answer),
        };
        store(&last.note.to_string())?;
        latest.last = Some(last);
        Ok(answer)
    }
}

/// The path under which a witness serves its newest checkpoint of the log
/// `origin`, to be put after its prefix for reading:
/// `/<hash of the origin>/checkpoint`.
#[must_use]
pub fn monitoring_path(origin: &str) -> String {
    let mut path = "/".to_owned();
    for byte in crypto::sha256(&[origin.as_bytes()]) {
        for digit in [byte >> 4, byte & 0xf] {
            path.push(char::from(b"0123456789abcdef"[usize::from(digit)]));
        }
    }
    path + "/checkpoint"
}
