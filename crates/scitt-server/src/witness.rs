// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A witness for the logs of other operators, by
//! [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0).
//!
//! What it signs is decided in [`scitt::witness`]. Here is what that leaves to
//! its caller: one state for each log, stored before an answer leaves, the
//! evidence, the clock, and the question to each log at the start whether the
//! state is an older copy.

mod ask;
mod store;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::body::{Bytes, Incoming};
use hyper::{Request, StatusCode};
use scitt::checkpoint::{KeyLine, SignedCheckpoint};
use scitt::policy::{self, Policy};
use scitt::tree::Hash;
use scitt::witness::{
    self as rules, Latest, MAX_CLOCK_STEP, MAX_REQUEST_LEN, Refusal as Decision, Served, StateError,
};
use tokio::task::JoinSet;

use crate::checkpoint::{Role, Signer};
use crate::files::{self, WriteLock};
use crate::http::{self, Answer, NOTE, Shared, Site, Unread};
use crate::metrics::{self, Counts, WitnessNumbers};
use crate::outgoing::{self, Address, Caller};
use crate::store::lock;
use crate::tls::Demands;
use crate::{Error, Refusal, service};
use ask::Shown;
use store::{MAX_SUSPECTS, Store};

/// The wait before a log that did not answer is asked again. It doubles each
/// time, up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// The time between two notices about the clock for one log.
const NOTICE_TIME: Duration = Duration::from_secs(60);

/// The longest file with logs, in bytes.
const MAX_LOGS_LEN: u64 = 262_144;

const START_PAGE: &str = "\
scitt-server witness: signs the checkpoints of the logs that it knows

It signs a checkpoint only if that extends the last one that it signed for the
same log. It does not see what is in a log, and does not judge it.

POST /add-checkpoint            a checkpoint with its proof, see c2sp.org/tlog-witness
GET  /{hash}/checkpoint         the last one signed of a log: {hash} is the SHA-256
                                of its name in lowercase hexadecimal

The public keys of this witness:

";

/// Makes the directory of a new witness: its private keys, a file with the
/// public ones, and an empty state. Returns the key lines that logs and users
/// need. `name` is that of the witness for ever, such as a domain name of its
/// operator with a path.
///
/// The key is one for ML-DSA-44 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).
/// With `with_classical` there is a second one for Ed25519, for logs and users
/// that do not know ML-DSA. **Whoever trusts that key trusts a classical
/// signature.**
///
/// # Errors
///
/// [`Error`] if the name has a wrong form, if the directory is not empty, or if
/// a file cannot be written. The directory can then hold a part of the files:
/// remove it.
pub fn init(directory: &Path, name: &str, with_classical: bool) -> Result<Vec<KeyLine>, Error> {
    let signer = Signer::generate(Role::Witness, name, with_classical)?;
    create(directory, &signer)?;
    Ok(signer.lines())
}

fn create(directory: &Path, signer: &Signer) -> Result<(), Error> {
    let keys = signer.lines();
    files::create_directory(directory)?;
    signer.write(directory)?;
    files::write_new(&directory.join(files::WITNESS_PUBLIC_KEYS), &text_of(&keys))?;
    Store::create(&directory.join(files::WITNESS_DATABASE), &keys)?;
    files::sync_directory(directory)
}

/// The key lines, each with a line feed.
fn text_of(keys: &[KeyLine]) -> String {
    keys.iter().map(ToString::to_string).fold(String::new(), |text, key| text + &key + "\n")
}

/// What a witness keeps of a log besides its last checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Evidence {
    /// The name of the log.
    pub origin: String,
    /// What the checkpoints show.
    pub kind: EvidenceKind,
    /// The signed checkpoints.
    pub notes: Vec<String>,
}

/// What an [`Evidence`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceKind {
    /// The log signed two checkpoints of one size with different roots: it
    /// showed two versions of itself. This is the first time that it did.
    Fork,
    /// The log signed the checkpoint, and it came with a wrong proof. **This
    /// proves nothing against the log**: anybody can send a good checkpoint so.
    Suspect,
    /// The witness signed the first checkpoint, and its state has only the
    /// second one, or none: the state is an older copy.
    OldCopy,
}

/// Reads the evidence in the directory of a witness, which can run meanwhile.
///
/// # Errors
///
/// [`Error`] if there is no witness, or if its state cannot be read.
pub fn evidence(directory: &Path) -> Result<Vec<Evidence>, Error> {
    store::evidence(&database(directory)?)
}

fn database(directory: &Path) -> Result<PathBuf, Error> {
    let path = directory.join(files::WITNESS_DATABASE);
    // An error of the file system says what it is.
    match path.metadata() {
        Ok(found) if found.is_file() => Ok(path),
        Ok(_) => Err(Error::new("it is not a file").within(&path.display().to_string())),
        Err(error) => Err(Error::file(&path)(error)),
    }
}

/// How a witness works with the logs that it knows.
#[derive(Debug, Clone, Default)]
pub struct WitnessOptions {
    confirm_clock: bool,
    authorities: Option<PathBuf>,
    demands: Demands,
    allow_http: bool,
}

impl WitnessOptions {
    /// Takes the clock of the machine for right, because the operator has
    /// looked at it. A log that was silent for more than 366 days is refused
    /// otherwise.
    #[must_use]
    pub const fn confirm_clock(mut self) -> Self {
        self.confirm_clock = true;
        self
    }

    /// Trusts only the certificate authorities in this PEM file when it asks a
    /// log, and not those of the system.
    #[must_use]
    pub fn authorities(mut self, file: &Path) -> Self {
        self.authorities = Some(file.to_owned());
        self
    }

    /// Asks logs over TLS without ML-KEM too, and over TLS 1.2.
    #[must_use]
    pub const fn allow_classical_tls(mut self) -> Self {
        self.demands.allow_classical = true;
        self
    }

    /// Demands that a log and all who vouch for its certificate sign with ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). A classical signature
    /// is then refused, before anything is sent. As far as we know no public
    /// authority issues such certificates, so this goes together with
    /// [`authorities`](Self::authorities).
    #[must_use]
    pub const fn require_post_quantum_certificate(mut self) -> Self {
        self.demands.post_quantum_certificate = true;
        self
    }

    /// Asks logs over plain HTTP too, on a loopback address only.
    #[must_use]
    pub const fn allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }
}

/// The time in seconds since 1970.
type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// A witness that is ready to sign. One process has its directory open at a
/// time.
pub struct Witness {
    rules: rules::Witness,
    signer: Signer,
    logs: Vec<Log>,
    /// The last checkpoints of logs that are no longer in the file, by the
    /// path at which they are served.
    kept: HashMap<String, Bytes>,
    state: Mutex<State>,
    caller: Caller,
    clock: Clock,
    start_page: Bytes,
    warnings: Vec<String>,
    /// The last field, so that it is given back after the database is closed.
    _lock: WriteLock,
}

impl fmt::Debug for Witness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Witness")
            .field("keys", &self.signer.lines())
            .field("logs", &self.logs)
            .finish_non_exhaustive()
    }
}

/// What does not change of a log, and its numbers.
#[derive(Debug)]
struct Log {
    origin: String,
    address: Option<Address>,
    /// The path at which its last checkpoint is served.
    path: String,
    numbers: WitnessNumbers,
}

/// What requests change, one at a time.
#[derive(Debug)]
struct State {
    store: Store,
    /// In the order of [`Witness::logs`].
    logs: Vec<LogState>,
}

#[derive(Debug)]
struct LogState {
    latest: Latest,
    /// The text of `latest` in the database, which the next one replaces.
    stored: Option<String>,
    standing: Standing,
    has_fork: bool,
    /// Size and root of the checkpoints with a wrong proof, oldest first.
    suspects: VecDeque<(u64, Hash)>,
    /// When the last of them was stored, by the clock of the signatures.
    last_suspect: Option<u64>,
    last_notice: Option<Instant>,
}

/// Whether the witness signs for a log (WIT-107).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    Signs,
    /// The log has not shown yet what it has of this witness.
    Unanswered,
    /// It has shown a newer signature of this witness than the state has.
    OldCopy,
}

/// A log of the file.
struct Known {
    origin: String,
    address: Option<Address>,
}

/// Reads the `log` lines of a file as in
/// [tlog-policy](https://c2sp.org/tlog-policy). A quorum is not needed, and has
/// no meaning here.
fn read_logs(path: &Path) -> Result<(Vec<KeyLine>, Vec<Known>), Error> {
    use std::io::Read as _;

    let place = path.display().to_string();
    let error = |text: String| Error::new(text).within(&place);
    let mut text = Vec::new();
    let file = std::fs::File::open(path).map_err(Error::file(path))?;
    file.take(MAX_LOGS_LEN + 1).read_to_end(&mut text).map_err(Error::file(path))?;
    // The rest of a file that was cut could be another URL, or more logs.
    if text.len() as u64 > MAX_LOGS_LEN {
        return Err(error(format!("the file is longer than {MAX_LOGS_LEN} bytes")));
    }
    let has_quorum = text
        .split(|byte| *byte == b'\n')
        .any(|line| line.trim_ascii_start().starts_with(b"quorum"));
    if !has_quorum {
        text.extend_from_slice(b"\nquorum none\n");
    }
    let policy = Policy::read(&text).map_err(|found| error(found.to_string()))?;
    let mut logs: Vec<Known> = Vec::new();
    for policy::Log { key, url, .. } in policy.logs() {
        let address = url.as_deref().map(Address::read).transpose();
        let address = address.map_err(|why| error(format!("the URL of {}: {why}", key.name())))?;
        match logs.iter_mut().find(|log| log.origin == key.name()) {
            Some(log) if log.address.is_some() && address.is_some() && log.address != address => {
                return Err(error(format!("{} has two URLs", key.name())));
            }
            Some(log) => log.address = log.address.take().or(address),
            None => logs.push(Known { origin: key.name().to_owned(), address }),
        }
    }
    if logs.is_empty() {
        return Err(error("there is no log in it".to_owned()));
    }
    Ok((policy.logs().iter().map(|log| log.key.clone()).collect(), logs))
}

/// Whether what the log serves was signed after the last checkpoint in the
/// state, or beside it.
fn is_newer(served: &Served, latest: &Latest) -> bool {
    let (Some(note), Some(time)) = (latest.note(), latest.time()) else { return true };
    let last = note.checkpoint();
    served.size > last.size()
        || served.time > time
        || (served.size == last.size() && served.root != *last.root())
}

impl Witness {
    /// Opens the witness that [`init`] made in `directory`, for the logs in the
    /// file `logs`: `log` lines as in
    /// [tlog-policy](https://c2sp.org/tlog-policy), at most 32.
    ///
    /// The last checkpoint of each log is read, and its signatures are checked.
    /// [`warnings`](Self::warnings) says what the operator has to know.
    ///
    /// # Errors
    ///
    /// [`Error`] if another process has the witness open, if anything in the
    /// directory cannot be read, if others than the owner can use a private key,
    /// if a log has the name or a key of the witness, or if a stored checkpoint
    /// does not verify with the keys in the file.
    pub fn open(directory: &Path, logs: &Path, options: &WitnessOptions) -> Result<Self, Error> {
        let database = database(directory)?;
        let lock = WriteLock::take(directory)?;
        let store = Store::open(&database)?;
        let keys = store.keys()?;
        let name = keys.first().map(|key| key.name().to_owned());
        let name = name.ok_or_else(|| Error::new("the witness has no key"))?;
        let signer = Signer::read(Role::Witness, directory, &name, &keys, None)?;
        let (log_keys, known) = read_logs(logs)?;
        let rules = rules::Witness::new(keys, log_keys)?;

        let mut stored: HashMap<String, String> = store.states()?.into_iter().collect();
        let (forks, old_copies) = (store.forks()?, store.old_copies()?);
        let mut suspects: HashMap<String, VecDeque<(u64, Hash)>> = HashMap::new();
        for (origin, size, root) in store.suspects()? {
            suspects.entry(origin).or_default().push_back((size, root));
        }
        let mut found = Vec::with_capacity(known.len());
        let mut states = Vec::with_capacity(known.len());
        for Known { origin, address } in known {
            let stored = stored.remove(&origin);
            let latest = match &stored {
                Some(note) => rules.latest(&origin, note.as_bytes()),
                None => rules.first(&origin),
            };
            let latest = latest.map_err(|error| {
                Error::new(format!(
                    "the last checkpoint that this witness signed for {origin} does not fit: \
                     {error}. Another log must not go on under this name"
                ))
            })?;
            let standing = if old_copies.contains(&origin) {
                Standing::OldCopy
            } else if address.is_some() {
                Standing::Unanswered
            } else {
                Standing::Signs
            };
            let state = LogState {
                latest,
                stored,
                standing,
                has_fork: forks.contains(&origin),
                suspects: suspects.remove(&origin).unwrap_or_default(),
                last_suspect: None,
                last_notice: None,
            };
            let path = rules::monitoring_path(&origin);
            let log = Log { origin, address, path, numbers: WitnessNumbers::default() };
            log.count(&state);
            found.push(log);
            states.push(state);
        }
        let kept = stored.into_iter().map(|(origin, note)| {
            // Its key is not known, so only the form can be checked. The rest
            // is checked when the log is back in the file.
            let read = SignedCheckpoint::read(note.as_bytes());
            if read.is_ok_and(|read| read.checkpoint().origin() == origin) {
                Ok((rules::monitoring_path(&origin), note.into()))
            } else {
                Err(Error::new(format!("the stored checkpoint of {origin} is damaged")))
            }
        });
        for log in &found {
            if !options.allow_http && log.address.as_ref().is_some_and(|url| !url.is_https()) {
                return Err(Error::new(format!(
                    "the URL of {} is not https. --allow-http-to-logs takes http, for loopback \
                     addresses only",
                    log.origin
                )));
            }
        }
        let caller = Caller::new(
            found.iter().filter_map(|log| log.address.as_ref()),
            options.authorities.as_deref(),
            options.demands,
            outgoing::Options {
                allow: "--allow-classical-tls-to-logs",
                require: "--require-post-quantum-certificate-of-logs",
            },
        )?;
        let mut witness = Self {
            start_page: (START_PAGE.to_owned() + &text_of(&signer.lines())).into(),
            kept: kept.collect::<Result<_, _>>()?,
            caller,
            rules,
            signer,
            logs: found,
            state: Mutex::new(State { store, logs: states }),
            // A clock before 1970 is behind every signature.
            clock: Box::new(|| service::now().unwrap_or(0)),
            warnings: Vec::new(),
            _lock: lock,
        };
        witness.warnings = witness.find_warnings(options)?;
        Ok(witness)
    }

    /// The public keys of the witness.
    #[must_use]
    pub fn keys(&self) -> Vec<KeyLine> {
        self.signer.lines()
    }

    /// The names of the logs, and the size of the last checkpoint that the
    /// witness signed for each, if there is one.
    ///
    /// # Errors
    ///
    /// [`Error`] if an earlier use of the witness panicked.
    pub fn logs(&self) -> Result<Vec<(&str, Option<u64>)>, Error> {
        let state = lock(&self.state)?;
        let size = |log: &LogState| log.latest.note().map(|note| note.checkpoint().size());
        let names = self.logs.iter().map(|log| log.origin.as_str());
        Ok(names.zip(state.logs.iter().map(size)).collect())
    }

    /// What the operator has to hear at each start.
    pub fn warnings(&self) -> impl Iterator<Item = &str> {
        self.warnings.iter().map(String::as_str)
    }

    /// Finds the warnings, and confirms the clock if `options` say so.
    fn find_warnings(&self, options: &WitnessOptions) -> Result<Vec<String>, Error> {
        let mut found = Vec::new();
        for key in self.signer.lines() {
            if !key.signature_type().is_post_quantum() {
                found.push(
                    "CLASSICAL WITNESS KEY: this witness signs with Ed25519 too. Whoever trusts \
                     that key trusts a classical signature."
                        .to_owned(),
                );
            }
        }
        let mut classical: Vec<&str> = self.rules.classical_logs().map(KeyLine::name).collect();
        classical.sort_unstable();
        classical.dedup();
        for origin in classical {
            found.push(format!(
                "CLASSICAL LOG: {origin} has no key for ML-DSA in the file of logs. Whoever breaks \
                 or steals its Ed25519 key can lead this witness to another log."
            ));
        }
        if options.demands.allow_classical {
            found.push(
                "CLASSICAL TLS TO LOGS ALLOWED: logs are asked for their checkpoints without a \
                 post-quantum key exchange too."
                    .to_owned(),
            );
        }
        for log in &self.logs {
            if log.address.as_ref().is_some_and(|url| !url.is_https()) {
                found.push(format!(
                    "PLAIN HTTP TO A LOG: {} is asked without TLS. While it is down, any program \
                     on this machine can take its port.",
                    log.origin
                ));
            }
        }
        let now = (self.clock)();
        if options.confirm_clock {
            found.push(format!(
                "CLOCK CONFIRMED: {now} seconds since 1970 is taken for the right time, however \
                 long a log was silent. Leave --confirm-clock out at the next start."
            ));
        }
        for note in self.kept.values() {
            let text = String::from_utf8_lossy(note);
            let origin = text.lines().next().unwrap_or_default();
            found.push(format!(
                "NOT IN THE FILE: this witness has signed for {origin}, which the file of logs does \
                 not have. Its state is kept."
            ));
        }
        let mut state = lock(&self.state)?;
        for (log, state) in self.logs.iter().zip(&mut state.logs) {
            let origin = &log.origin;
            if options.confirm_clock {
                state.latest.confirm_clock(now);
            }
            if let Some(time) = state.latest.time() {
                if now < time {
                    found.push(format!(
                        "CLOCK: the last signature for {origin} is {} seconds ahead of the clock. \
                         Nothing is signed for this log until the clock has passed it.",
                        time - now
                    ));
                } else if now - time > MAX_CLOCK_STEP && !options.confirm_clock {
                    found.push(format!("CLOCK: {}", clock_ahead(origin)));
                }
            }
            if state.has_fork {
                found.push(format!(
                    "FORK: {origin} has shown two versions of itself. See scitt-server witness \
                     evidence."
                ));
            }
            match state.standing {
                Standing::OldCopy => found.push(old_copy(origin)),
                Standing::Signs => found.push(format!(
                    "NOT ASKED: {origin} has no URL in the file of logs. If the state of this \
                     witness is an older copy, this log cannot show it."
                )),
                Standing::Unanswered => {}
            }
        }
        Ok(found)
    }

    /// Decides on the body of a request, and stores what has to be stored
    /// before the answer is returned. **An error stops the witness.**
    fn add_checkpoint(&self, body: &[u8]) -> Result<Answer, Error> {
        // Nothing is stored or counted for a log before its signature is
        // checked, and nobody waits for that.
        let request = match self.rules.read(body) {
            Ok(request) => request,
            Err(refusal) => return Ok(decision_answer(&refusal)),
        };
        let number = self.logs.iter().position(|log| log.origin == request.origin());
        let number = number.ok_or_else(|| Error::new("a known log has no state"))?;
        let log = &self.logs[number];

        let mut state = lock(&self.state)?;
        let State { store, logs } = &mut *state;
        store.usable()?;
        let state = &mut logs[number];
        // Read here, so that the times are in the order of the requests.
        let now = (self.clock)();
        let unsigned = match request.check(&mut state.latest, now) {
            Ok(unsigned) => unsigned,
            Err(refusal) => return log.refuse(state, store, &refusal, now),
        };
        match state.standing {
            Standing::Signs => {}
            Standing::Unanswered => return Ok(refuse(503, "no-answer", NO_ANSWER)),
            Standing::OldCopy => return Ok(refuse(503, "old-copy", OLD_COPY)),
        }
        let mut is_new = false;
        let unstored = unsigned.sign(|key, message| {
            is_new = true;
            self.signer.sign_with(key, message)
        })?;
        let old = &mut state.stored;
        let answer = unstored.store(|note| {
            store.store(&log.origin, old.as_deref(), note)?;
            *old = Some(note.to_owned());
            Ok::<_, Error>(())
        })?;
        if is_new {
            log.numbers.signed.fetch_add(1, Relaxed);
            log.count(state);
        }
        Ok(http::respond(StatusCode::OK, NOTE, answer))
    }

    /// The last checkpoint of a log, by the path at which it is served.
    fn last_checkpoint(&self, path: &str) -> Result<Option<Bytes>, Error> {
        if let Some(number) = self.logs.iter().position(|log| log.path == path) {
            let state = lock(&self.state)?;
            state.store.usable()?;
            return Ok(state.logs[number].latest.note().map(|note| note.to_string().into()));
        }
        Ok(self.kept.get(path).cloned())
    }

    /// Takes what a log has shown (WIT-107). Returns why it has to be asked
    /// again, or `None` if it is settled whether the witness signs for it.
    fn settle(&self, number: usize, shown: Shown) -> Result<Option<String>, Error> {
        let log = &self.logs[number];
        let mut state = lock(&self.state)?;
        let State { store, logs } = &mut *state;
        store.usable()?;
        let state = &mut logs[number];
        let Shown { checkpoints, mut missing } = shown;
        let mut has_ours = false;
        for note in &checkpoints {
            match self.rules.read_served(&log.origin, note) {
                Ok(served) if is_newer(&served, &state.latest) => {
                    store.keep_newer(&log.origin, &String::from_utf8_lossy(note))?;
                    state.standing = Standing::OldCopy;
                    log.count(state);
                    eprintln!("scitt-server: {}", old_copy(&log.origin));
                    return Ok(None);
                }
                Ok(_) => has_ours = true,
                // Another witness can have signed it, or nobody.
                Err(StateError::NotOurs) => {}
                Err(error) => missing = Some(format!("what it serves cannot be used: {error}")),
            }
        }
        if checkpoints.is_empty() && missing.is_none() && state.latest.note().is_some() {
            missing = Some("it shows no checkpoint, but this witness has signed one".to_owned());
        }
        if missing.is_none() {
            if !has_ours && state.latest.note().is_some() {
                eprintln!(
                    "scitt-server: NOT SHOWN: {} shows its checkpoint without a signature of this \
                     witness, which has signed for it. If the state of this witness is an older \
                     copy, this log does not show it. It is signed for all the same.",
                    log.origin
                );
            }
            state.standing = Standing::Signs;
            log.count(state);
        }
        Ok(missing)
    }

    /// Asks a log until it is settled whether the witness signs for it.
    async fn ask(shared: Arc<Shared<Self>>, number: usize) {
        let (mut wait, mut last) = (FIRST_WAIT, String::new());
        loop {
            let witness = &shared.site;
            let Some(address) = &witness.logs[number].address else { return };
            let shown = ask::ask(address, &witness.caller).await;
            let settling = Arc::clone(&shared);
            let settled =
                tokio::task::spawn_blocking(move || settling.site.settle(number, shown)).await;
            let why = match settled {
                Ok(Ok(None)) => return,
                Ok(Ok(Some(why))) => why,
                Ok(Err(error)) => return shared.stop(error),
                Err(_) => return shared.stop(Error::new("a question to a log panicked")),
            };
            if why != last {
                eprintln!(
                    "scitt-server: NO ANSWER: {} has not shown its checkpoint: {why}. Nothing is \
                     signed for this log until it does. It is asked again.",
                    witness.logs[number].origin
                );
                last = why;
            }
            tokio::time::sleep(wait).await;
            wait = (2 * wait).min(LONGEST_WAIT);
        }
    }
}

const NO_ANSWER: &str = "the log has not shown its checkpoint to this witness since its start\n";
const OLD_COPY: &str = "this witness has lost a part of its state and signs no more for the log\n";

fn old_copy(origin: &str) -> String {
    format!(
        "OLD COPY: {origin} has shown a newer signature of this witness than the state has. The \
         state is an older copy, or another process signs with the same key. Nothing is signed for \
         this log any more: make a new witness with another name."
    )
}

fn clock_ahead(origin: &str) -> String {
    format!(
        "the last signature for {origin} is more than 366 days behind the clock, or the clock is \
         after the year 9999. Nothing is signed for this log. If the clock is right, start once \
         with --confirm-clock."
    )
}

/// An answer in plain text, counted under `word`.
fn refuse(status: u16, word: &str, text: &'static str) -> Answer {
    http::refusal_answer(status, NOTE, text, word)
}

/// The answer that the rules give to a request that is refused.
fn decision_answer(refusal: &Decision) -> Answer {
    let word = match refusal {
        Decision::TooLong => "length",
        Decision::Malformed(_) => "form",
        Decision::UnknownLog => "unknown-log",
        Decision::Signature => "signature",
        Decision::Conflict { .. } => "size",
        Decision::EmptyTree => "empty-tree",
        Decision::Fork(_) => "fork",
        Decision::Path { .. } => "proof",
        Decision::ClockBehind | Decision::ClockAhead => "clock",
        _ => "other",
    };
    http::refusal_answer(refusal.status(), refusal.content_type(), refusal.body(), word)
}

impl Log {
    /// Lets the numbers say what the state says.
    fn count(&self, state: &LogState) {
        let numbers = &self.numbers;
        let size = state.latest.note().map_or(0, |note| note.checkpoint().size());
        numbers.size.store(size, Relaxed);
        numbers.time.store(state.latest.time().unwrap_or(0), Relaxed);
        numbers.fork_kept.store(state.has_fork, Relaxed);
        numbers.suspects.store(state.suspects.len() as u64, Relaxed);
        numbers.unanswered.store(state.standing == Standing::Unanswered, Relaxed);
        numbers.old_copy.store(state.standing == Standing::OldCopy, Relaxed);
    }

    /// Keeps what a refusal hands over (WIT-108), and answers it.
    fn refuse(
        &self,
        state: &mut LogState,
        store: &mut Store,
        refusal: &Decision,
        now: u64,
    ) -> Result<Answer, Error> {
        if let Some(fork) = refusal.fork() {
            self.numbers.forks.fetch_add(1, Relaxed);
            if !state.has_fork {
                store.keep_fork(&self.origin, fork)?;
                state.has_fork = true;
                eprintln!(
                    "scitt-server: FORK: {} has shown two versions of itself. See scitt-server \
                     witness evidence.",
                    self.origin
                );
            }
        }
        if let Some(suspect) = refusal.suspect() {
            let checkpoint = suspect.checkpoint();
            let found = (checkpoint.size(), *checkpoint.root());
            if !state.suspects.contains(&found) {
                // Anybody can send these. Each costs a sync of the disk, on
                // which every log waits.
                if state.last_suspect == Some(now) {
                    let text = "too many checkpoints with a wrong proof\n";
                    return Ok(refuse(429, "too-many", text));
                }
                store.keep_suspect(suspect)?;
                state.last_suspect = Some(now);
                state.suspects.push_back(found);
                if state.suspects.len() > MAX_SUSPECTS {
                    state.suspects.pop_front();
                }
            }
        }
        self.count(state);
        if matches!(refusal, Decision::ClockBehind | Decision::ClockAhead)
            && state.last_notice.is_none_or(|last| last.elapsed() >= NOTICE_TIME)
        {
            state.last_notice = Some(Instant::now());
            let why = match (refusal, state.latest.time()) {
                (Decision::ClockAhead, _) => clock_ahead(&self.origin),
                (_, Some(time)) => format!(
                    "the clock is at {now} seconds since 1970, behind the last signature for {} at \
                     {time}. Nothing is signed for this log until the clock has passed it.",
                    self.origin
                ),
                (_, None) => "the clock is at or before the start of 1970.".to_owned(),
            };
            eprintln!("scitt-server: CLOCK: {why}");
        }
        Ok(decision_answer(refusal))
    }
}

impl Site for Witness {
    const FAILED: &'static str =
        "storage: the witness could not store its state, and gives no signature";

    fn refuse(refusal: Refusal) -> Answer {
        let text = format!("{}\n", refusal.detail());
        http::refusal_answer(refusal.status(), NOTE, text, refusal.word())
    }

    fn metrics(&self, counts: &Counts, queue: usize) -> String {
        let logs = self.logs.iter().map(|log| (log.origin.as_str(), &log.numbers));
        metrics::witness_text(logs, counts, queue)
    }

    async fn route(shared: Arc<Shared<Self>>, request: Request<Incoming>) -> Answer {
        let path = request.uri().path().to_owned();
        let is_checkpoint =
            path.len() == "/".len() + 64 + "/checkpoint".len() && path.ends_with("/checkpoint");
        let allowed = match path.as_str() {
            "/add-checkpoint" => "POST",
            "/" => "GET, HEAD",
            _ if is_checkpoint => "GET, HEAD",
            _ => return Self::refuse(not_found("path: there is nothing at this address")),
        };
        if let Err(answer) = http::check_method::<Self>(request.method(), allowed) {
            return answer;
        }
        if path == "/" {
            return http::respond(StatusCode::OK, NOTE, shared.site.start_page.clone());
        }
        let client = shared.client(&request);
        if is_checkpoint {
            return shared
                .with_storage(client, move |witness| {
                    Ok(match witness.last_checkpoint(&path)? {
                        Some(note) => http::log_file(NOTE, note, false),
                        None => Self::refuse(not_found(
                            "checkpoint: this witness has signed none of a log with this hash",
                        )),
                    })
                })
                .await;
        }
        if http::is_longer(&request, MAX_REQUEST_LEN) {
            return decision_answer(&Decision::TooLong);
        }
        match http::read_body(request, MAX_REQUEST_LEN, shared.read_time).await {
            Ok(body) => {
                shared.with_storage(client, move |witness| witness.add_checkpoint(&body)).await
            }
            Err(Unread::TooLong) => decision_answer(&Decision::TooLong),
            Err(Unread::Broken) => refuse(400, "form", "the request has no whole body\n"),
            Err(Unread::Late) => refuse(408, "time", "the request did not arrive in time\n"),
        }
    }

    /// Asks each log for its checkpoint (WIT-107).
    async fn beside(shared: &Arc<Shared<Self>>) {
        let standings = lock(&shared.site.state)
            .map(|state| state.logs.iter().map(|log| log.standing).collect::<Vec<_>>());
        let standings = match standings {
            Ok(standings) => standings,
            Err(error) => return shared.stop(error),
        };
        let mut questions = JoinSet::new();
        for (number, standing) in standings.into_iter().enumerate() {
            if standing == Standing::Unanswered {
                questions.spawn(Self::ask(Arc::clone(shared), number));
            }
        }
        while questions.join_next().await.is_some() {}
        std::future::pending::<()>().await;
    }
}

fn not_found(detail: &'static str) -> Refusal {
    Refusal::new(404, "Not Found", detail)
}
