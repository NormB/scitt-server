// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The witnesses of the log: sends them its checkpoints by
//! [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0), keeps their signatures,
//! and stops the log if one shows a state that it does not have.
//!
//! The witness of this program, for the logs of others, is in
//! [`witness`](crate::witness).

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use hyper::body::Bytes;
use scitt::checkpoint::{
    Cosignature, KeyLine, SignedCheckpoint, add_checkpoint_request, read_conflict,
};
use scitt::policy::Policy as WitnessPolicy;
use scitt::witness::monitoring_path;
use tokio::task::JoinSet;

use crate::checkpoint;
use crate::http::Shared;
use crate::metrics::{CosignerNumbers, WitnessState};
use crate::outgoing::{self, Address, Caller, TIME};
use crate::policy::{self, Rules};
use crate::store::{Standing, Store};
use crate::tls::Demands;
use crate::{Error, Service, service};

/// The longest wait before a witness is asked again while the log does not grow.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// The time between two notices about one witness.
const NOTICE_TIME: Duration = Duration::from_secs(60);

/// The time between two warnings that the quorum is missing.
const WARNING_TIME: Duration = Duration::from_secs(3600);

/// How the log reaches the witnesses that its policy names.
#[derive(Debug, Clone)]
pub struct WitnessAccess {
    authorities: Option<PathBuf>,
    demands: Demands,
    allow_http: bool,
    /// Pairs of a URL in the policy and the one where that witness shows
    /// checkpoints.
    monitoring: Vec<(String, String)>,
    pub(crate) interval: Duration,
    pub(crate) quorum_limit: Duration,
}

impl Default for WitnessAccess {
    fn default() -> Self {
        Self {
            authorities: None,
            demands: Demands::default(),
            allow_http: false,
            monitoring: Vec::new(),
            interval: Duration::from_secs(10),
            quorum_limit: Duration::from_secs(600),
        }
    }
}

impl WitnessAccess {
    /// Trusts only the certificate authorities in this PEM file, and not those of
    /// the system.
    #[must_use]
    pub fn authorities(mut self, file: &Path) -> Self {
        self.authorities = Some(file.to_owned());
        self
    }

    /// Connects over TLS without ML-KEM too, and over TLS 1.2.
    #[must_use]
    pub const fn allow_classical_tls(mut self) -> Self {
        self.demands.allow_classical = true;
        self
    }

    /// Demands that a witness and all who vouch for its certificate sign with ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). A classical signature
    /// is then refused, before anything is sent. As far as we know no public
    /// authority issues such certificates, so this goes together with
    /// [`authorities`](Self::authorities).
    #[must_use]
    pub const fn require_post_quantum_certificate(mut self) -> Self {
        self.demands.post_quantum_certificate = true;
        self
    }

    /// Asks a witness that has an `http` URL too. That URL has to have a loopback
    /// address all the same.
    #[must_use]
    pub const fn allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }

    /// The witness that has the URL `submission` in the policy shows the
    /// checkpoints that it signed at `monitoring`. Without this it is the same
    /// URL.
    #[must_use]
    pub fn monitoring(mut self, submission: &str, monitoring: &str) -> Self {
        self.monitoring.push((submission.to_owned(), monitoring.to_owned()));
        self
    }

    /// The shortest time between two checkpoints that are sent to a witness: 10
    /// seconds without this.
    #[must_use]
    pub const fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Warns if no checkpoint gets a quorum for longer than this while the log has
    /// newer entries. Without this it is 10 minutes.
    #[must_use]
    pub const fn quorum_limit(mut self, limit: Duration) -> Self {
        self.quorum_limit = limit;
        self
    }
}

/// Everybody whom the log asks at one URL: a witness, which can have two keys.
#[derive(Debug)]
struct Peer {
    /// For the operator.
    name: String,
    keys: Vec<KeyLine>,
    /// Of each key.
    numbers: Vec<CosignerNumbers>,
    /// How often it was asked for a signature and gave none that can be used.
    failures: AtomicU64,
    submission: Address,
    monitoring: Address,
    /// The size that it signed last, as far as the log knows.
    signed: AtomicU64,
    /// What it has shown of this log since the start.
    shown: Mutex<Known>,
    /// What the operator read last about it, and when.
    notice: Mutex<Option<(String, Instant)>>,
}

/// What is known since the start of what a witness has of this log.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Known {
    Nothing,
    /// An older checkpoint of the log, or none.
    Older,
    /// The checkpoint that was the newest at the start, signed with these keys.
    Newest(Vec<KeyLine>),
}

/// The witnesses of the policy in force.
#[derive(Debug)]
pub(crate) struct Cosigners {
    origin: String,
    policy: WitnessPolicy,
    /// The keys of the log. The one for ML-DSA is the first.
    log: Vec<KeyLine>,
    peers: Vec<Arc<Peer>>,
    /// The keys of witnesses without a URL, which can sign all the same if they
    /// had one before.
    others: Vec<(KeyLine, CosignerNumbers)>,
    pub(crate) access: WitnessAccess,
    caller: Option<Arc<Caller>>,
    warnings: Vec<String>,
    /// The size of the checkpoint that was sent last to all, and when.
    sent: Mutex<Option<(u64, Instant)>>,
    /// Receipts wait for them.
    receipts_wait: bool,
}

/// What a witness has of this log: a checkpoint, or nothing.
type Shown = Option<Bytes>;

/// What each witness has, or why it is not known.
type Answers = Vec<Result<Shown, String>>;

/// What follows from that.
#[derive(Debug)]
enum Verdict {
    /// It has this checkpoint of the log, or none.
    Fits(Option<SignedCheckpoint>),
    /// It has a checkpoint that this log signed and does not have.
    Contradicts,
    /// It has to be asked again.
    Unusable(String),
}

/// The longest time after which a client is told to ask again for a receipt.
const LONGEST_RETRY: u64 = 60;

/// `sent` says of the last checkpoint whether it covers the entry, and how long
/// ago it was sent.
///
/// If the next one has to wait, each client is told the whole interval and not the
/// rest of it: those who come one after the other then ask one after the other,
/// and not all at once. `missing` is the time without a quorum. It counts when it
/// is longer than healthy witnesses need.
fn seconds_to_wait(sent: Option<(bool, Duration)>, interval: Duration, missing: Duration) -> u64 {
    let least = match sent {
        Some((true, ago)) => ago,
        Some((false, ago)) if ago < interval => interval,
        _ => Duration::ZERO,
    };
    let time = if missing > interval + TIME { least.max(missing) } else { least };
    let seconds = u64::try_from(time.as_millis().div_ceil(1000)).unwrap_or(LONGEST_RETRY);
    seconds.clamp(1, LONGEST_RETRY)
}

fn failure(why: impl Into<String>) -> Result<(), String> {
    Err(why.into())
}

impl Cosigners {
    pub(crate) fn new(rules: &Rules) -> Result<Self, Error> {
        let mut peers: Vec<Peer> = Vec::new();
        let mut others = Vec::new();
        for witness in rules.policy.witnesses().witnesses() {
            let key = witness.key.clone();
            let Some(url) = &witness.url else {
                others.push((key, CosignerNumbers::default()));
                continue;
            };
            let address = Address::read(url).map_err(Error::new)?;
            if let Some(peer) = peers.iter_mut().find(|peer| peer.submission == address) {
                if !peer.keys.iter().any(|other| other.name() == key.name()) {
                    peer.name = format!("{}, {}", peer.name, key.name());
                }
                peer.keys.push(key);
                peer.numbers.push(CosignerNumbers::default());
                continue;
            }
            peers.push(Peer {
                name: key.name().to_owned(),
                keys: vec![key],
                numbers: vec![CosignerNumbers::default()],
                failures: AtomicU64::new(0),
                monitoring: address.clone(),
                submission: address,
                signed: AtomicU64::new(0),
                shown: Mutex::new(Known::Nothing),
                notice: Mutex::new(None),
            });
        }
        let mut warnings = policy::quorum_warnings(rules.policy.witnesses());
        let receipts_wait = rules.policy.receipt_after_quorum();
        if receipts_wait {
            warnings.push(
                "RECEIPTS WAIT FOR WITNESSES: no statement gets a receipt before enough witnesses \
                 have signed a checkpoint with its entry."
                    .to_owned(),
            );
        }
        Ok(Self {
            origin: rules.policy.origin().to_owned(),
            policy: rules.policy.witnesses().clone(),
            log: rules.keys.checkpoint.clone(),
            peers: peers.into_iter().map(Arc::new).collect(),
            others,
            access: WitnessAccess::default(),
            caller: None,
            warnings,
            sent: Mutex::new(None),
            receipts_wait,
        })
    }

    /// Whether there is somebody to ask.
    pub(crate) const fn can_ask(&self) -> bool {
        !self.peers.is_empty()
    }

    /// In how many seconds a client should ask again for the receipt of the entry
    /// at `index`, if no checkpoint got a quorum for the time `missing`.
    pub(crate) fn retry_after(&self, index: u64, missing: Duration) -> u64 {
        let sent = self.sent.lock().map_or(None, |sent| *sent);
        let sent = sent.map(|(size, start)| (size > index, start.elapsed()));
        seconds_to_wait(sent, self.access.interval, missing)
    }

    /// Before anybody is asked.
    pub(crate) fn set_access(&mut self, access: &WitnessAccess) -> Result<(), Error> {
        for (submission, monitoring) in &access.monitoring {
            let read = |url: &str| {
                Address::read(url).map_err(|why| Error::new(why).within("--witness-monitoring"))
            };
            let (submission_address, monitoring) = (read(submission)?, read(monitoring)?);
            let mut peers = self.peers.iter_mut().filter_map(Arc::get_mut);
            let peer = peers.find(|peer| peer.submission == submission_address);
            let peer = peer.ok_or_else(|| {
                Error::new(format!("the policy has no witness with the URL {submission:?}"))
            })?;
            self.warnings.push(format!(
                "MONITORING ADDRESS: {} is asked for its checkpoints at another address than the \
                 signed policy has.",
                peer.name
            ));
            peer.monitoring = monitoring;
        }
        if access.demands.allow_classical {
            self.warnings.push(
                "CLASSICAL TLS TO WITNESSES ALLOWED: witnesses are asked without a post-quantum \
                 key exchange too."
                    .to_owned(),
            );
        }
        if access.allow_http {
            self.warnings.push(
                "HTTP TO WITNESSES ALLOWED: witnesses on this machine are asked without TLS \
                 too."
                    .to_owned(),
            );
        }
        self.access = access.clone();
        self.caller = Some(self.new_caller()?);
        Ok(())
    }

    fn new_caller(&self) -> Result<Arc<Caller>, Error> {
        let is_plain =
            |peer: &&Arc<Peer>| !(peer.submission.is_https() && peer.monitoring.is_https());
        if !self.access.allow_http
            && let Some(peer) = self.peers.iter().find(is_plain)
        {
            return Err(Error::new(format!(
                "the URL of the witness {} is not https: --allow-http-to-witnesses allows \
                 that",
                peer.name
            )));
        }
        let addresses = self.peers.iter().flat_map(|peer| [&peer.submission, &peer.monitoring]);
        let caller = Caller::new(
            addresses,
            self.access.authorities.as_deref(),
            self.access.demands,
            outgoing::Options {
                allow: "--allow-classical-tls-to-witnesses",
                require: "--require-post-quantum-certificate-of-witnesses",
            },
        );
        caller.map(Arc::new)
    }

    fn caller(&self) -> Result<Arc<Caller>, Error> {
        self.caller.as_ref().map_or_else(|| self.new_caller(), |caller| Ok(Arc::clone(caller)))
    }

    /// What the operator has to hear at each start.
    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Takes the witnesses and what they have signed from the log.
    pub(crate) fn load(&self, store: &mut Store, rules: &Rules) -> Result<(), Error> {
        store.set_witnesses(rules, &self.log[0], |found, size| self.count(found, size))
    }

    /// The numbers of all keys.
    fn numbers(&self) -> impl Iterator<Item = (&KeyLine, &CosignerNumbers, u64)> {
        let of_peer = |peer: &'_ Arc<Peer>| peer.failures.load(Relaxed);
        let peers = self.peers.iter().flat_map(move |peer| {
            let failures = of_peer(peer);
            peer.keys.iter().zip(&peer.numbers).map(move |(key, numbers)| (key, numbers, failures))
        });
        peers.chain(self.others.iter().map(|(key, numbers)| (key, numbers, 0)))
    }

    fn count(&self, found: &Cosignature, size: u64) {
        if let Some(peer) = self.peers.iter().find(|peer| peer.keys.contains(&found.witness)) {
            peer.signed.fetch_max(size, Relaxed);
        }
        let mut all = self.numbers();
        if let Some((_, numbers, _)) = all.find(|(key, ..)| **key == found.witness)
            && numbers.size.load(Relaxed) <= size
        {
            numbers.size.store(size, Relaxed);
            numbers.time.store(found.time, Relaxed);
        }
    }

    /// For the metrics; `None` if the policy names no witness.
    pub(crate) fn state(&self, standing: &Standing) -> Option<WitnessState<'_>> {
        let id = |key: &KeyLine| {
            let line = key.to_string();
            line.split('+').nth(1).unwrap_or_default().to_owned()
        };
        let keys: Vec<_> = self
            .numbers()
            .map(|(key, numbers, failures)| (key.name(), id(key), numbers, failures))
            .collect();
        (!keys.is_empty()).then(|| WitnessState {
            keys,
            are_asked: matches!(standing, Standing::Unasked(_)),
            contradict: self.has_contradiction(standing),
            waiting: None,
        })
    }

    /// Whether a witness has shown what the log does not have. The anchor file
    /// says so before anybody is asked.
    fn has_contradiction(&self, standing: &Standing) -> bool {
        matches!(standing, Standing::Contradicted(_))
            && self.peers.iter().any(|peer| peer.has_shown())
    }

    /// Asks every witness once for the checkpoint that it signed last. This takes
    /// no longer than one answer may.
    async fn ask_all(&self, caller: &Arc<Caller>) -> Result<Answers, Error> {
        let mut questions = JoinSet::new();
        for (number, peer) in self.peers.iter().enumerate() {
            let (peer, caller) = (Arc::clone(peer), Arc::clone(caller));
            let path = monitoring_path(&self.origin);
            questions.spawn(async move { (number, peer.ask(&caller, &path).await) });
        }
        let mut answers: Vec<_> = self.peers.iter().map(|_| Err(String::new())).collect();
        while let Some(done) = questions.join_next().await {
            let (number, answer) =
                done.map_err(|_| Error::new("a question to a witness panicked"))?;
            answers[number] = answer;
        }
        Ok(answers)
    }

    /// Asks every witness, and waits for the answers.
    pub(crate) fn ask(&self) -> Result<Answers, Error> {
        let caller = self.caller()?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        let runtime = runtime.map_err(|error| Error::new(format!("threads: {error}")))?;
        let answers = runtime.block_on(self.ask_all(&caller));
        // A name server that does not answer must not hold this up.
        runtime.shutdown_background();
        answers
    }

    /// Lets the log go on if nothing speaks against that (SRV-703, SRV-704).
    pub(crate) fn settle(
        &self,
        store: &mut Store,
        anchor: &Path,
        answers: &[Result<Shown, String>],
    ) -> Result<(), Error> {
        let mut verdicts = Vec::with_capacity(answers.len());
        for (peer, answer) in self.peers.iter().zip(answers) {
            let verdict = self.judge(store, anchor, peer, answer)?;
            if let Verdict::Unusable(why) = &verdict {
                peer.notify(&format!(
                    "it has not shown what it signed for this log: {why}. It is asked again. If \
                     it knows a newer state, this start does not know it yet"
                ));
            }
            if matches!(verdict, Verdict::Contradicts) {
                return Ok(());
            }
            verdicts.push((peer, verdict));
        }
        store.settle(anchor, self.confirm())?;
        for (peer, verdict) in verdicts {
            if let Verdict::Fits(Some(shown)) = verdict {
                self.keep(store, peer, &shown)?;
            }
        }
        Ok(())
    }

    /// Whether the witnesses have shown enough to take the log for the newest
    /// state without the anchor file, or who is missing (SRV-704).
    ///
    /// One alone is not enough: it can be slow, and know as little as an older
    /// copy of the log.
    fn confirm(&self) -> Result<(), String> {
        let known: Vec<_> = self.peers.iter().map(|peer| (peer, peer.known())).collect();
        let signed: Vec<&KeyLine> = known
            .iter()
            .filter_map(
                |(_, known)| if let Known::Newest(keys) = known { Some(keys) } else { None },
            )
            .flatten()
            .collect();
        let is_needed = !self.policy.is_enough(|_| false);
        let is_enough = if is_needed {
            self.policy.is_enough(|witness| signed.contains(&&witness.key))
        } else {
            // One that shows nothing can know more than this copy of the log.
            known.iter().all(|(_, known)| matches!(known, Known::Newest(_)))
        };
        if is_enough {
            return Ok(());
        }
        let names = |which: fn(&Known) -> bool| {
            let names = known.iter().filter(|(_, known)| which(known));
            names.map(|(peer, _)| peer.name.as_str()).collect::<Vec<_>>().join(", ")
        };
        let mut why = "Too few witnesses have shown that the newest checkpoint here is the last \
            that they signed"
            .to_owned();
        for (names, what) in [
            (names(|known| *known == Known::Nothing), "gave no answer that can be used"),
            (names(|known| *known == Known::Older), "showed an older checkpoint, or none"),
        ] {
            if !names.is_empty() {
                why = format!("{why}; {what}: {names}");
            }
        }
        Err(format!(
            "{why}. The log goes on when enough of them do. If this is the newest state for \
             certain, stop it and sign what `override next` gives"
        ))
    }

    /// Decides what follows from the checkpoint that a witness shows (SRV-605).
    fn judge(
        &self,
        store: &mut Store,
        anchor: &Path,
        peer: &Peer,
        answer: &Result<Shown, String>,
    ) -> Result<Verdict, Error> {
        let unusable = |why: &str| Ok(Verdict::Unusable(why.to_owned()));
        let note = match answer {
            Err(why) => return unusable(why),
            Ok(None) if peer.has_signed(1) => {
                return unusable("it shows no checkpoint, and the log has one that it signed");
            }
            Ok(None) => {
                peer.set_known(Known::Older);
                return Ok(Verdict::Fits(None));
            }
            Ok(Some(note)) => note,
        };
        let shown = match SignedCheckpoint::read(note) {
            Ok(shown) if shown.checkpoint().origin() == self.origin => shown,
            Ok(_) => return unusable("it shows a checkpoint of another log"),
            Err(error) => return unusable(&format!("it shows no checkpoint: {error}")),
        };
        // Each key alone: a wrong line beside a good one must hide nothing.
        let is_by = |key: &KeyLine| shown.verify(std::slice::from_ref(key), &[]).is_ok();
        let is_post_quantum = is_by(&self.log[0]);
        if !is_post_quantum && !self.log[1..].iter().any(is_by) {
            return unusable("what it shows is not signed by a key of this log");
        }
        let (size, root) = (shown.checkpoint().size(), shown.checkpoint().root());
        let why = if size > store.size() {
            format!(
                "the witness {} shows a checkpoint of {size} entries that this log signed, and the \
                 log has {}: entries are lost, this is an older copy",
                peer.name,
                store.size()
            )
        } else if store.root_at(size)? != *root {
            format!(
                "the witness {} shows another checkpoint of {size} entries that this log signed: \
                 there are two versions of it",
                peer.name
            )
        } else {
            // Each key alone here too.
            let signs = |key: &&KeyLine| {
                let found = shown.verify(&self.log[..], std::slice::from_ref(*key));
                found.is_ok_and(|found| !found.cosignatures().is_empty())
            };
            let keys: Vec<KeyLine> = peer.keys.iter().filter(signs).cloned().collect();
            if keys.is_empty() {
                return unusable("it shows a checkpoint of this log without its own signature");
            }
            let is_newest = size == store.size();
            peer.set_known(if is_newest { Known::Newest(keys) } else { Known::Older });
            peer.signed.store(size, Relaxed);
            return Ok(Verdict::Fits(Some(shown)));
        };
        peer.set_known(Known::Older);
        eprintln!("scitt-server: READ-ONLY: {why}. Nothing is registered any more.");
        // One with Ed25519 alone stops the log as long as a witness shows it, and
        // not for good: that key can be broken or stolen without the other one.
        let for_good = is_post_quantum.then_some((size, root));
        if let Err(error) = store.contradict(why, for_good, anchor, service::now()?)? {
            eprintln!("scitt-server: the anchor file did not get a line about it: {error}");
        }
        let evidence = checkpoint::of_log_alone(&shown).unwrap_or(shown).to_string();
        let evidence = evidence.replace(|c: char| c.is_control() && c != '\n', "?");
        eprintln!("The checkpoint, which is evidence:\n\n{evidence}");
        Ok(Verdict::Contradicts)
    }

    /// Keeps the signatures on a checkpoint that a witness shows, and that fits.
    /// They can be missing here if its answer to the log was lost.
    fn keep(&self, store: &mut Store, peer: &Peer, shown: &SignedCheckpoint) -> Result<(), Error> {
        let size = shown.checkpoint().size();
        let is_old = |key: &CosignerNumbers| key.size.load(Relaxed) >= size;
        if store.standing()? != Standing::Confirmed || peer.numbers.iter().any(is_old) {
            return Ok(());
        }
        // Two batches of one copy can have become one of the other: then the log
        // has no checkpoint of this size.
        if store.checkpoint(Some(size))?.is_none() {
            return Ok(());
        }
        let text = shown.to_string();
        let lines = text.rsplit_once("\n\n").map_or("", |(_, lines)| lines);
        // What cannot be used is asked for again.
        let _ = self.cosign(store, peer, size, lines.as_bytes())?;
        Ok(())
    }

    fn cosign(
        &self,
        store: &mut Store,
        peer: &Peer,
        size: u64,
        lines: &[u8],
    ) -> Result<Result<(), String>, Error> {
        let goes_back = |found: &Cosignature| {
            let mut keys = peer.keys.iter().zip(&peer.numbers);
            let numbers = keys.find(|(key, _)| **key == found.witness).map(|(_, numbers)| numbers);
            numbers.is_some_and(|last| {
                last.size.load(Relaxed) < size && last.time.load(Relaxed) > found.time
            })
        };
        let found = match store.cosign(size, lines, &peer.keys, service::now()?, goes_back)? {
            Ok(found) => found,
            Err(why) => return Ok(Err(why)),
        };
        for one in &found {
            self.count(one, size);
        }
        peer.signed.store(size, Relaxed);
        // It signs only what goes on from the last that it signed, so it knows
        // nothing newer. Some witnesses show no checkpoints at all.
        if !peer.has_shown() {
            peer.set_known(Known::Older);
        }
        Ok(Ok(()))
    }

    /// The body of a request for the signature of `peer` on the checkpoint of
    /// `size` entries, with the proof from `older` ones (SRV-602).
    fn request(store: &Store, size: u64, older: u64) -> Result<String, Error> {
        let note = store.checkpoint(Some(size))?;
        let note = note.ok_or_else(|| Error::new(format!("there is no checkpoint {size}")))?;
        let note = checkpoint::of_log_alone(&SignedCheckpoint::read(&note)?)?;
        let path = store.consistency(older, size)?;
        Ok(add_checkpoint_request(older, &path, &note)?)
    }
}

impl Peer {
    async fn ask(&self, caller: &Caller, path: &str) -> Result<Shown, String> {
        match caller.get(&self.monitoring, path).await? {
            (StatusCode::OK, body) => Ok(Some(body)),
            (StatusCode::NOT_FOUND, _) => Ok(None),
            (
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::GONE | StatusCode::NOT_IMPLEMENTED,
                _,
            ) => Err("it has no address for this".to_owned()),
            (status, _) => Err(format!("the status is {}", status.as_u16())),
        }
    }

    fn known(&self) -> Known {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set_known(&self, known: Known) {
        *self.shown.lock().unwrap_or_else(PoisonError::into_inner) = known;
    }

    /// It has shown since the start what it has, or signed something new.
    fn has_shown(&self) -> bool {
        self.known() != Known::Nothing
    }

    fn has_signed(&self, size: u64) -> bool {
        self.numbers.iter().any(|key| key.size.load(Relaxed) >= size)
    }

    /// Tells the operator, but not the same again, and not more than once a
    /// minute.
    fn notify(&self, why: &str) {
        let mut last = self.notice.lock().unwrap_or_else(PoisonError::into_inner);
        let is_new =
            last.as_ref().is_none_or(|(text, time)| text != why && time.elapsed() >= NOTICE_TIME);
        if is_new {
            eprintln!("scitt-server: WITNESS: {}: {why}.", self.name);
            *last = Some((why.to_owned(), Instant::now()));
        }
    }

    fn is_well(&self) {
        let mut last = self.notice.lock().unwrap_or_else(PoisonError::into_inner);
        if last.take().is_some() {
            eprintln!("scitt-server: WITNESS: {} is well again.", self.name);
        }
    }
}

/// A service that a task can keep.
trait Held: Deref<Target = Service> + Clone + Send + Sync + 'static {}
impl<T: Deref<Target = Service> + Clone + Send + Sync + 'static> Held for T {}

/// The one that answers requests.
#[derive(Clone)]
struct Serving(Arc<Shared<Service>>);

impl Deref for Serving {
    type Target = Service;

    fn deref(&self) -> &Service {
        &self.0.site
    }
}

/// How a round with one witness ended: it signed, or why not.
type Round = Result<Result<(), String>, Error>;

impl Service {
    /// Asks each witness of the policy once for what it knows of this log, and
    /// waits for the answers, for ten seconds at most. Without this, or
    /// [`serve`](crate::serve), which does it too, a log whose policy names
    /// witnesses with a URL is [`read_only`](Self::read_only).
    ///
    /// This is not for a thread that runs asynchronous code.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read or written. That a witness does not
    /// answer is no error.
    pub fn ask_witnesses(&self) -> Result<(), Error> {
        if self.waits_for_witnesses() {
            let answers = self.cosigners.ask()?;
            self.cosigners.settle(&mut *self.store.lock()?, &self.anchor, &answers)?;
        }
        self.has_settled()
    }

    /// Sends the newest checkpoint once to each witness of the policy that has not
    /// signed it, and keeps the signatures that come back. Returns whether enough
    /// have signed it then. This takes ten seconds at most, and ten more if they
    /// have not been [asked](Self::ask_witnesses) yet.
    ///
    /// [`serve`](crate::serve) does this by itself. A program that registers without
    /// it needs this call if receipts wait for the witnesses: one call after many
    /// statements is enough for all of them.
    ///
    /// This is not for a thread that runs asynchronous code.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use std::{path::Path, sync::Arc};
    /// # let statement: &[u8] = &[];
    ///
    /// let service = Arc::new(scitt_server::Service::open(Path::new("log"))?);
    /// service.ask_witnesses()?;
    /// let registered = service.register(statement)?;
    /// let receipt = match registered.receipt() {
    ///     Some(receipt) => Some(receipt.to_vec()),
    ///     None if service.send_checkpoint()? => service.receipt(registered.id())?,
    ///     None => None, // Too few have signed. Try again later.
    /// };
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read or written. That a witness does not
    /// sign is no error.
    pub fn send_checkpoint(self: &Arc<Self>) -> Result<bool, Error> {
        self.ask_witnesses()?;
        if self.cosigners.can_ask() && self.can_keep_signatures()? {
            let caller = self.cosigners.caller()?;
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let runtime = runtime.map_err(|error| Error::new(format!("threads: {error}")))?;
            let done = runtime.block_on(round(self, &caller, self.numbers.entries(), true));
            // A name server that does not answer must not hold this up.
            runtime.shutdown_background();
            done?;
        }
        self.has_quorum()
    }

    /// A log that is read-only writes nothing, so it can keep no signature.
    fn can_keep_signatures(&self) -> Result<bool, Error> {
        Ok(self.standing()? == Standing::Confirmed && !self.disks().too_low)
    }

    /// What is done with the witnesses while the service runs. It does not end.
    pub(crate) async fn follow_witnesses(shared: &Arc<Shared<Self>>) {
        if !shared.site.cosigners.can_ask() {
            return std::future::pending().await;
        }
        let serving = Serving(Arc::clone(shared));
        let ended = tokio::select! {
            ended = rounds(&serving) => ended,
            () = watch_quorum(&shared.site) => Ok(()),
        };
        if let Err(error) = ended {
            shared.stop(error);
        }
        std::future::pending::<()>().await;
    }
}

/// Uses the log, on a thread that may block.
async fn with_store<T: Send + 'static>(
    service: &impl Held,
    work: impl FnOnce(&Service, &mut Store) -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let service = service.clone();
    let done = tokio::task::spawn_blocking(move || work(&service, &mut *service.store.lock()?));
    done.await.unwrap_or_else(|_| Err(Error::new("the work with a witness panicked")))
}

/// Sends the newest checkpoint to all witnesses, again and again. All get the
/// same one, because a quorum needs signatures on one checkpoint.
async fn rounds(service: &Serving) -> Result<(), Error> {
    let caller = service.cosigners.caller()?;
    if matches!(service.standing()?, Standing::Unasked(_)) {
        let answers = service.cosigners.ask_all(&caller).await?;
        with_store(service, move |service, store| {
            service.cosigners.settle(store, &service.anchor, &answers)
        })
        .await?;
        let settled = service.clone();
        let written = tokio::task::spawn_blocking(move || settled.has_settled());
        written.await.unwrap_or_else(|_| Err(Error::new("the start panicked")))?;
        if let Some(why) = service.standing()?.read_only() {
            eprintln!("scitt-server: READ-ONLY: {why}. {}", service.what_read_only_means());
        }
    }
    let interval = service.cosigners.access.interval;
    let mut wait = interval;
    loop {
        let standing = service.standing()?;
        if matches!(standing, Standing::Contradicted(_)) {
            return std::future::pending().await;
        }
        let (start, size) = (tokio::time::Instant::now(), service.numbers.entries());
        let all_well = round(service, &caller, size, service.can_keep_signatures()?).await?;
        let grown = async {
            while service.numbers.entries() == size {
                service.grown.notified().await;
            }
        };
        if all_well {
            wait = interval;
            grown.await;
        } else {
            tokio::select! {
                () = grown => {}
                () = tokio::time::sleep(wait) => {}
            }
            wait = (2 * wait).min(LONGEST_WAIT.max(interval));
        }
        tokio::time::sleep_until(start + interval).await;
    }
}

/// One round with all witnesses. Returns whether all are done with the checkpoint
/// of `size` entries.
async fn round(
    service: &impl Held,
    caller: &Arc<Caller>,
    size: u64,
    can_write: bool,
) -> Result<bool, Error> {
    if can_write && let Ok(mut sent) = service.cosigners.sent.lock() {
        *sent = Some((size, Instant::now()));
    }
    let mut round = JoinSet::new();
    for number in 0..service.cosigners.peers.len() {
        round.spawn(consult(service.clone(), Arc::clone(caller), number, size, can_write));
    }
    let mut all_well = can_write;
    while let Some(done) = round.join_next().await {
        // A fault in this program that an answer finds must not stop the log
        // either. One in the storage stops it anyway.
        all_well &= done.unwrap_or(Ok(false))?;
    }
    Ok(all_well)
}

/// One round with one witness, which takes a limited time. Returns whether it is
/// done with the checkpoint of `size` entries.
async fn consult(
    service: impl Held,
    caller: Arc<Caller>,
    number: usize,
    size: u64,
    can_write: bool,
) -> Result<bool, Error> {
    let peer = Arc::clone(&service.cosigners.peers[number]);
    // What it has shown at the start stays right while the log only grows.
    let is_open = !peer.has_shown();
    let both = async {
        // At once, so that an address that does not answer keeps no checkpoint
        // from the other one.
        tokio::join!(
            async {
                if is_open || !can_write {
                    show(&service, &caller, number).await
                } else {
                    Ok(Ok(()))
                }
            },
            async {
                // One that shows nothing says by a signature where it is.
                if can_write && (is_open || !peer.has_signed(size)) {
                    submit(&service, &caller, number, size).await
                } else {
                    Ok(Ok(()))
                }
            }
        )
    };
    let (shown, signed) = match tokio::time::timeout(TIME, both).await {
        Ok((shown, signed)) => (shown?, signed?),
        Err(_) => (Ok(()), failure("no whole answer in time")),
    };
    if signed.is_err() {
        peer.failures.fetch_add(1, Relaxed);
    }
    // After a signature it does not matter that it shows nothing.
    let shown = if can_write && signed.is_ok() && peer.has_shown() { Ok(()) } else { shown };
    match signed.and(shown) {
        Ok(()) => {
            peer.is_well();
            Ok(true)
        }
        Err(why) => {
            peer.notify(&why);
            Ok(false)
        }
    }
}

/// Asks a witness for the checkpoint that it signed last, and takes what follows
/// from it.
async fn show(service: &impl Held, caller: &Caller, number: usize) -> Round {
    let peer = &service.cosigners.peers[number];
    let answer = peer.ask(caller, &monitoring_path(&service.cosigners.origin)).await;
    with_store(service, move |service, store| {
        let cosigners = &service.cosigners;
        let (peer, anchor) = (&cosigners.peers[number], &service.anchor);
        let shown = match cosigners.judge(store, anchor, peer, &answer)? {
            Verdict::Fits(shown) => shown,
            Verdict::Contradicts => {
                return Ok(failure("it shows a state that the log does not have"));
            }
            Verdict::Unusable(why) => return Ok(Err(why)),
        };
        if store.standing()? != Standing::Confirmed {
            store.settle(anchor, cosigners.confirm())?;
            if store.standing()? == Standing::Confirmed {
                service.has_settled()?;
                eprintln!(
                    "scitt-server: CONFIRMED: enough witnesses have signed the newest checkpoint \
                     last. The log goes on, with a new anchor file."
                );
            }
        }
        if let Some(shown) = shown {
            cosigners.keep(store, peer, &shown)?;
        }
        Ok(Ok(()))
    })
    .await
}

/// Sends the checkpoint of `size` entries to a witness, and keeps its signature.
/// If the proof has to begin at another size, it is sent once more (SRV-604).
async fn submit(service: &impl Held, caller: &Caller, number: usize, mut size: u64) -> Round {
    let peer = &service.cosigners.peers[number];
    let mut older = peer.signed.load(Relaxed).min(size);
    let mut is_second = false;
    loop {
        let request =
            with_store(service, move |_, store| Cosigners::request(store, size, older)).await?;
        let (status, body) = match caller.post(&peer.submission, "/add-checkpoint", request).await {
            Ok(answer) => answer,
            Err(why) => return Ok(Err(why)),
        };
        match status {
            StatusCode::OK => {
                return with_store(service, move |service, store| {
                    let cosigners = &service.cosigners;
                    if store.standing()? != Standing::Confirmed {
                        return Ok(failure("the log is read-only"));
                    }
                    cosigners.cosign(store, &cosigners.peers[number], size, &body)
                })
                .await;
            }
            StatusCode::CONFLICT => {
                let Ok(known) = read_conflict(&body) else {
                    return Ok(failure("it answers 409 without a size"));
                };
                let newest = service.numbers.entries();
                if known > newest {
                    // The number alone proves nothing.
                    let _ = show(service, caller, number).await?;
                    return Ok(failure(
                        "it claims to have signed more entries than the log has, and the log goes \
                         on unless it shows them",
                    ));
                }
                if is_second || known == older {
                    return Ok(failure("it answers 409 again, to the size that it asked for"));
                }
                if known > size {
                    size = newest;
                }
                older = known;
                is_second = true;
            }
            // The proof is right, so it has another tree than this log.
            StatusCode::UNPROCESSABLE_ENTITY => {
                let shown = show(service, caller, number).await?;
                let shown = shown.err().unwrap_or_else(|| "what it shows fits".to_owned());
                return Ok(Err(format!("it refuses the proof of the log. {shown}")));
            }
            status => return Ok(Err(format!("the status is {}", status.as_u16()))),
        }
    }
}

/// Warns if the quorum is missing for too long (SRV-609).
async fn watch_quorum(service: &Service) {
    let limit = service.cosigners.access.quorum_limit;
    let mut last: Option<Instant> = None;
    loop {
        tokio::time::sleep(limit.clamp(Duration::from_millis(100), Duration::from_secs(10))).await;
        match service.numbers.uncovered() {
            Some(time) if time >= limit => {
                if last.is_none_or(|last| last.elapsed() >= WARNING_TIME) {
                    last = Some(Instant::now());
                    let receipts = if service.cosigners.receipts_wait {
                        " Their statements get no receipt until one has."
                    } else {
                        ""
                    };
                    eprintln!(
                        "scitt-server: NO QUORUM: for {} seconds no checkpoint has got the \
                         signatures of enough witnesses, and the log has newer entries.{receipts}",
                        time.as_secs()
                    );
                }
            }
            _ => {
                if last.take().is_some() {
                    eprintln!("scitt-server: QUORUM: enough witnesses sign again.");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SRV-515.
    #[test]
    fn who_waits_for_a_receipt_asks_seldom_and_not_all_at_once() {
        let time = Duration::from_millis;
        let wait = |sent: Option<(bool, u64)>, interval, missing| {
            let sent = sent.map(|(covers, ago)| (covers, time(ago)));
            seconds_to_wait(sent, time(interval), time(missing))
        };
        assert_eq!(wait(None, 10_000, 0), 1, "nothing was sent yet");
        assert_eq!(wait(Some((false, 10_000)), 10_000, 0), 1, "it is sent at once");
        assert_eq!(wait(Some((true, 500)), 10_000, 9000), 1, "a busy log and good witnesses");
        assert_eq!(wait(Some((true, 3000)), 10_000, 13_000), 3, "slower ones");
        assert_eq!(wait(Some((false, 9999)), 10_000, 3000), 10, "not the rest of the interval");
        assert_eq!(wait(Some((false, 0)), 1500, 0), 2, "whole seconds");
        assert_eq!(wait(Some((true, 500)), 10_000, 25_000), 25, "longer than they need");
        assert_eq!(wait(Some((true, 0)), 10_000, 3_600_000), 60, "the witnesses are away");
        assert_eq!(wait(Some((false, 0)), 3_600_000, 0), 60);
        assert_eq!(wait(Some((false, 0)), 0, 0), 1);
    }
}
