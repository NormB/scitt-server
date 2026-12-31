// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::fmt::Display;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hyper::Uri;
use scitt::Category;
use scitt::certificate::TrustAnchor;
use scitt::checkpoint::KeyLine;
use scitt::client::ServiceUrl;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{InclusionProof, LogClaims, UnsignedReceipt};
use scitt::signer::{self, SigningKey};
use scitt::statement::Statement;
use scitt::tree::Hash;
use tokio::sync::Notify;

use crate::batch::{Place, Writer};
use crate::checkpoint::{self, Role, Signer};
use crate::clock::{self, Clock};
use crate::cosigners::{Cosigners, WitnessAccess};
use crate::files::{self, PrivateKeys, WriteLock};
use crate::http::KeySet;
use crate::metrics::{self, Counts, Disks, LogNumbers, Now};
use crate::policy::{
    self, Change, KeyState, Keys, KnownBy, NewIssuer, Next, Policy, ReceiptKey, Rules,
};
use crate::rates::{ClientLimits, Rates, Reserved};
use crate::reader::{Readers, State};
use crate::refused::Refused;
use crate::scan::{self, Background, Checked, Rest};
use crate::state::{Known, Seal};
use crate::store::{self, Entry, EntryProof, Maker, New, SharedStore, Standing, Store};
use crate::tiles::Request;
use crate::{Error, ErrorKind, Refusal, RegisterError, certificate};

const CONFIRMED: &str = "the log is confirmed: there is nothing to override";

/// Enough for more than 10,000 lines of the anchor file.
const MIN_FREE_ANCHOR_DISK: u64 = 1 << 20;

/// Enough for the largest batch, its journal and the tiles.
const MIN_FREE_DISK: u64 = 256 << 20;

/// What a new log is made with.
#[derive(Debug, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "each is a choice of its own")]
pub struct Setup {
    url: String,
    name: Option<String>,
    algorithm: Algorithm,
    issuers: Vec<NewIssuer>,
    /// Each with the name of its issuer.
    subject_prefixes: Vec<(String, String)>,
    anchor: Option<PathBuf>,
    /// Beside the one that is made with the log.
    operators: Vec<PublicKey>,
    classical_receipt_key: bool,
    classical_checkpoint_key: bool,
    removal: bool,
    witnesses: Option<String>,
    http: bool,
    receipt_after_quorum: bool,
    confirmed_clock: bool,
}

impl Setup {
    /// A log whose service is reached at `url`, which is `https`. Its receipts
    /// and the statements of its operator are signed with ML-DSA-65, and its
    /// checkpoints with ML-DSA-44.
    #[must_use]
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            name: None,
            algorithm: Algorithm::MlDsa65,
            issuers: Vec::new(),
            subject_prefixes: Vec::new(),
            anchor: None,
            operators: Vec::new(),
            classical_receipt_key: false,
            classical_checkpoint_key: false,
            removal: false,
            witnesses: None,
            http: false,
            receipt_after_quorum: false,
            confirmed_clock: false,
        }
    }

    /// Takes the clock of this machine for right, because the operator has looked
    /// at it. Without this no log is made more than ten years after this program.
    #[must_use]
    pub const fn confirm_clock(mut self) -> Self {
        self.confirmed_clock = true;
        self
    }

    /// Signs receipts, and the statements of the operator, with this algorithm:
    /// ML-DSA-65 or ML-DSA-87.
    #[must_use]
    pub const fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// The name of the log in its receipts, a URI. It can never change.
    /// Without this it is the URL.
    #[must_use]
    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.to_owned());
        self
    }

    /// Where the anchor file is, best on another disk: a line for each
    /// checkpoint, which shows at a start that the log is not an older copy.
    /// Without this it is beside the directory of the log, with `.anchor`
    /// added to its name.
    #[must_use]
    pub fn anchor(mut self, path: &Path) -> Self {
        self.anchor = Some(path.to_owned());
        self
    }

    /// Lets the holder of `key`, one for ML-DSA, register statements as the
    /// issuer `name`. An issuer can have several keys.
    #[must_use]
    pub fn issuer(self, name: &str, key: PublicKey) -> Self {
        self.add(name, KnownBy::Key(Box::new(key)), false)
    }

    /// Lets an issuer in that cannot use ML-DSA yet, with a classical key. **Its
    /// signatures are not post-quantum**, and the policy in the log says so.
    #[must_use]
    pub fn classical_issuer(self, name: &str, key: PublicKey) -> Self {
        self.add(name, KnownBy::Key(Box::new(key)), true)
    }

    /// Lets everybody register as the issuer `name` who has a certificate with
    /// that name under `root`, one for ML-DSA. **Whoever issues certificates
    /// there decides who that is.**
    #[must_use]
    pub fn issuer_root(self, name: &str, root: TrustAnchor) -> Self {
        self.add(name, KnownBy::Root(root), false)
    }

    /// The same with a classical root, and lets the issuer sign with classical
    /// keys. **These signatures are not post-quantum**, and the policy in the log
    /// says so.
    #[must_use]
    pub fn classical_issuer_root(self, name: &str, root: TrustAnchor) -> Self {
        self.add(name, KnownBy::Root(root), true)
    }

    fn add(mut self, name: &str, known_by: KnownBy, classical: bool) -> Self {
        self.issuers.push(NewIssuer { name: name.to_owned(), known_by, classical });
        self
    }

    /// Lets the issuer `name` use only subjects that start with `prefix`, or with
    /// another one that is given for it. Without any it may use every subject.
    #[must_use]
    pub fn subject_prefix(mut self, name: &str, prefix: &str) -> Self {
        self.subject_prefixes.push((name.to_owned(), prefix.to_owned()));
        self
    }

    /// Lets the holder of `key`, one for ML-DSA-65 or ML-DSA-87, sign changes of
    /// the policy and of the keys too. **Without one, nobody can change them any
    /// more if the operator's key that is made with the log is lost.**
    #[must_use]
    pub fn operator(mut self, key: PublicKey) -> Self {
        self.operators.push(key);
        self
    }

    /// Adds a receipt key for ES256, for clients that do not know ML-DSA. It
    /// signs only if a client asks for it, see
    /// [`Service::receipt_with_algorithm`]. **Whoever trusts that key trusts a
    /// classical signature.**
    #[must_use]
    pub const fn classical_receipt_key(mut self) -> Self {
        self.classical_receipt_key = true;
        self
    }

    /// Signs checkpoints with Ed25519 too, for readers that do not know
    /// ML-DSA-44. **Whoever trusts that key trusts a classical signature.**
    #[must_use]
    pub const fn classical_checkpoint_key(mut self) -> Self {
        self.classical_checkpoint_key = true;
        self
    }

    /// Takes an `http` URL too, if it leads to the machine of the service:
    /// `localhost` or a loopback address. **Nobody vouches for such a service.**
    /// The URL is in the answers of the service, and cannot be changed.
    #[must_use]
    pub const fn allow_http(mut self) -> Self {
        self.http = true;
        self
    }

    /// Announces in the first policy that statements may be removed one day.
    /// **Without this no statement of the log can ever be removed:** a later
    /// policy can turn it off for good, and not on. This version cannot remove
    /// anything.
    #[must_use]
    pub const fn allow_removal(mut self) -> Self {
        self.removal = true;
        self
    }

    /// Has the checkpoints signed by the witnesses in `policy`, the text of a file
    /// as in [tlog-policy](https://c2sp.org/tlog-policy) without a `log` line.
    /// Each witness needs its URL there. Without this the log has none.
    #[must_use]
    pub fn witnesses(mut self, policy: &str) -> Self {
        self.witnesses = Some(policy.to_owned());
        self
    }

    /// Gives no receipt for an entry before enough witnesses have signed a
    /// checkpoint that covers it. [`witnesses`](Self::witnesses) has to name a
    /// quorum then. **While that is missing, no new statement gets a receipt.**
    #[must_use]
    pub const fn receipt_after_quorum(mut self) -> Self {
        self.receipt_after_quorum = true;
        self
    }
}

/// Makes a log in `directory`, which must be empty or not there, and its anchor
/// file, which must not be there: the database,
/// the keys that sign receipts with their public keys, the keys that sign
/// checkpoints with their public keys, and an operator's key.
///
/// The first entry is the policy and the second names the keys of the service, both
/// signed by the operator. The service does not need the operator's key.
///
/// # Errors
///
/// [`Error`] if the setup has a wrong value, or if a file cannot be written.
/// The directory can then hold a part of the files: remove it.
pub fn init(directory: &Path, setup: &Setup) -> Result<(), Error> {
    if !matches!(setup.algorithm, Algorithm::MlDsa65 | Algorithm::MlDsa87) {
        return Err(Error::new("a log signs its receipts with ML-DSA-65 or ML-DSA-87"));
    }
    if setup.issuers.is_empty() {
        return Err(Error::new("without an issuer nobody could register a statement"));
    }
    let url = ServiceUrl::allowing_http(&setup.url)?.to_string();
    if url.starts_with("http://") && !(setup.http && is_this_machine(&url)) {
        return Err(Error::new(format!(
            "{url} is not https, and it will be in the answers of the service for ever. \
             --allow-http takes http, for localhost and loopback addresses only"
        )));
    }
    let name = setup.name.as_deref().unwrap_or(&url);
    let (_, host) = url.split_once("://").ok_or_else(|| Error::new("the URL has no host"))?;
    let origin = format!("{host}/tlog/1");

    let algorithm = setup.algorithm;
    let operator = SigningKey::generate(algorithm.key_type())?;
    let receipt = SigningKey::generate(algorithm.key_type())?;
    let classical = setup.classical_receipt_key.then(|| SigningKey::generate(KeyType::P256));
    let classical = classical.transpose()?;
    let signer = Signer::generate(Role::Log, &origin, setup.classical_checkpoint_key)?;
    let mut operators = vec![operator.public_key().clone()];
    for key in &setup.operators {
        if operators.contains(key) {
            return Err(Error::new("an operator key is there twice"));
        }
        operators.push(key.clone());
    }
    let time = now()?;
    clock::check_first(time, setup.confirmed_clock)?;
    let own = |json| -> Result<Entry, Error> {
        let bytes = policy::write_own(name, &origin, time, json, &operator, algorithm)?;
        let (id, statement) = policy::registered(&store::read_stored(&bytes)?);
        Ok(Entry { index: 0, id, time, statement, classical: false })
    };
    let (removal, witnesses) = (setup.removal, setup.witnesses.as_deref());
    let witnesses = (witnesses, setup.receipt_after_quorum);
    let (issuers, prefixes) = (&setup.issuers, &setup.subject_prefixes);
    let first = Policy::first(name, &origin, &operators, issuers, prefixes, removal, witnesses)?;
    let first = own(first)?;
    let mut keys = vec![ReceiptKey::active(receipt.public_key().clone(), algorithm)];
    if let Some(classical) = &classical {
        keys.push(ReceiptKey::active(classical.public_key().clone(), Algorithm::Es256));
    }
    let keys = Keys::first(name, &origin, keys, signer.lines());
    let second = Entry { index: 1, ..own(keys.to_json()?)? };
    Rules::first(&first.statement, &second.statement)?;

    let anchor = anchor_path(directory, setup.anchor.as_deref())?;
    if anchor.exists() {
        return Err(Error::new(format!("{}: the anchor file exists already", anchor.display())));
    }
    files::create_directory(directory)?;
    let write = |name, text: &str| files::write_new(&directory.join(name), text);
    write(files::OPERATOR_KEY, operator.to_pkcs8_pem()?.as_str())?;
    write(files::RECEIPT_KEY, receipt.to_pkcs8_pem()?.as_str())?;
    if let Some(classical) = &classical {
        write(files::CLASSICAL_RECEIPT_KEY, classical.to_pkcs8_pem()?.as_str())?;
    }
    signer.write(directory)?;
    write_public_keys(directory, &operators, &keys)?;
    Store::create(&directory.join(files::DATABASE), &url, &anchor, &[first, second], &signer)?;
    files::sync_directory(directory)
}

/// Where the anchor file of the log in `directory` is, if it is not at `chosen`.
pub(crate) fn anchor_path(directory: &Path, chosen: Option<&Path>) -> Result<PathBuf, Error> {
    let absolute = |path: &Path| std::path::absolute(path).map_err(Error::file(path));
    match chosen {
        Some(path) => absolute(path),
        None => Ok(absolute(directory)?.with_added_extension("anchor")),
    }
}

/// Writes the files with public keys that the operator hands out: those whose
/// receipts are good, the classical ones apart, those of the checkpoints, and
/// those of the operators. They say again what the log says, so they are written after it.
fn write_public_keys(directory: &Path, operators: &[PublicKey], keys: &Keys) -> Result<(), Error> {
    let pem_of = |classical: bool| {
        let good = |key: &&ReceiptKey| !matches!(key.state(), KeyState::Withdrawn { .. });
        let keys = keys.receipt.iter().filter(good).filter(|key| key.is_classical() == classical);
        keys.map(|key| key.key().to_pem()).collect::<String>()
    };
    let mut lines: Vec<String> = keys.checkpoint.iter().map(ToString::to_string).collect();
    // For a line feed after the last line too.
    lines.push(String::new());
    for (name, text) in [
        (files::RECEIPT_PUBLIC_KEYS, pem_of(false)),
        (files::CLASSICAL_RECEIPT_PUBLIC_KEYS, pem_of(true)),
        (files::CHECKPOINT_PUBLIC_KEYS, lines.join("\n")),
        (files::OPERATOR_PUBLIC_KEYS, operators.iter().map(PublicKey::to_pem).collect()),
    ] {
        files::replace(&directory.join(name), &text)?;
    }
    Ok(())
}

/// The same if `rules` are known to be the newest.
fn write_public_keys_of(standing: &Standing, directory: &Path, rules: &Rules) -> Result<(), Error> {
    match standing {
        Standing::Confirmed => {
            write_public_keys(directory, rules.policy.operator_keys(), &rules.keys)
        }
        _ => Ok(()),
    }
}

/// True if the host of `url` is `localhost` or a loopback address.
fn is_this_machine(url: &str) -> bool {
    let url = url.parse::<Uri>().ok();
    let host = url.as_ref().and_then(Uri::host).unwrap_or_default();
    let address = host.trim_start_matches('[').trim_end_matches(']').parse();
    host.eq_ignore_ascii_case("localhost")
        || address.is_ok_and(|address: IpAddr| address.to_canonical().is_loopback())
}

pub(crate) fn now() -> Result<u64, Error> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    let wrong = |_| Error::of(ErrorKind::Unreadable, "the clock is before 1970");
    Ok(time.map_err(wrong)?.as_secs())
}

/// The public keys of the operators in the policy in force. Whoever checks
/// which keys of the service were withdrawn needs them. The service can run
/// meanwhile.
///
/// # Errors
///
/// [`Error`] if the log cannot be read.
pub fn operator_keys(directory: &Path) -> Result<Vec<PublicKey>, Error> {
    let db = store::open_to_read(&directory.join(files::DATABASE))?;
    Ok(store::rules(&db)?.policy.operator_keys().to_vec())
}

/// The policy in force in the log in `directory` as JSON, with the number and
/// the previous entry that the next one must have. The service can run
/// meanwhile.
///
/// # Errors
///
/// [`Error`] if the changes do not fit the policy, or if the log cannot be read.
pub fn next_policy(directory: &Path, changes: &PolicyChanges) -> Result<String, Error> {
    let db = store::open_to_read(&directory.join(files::DATABASE))?;
    let mut draft = store::rules(&db)?.draft();
    for name in &changes.removed {
        draft.remove_issuer(name)?;
    }
    for issuer in &changes.added {
        draft.add_issuer(issuer)?;
    }
    for (name, prefix) in &changes.subject_prefixes {
        draft.add_subject_prefix(name, prefix)?;
    }
    if let Some(witnesses) = &changes.witnesses {
        draft.set_witnesses(witnesses)?;
    }
    if let Some(waits) = changes.receipt_after_quorum {
        draft.set_receipt_after_quorum(waits);
    }
    draft.to_pretty_json()
}

/// The issuers that may sign without ML-DSA under a policy, given as JSON.
///
/// # Errors
///
/// [`Error`] if it is not a policy that this version supports.
pub fn classical_issuers(policy: &[u8]) -> Result<Vec<String>, Error> {
    Ok(Policy::read(policy)?.classical_issuers().map(str::to_owned).collect())
}

/// Changes that [`next_policy`] makes to the policy in force.
#[derive(Debug, Clone, Default)]
pub struct PolicyChanges {
    added: Vec<NewIssuer>,
    subject_prefixes: Vec<(String, String)>,
    removed: Vec<String>,
    witnesses: Option<String>,
    receipt_after_quorum: Option<bool>,
}

impl PolicyChanges {
    /// As [`Setup::issuer`].
    #[must_use]
    pub fn issuer(self, name: &str, key: PublicKey) -> Self {
        self.add(name, KnownBy::Key(Box::new(key)), false)
    }

    /// As [`Setup::classical_issuer`].
    #[must_use]
    pub fn classical_issuer(self, name: &str, key: PublicKey) -> Self {
        self.add(name, KnownBy::Key(Box::new(key)), true)
    }

    /// As [`Setup::issuer_root`].
    #[must_use]
    pub fn issuer_root(self, name: &str, root: TrustAnchor) -> Self {
        self.add(name, KnownBy::Root(root), false)
    }

    /// As [`Setup::classical_issuer_root`].
    #[must_use]
    pub fn classical_issuer_root(self, name: &str, root: TrustAnchor) -> Self {
        self.add(name, KnownBy::Root(root), true)
    }

    fn add(mut self, name: &str, known_by: KnownBy, classical: bool) -> Self {
        self.added.push(NewIssuer { name: name.to_owned(), known_by, classical });
        self
    }

    /// As [`Setup::subject_prefix`], beside those that the policy has for this
    /// issuer. **The first one ends its right to every other subject.**
    #[must_use]
    pub fn subject_prefix(mut self, name: &str, prefix: &str) -> Self {
        self.subject_prefixes.push((name.to_owned(), prefix.to_owned()));
        self
    }

    /// Takes an issuer out, with all its keys and roots.
    #[must_use]
    pub fn without_issuer(mut self, name: &str) -> Self {
        self.removed.push(name.to_owned());
        self
    }

    /// As [`Setup::witnesses`], in place of all that the policy has. The text
    /// `quorum none` takes them out.
    #[must_use]
    pub fn witnesses(mut self, policy: &str) -> Self {
        self.witnesses = Some(policy.to_owned());
        self
    }

    /// Whether receipts wait as with [`Setup::receipt_after_quorum`].
    #[must_use]
    pub const fn receipt_after_quorum(mut self, waits: bool) -> Self {
        self.receipt_after_quorum = Some(waits);
        self
    }
}

/// The keys in force in the log in `directory`, with `changes`, and with the
/// number and the previous entry that the next ones must have. The service can
/// run meanwhile.
///
/// # Errors
///
/// [`Error`] if the changes do not fit the keys, or if the log cannot be read.
pub fn next_keys(directory: &Path, changes: &KeyChanges) -> Result<DraftKeys, Error> {
    let db = store::open_to_read(&directory.join(files::DATABASE))?;
    let rules = store::rules(&db)?;
    let mut draft = rules.draft_keys();
    for (id, state) in &changes.states {
        draft.set_state(id, state.clone())?;
    }
    // Each goes before those that are there, so the last comes first.
    for (key, classical) in changes.added.iter().rev() {
        draft.add_receipt_key(key, *classical)?;
    }
    if changes.no_classical_checkpoint_key {
        draft.set_classical_checkpoint_key(None)?;
    }
    if let Some(key) = &changes.classical_checkpoint_key {
        draft.set_classical_checkpoint_key(Some(key))?;
    }
    let json = draft.to_pretty_json()?;
    rules.check_draft_keys(json.as_bytes())?;
    let dropped = rules.keys.leaving(&draft).cloned();
    Ok(DraftKeys { json, receipt: draft.receipt, dropped })
}

/// The next keys of a log, for the operator to edit and sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftKeys {
    json: String,
    receipt: Vec<ReceiptKey>,
    dropped: Option<KeyLine>,
}

impl DraftKeys {
    /// The JSON, for [`sign_change`].
    #[must_use]
    pub fn json(&self) -> &str {
        &self.json
    }

    /// The receipt keys, as [`Service::receipt_keys`].
    #[must_use]
    pub fn receipt_keys(&self) -> &[ReceiptKey] {
        &self.receipt
    }

    /// The classical checkpoint key that the log would have no more. **Whoever
    /// knows the log by it alone then sees another log.**
    #[must_use]
    pub const fn dropped_checkpoint_key(&self) -> Option<&KeyLine> {
        self.dropped.as_ref()
    }
}

/// Changes that [`next_keys`] makes to the keys in force.
#[derive(Debug, Clone, Default)]
pub struct KeyChanges {
    /// Each with whether the operator calls it a classical one.
    added: Vec<(PublicKey, bool)>,
    states: Vec<(String, KeyState)>,
    classical_checkpoint_key: Option<PublicKey>,
    no_classical_checkpoint_key: bool,
}

impl KeyChanges {
    /// Signs receipts with `key`, one for ML-DSA-65 or ML-DSA-87, before all
    /// others.
    #[must_use]
    pub fn receipt_key(mut self, key: PublicKey) -> Self {
        self.added.push((key, false));
        self
    }

    /// Adds a classical receipt key, as [`Setup::classical_receipt_key`] does.
    #[must_use]
    pub fn classical_receipt_key(mut self, key: PublicKey) -> Self {
        self.added.push((key, true));
        self
    }

    /// Signs no more receipts with the key that has this thumbprint, in
    /// hexadecimal. Those that it signed stay good.
    #[must_use]
    pub fn retire(mut self, id: &str) -> Self {
        self.states.push((id.to_owned(), KeyState::Retired));
        self
    }

    /// Says that the key with this thumbprint, in hexadecimal, was stolen or may
    /// have been since `at`, in seconds since 1970. **Its receipts prove nothing
    /// by themselves any more, and nobody can take that back.**
    #[must_use]
    pub fn withdraw(mut self, id: &str, at: u64, reason: &str) -> Self {
        let state = KeyState::Withdrawn { at, reason: reason.to_owned() };
        self.states.push((id.to_owned(), state));
        self
    }

    /// Signs checkpoints with this Ed25519 key too, as
    /// [`Setup::classical_checkpoint_key`] says. It takes the place of the one
    /// that the log has.
    #[must_use]
    pub fn classical_checkpoint_key(mut self, key: PublicKey) -> Self {
        self.classical_checkpoint_key = Some(key);
        self
    }

    /// Signs checkpoints with ML-DSA-44 only. That key never changes.
    #[must_use]
    pub fn without_classical_checkpoint_key(mut self) -> Self {
        self.no_classical_checkpoint_key = true;
        self
    }
}

/// Signs the JSON of [`next_policy`] or [`next_keys`], with the operator's
/// changes, or of [`Service::next_override`]. This needs no log, so the operator's
/// key can be on another machine. It is a [`SigningKey`], or any other
/// [`Signer`](signer::Signer), for a key in a device.
///
/// # Errors
///
/// [`Error`] if it is not a `change` that this version supports, if the clock is from
/// before this version, or if there is no signature that verifies.
pub fn sign_change(
    change: Change,
    json: &[u8],
    operator: &(impl signer::Signer<Error: Display> + ?Sized),
) -> Result<Signed, Error> {
    let time = now()?;
    clock::check_first(time, true)?;
    let (statement, summary) = policy::sign(change, json, operator, time)?;
    Ok(Signed { statement, summary })
}

/// A change that an operator signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    statement: Vec<u8>,
    summary: String,
}

impl Signed {
    /// The statement, for [`apply`].
    #[must_use]
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }

    /// What was signed, in lines for the operator.
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

/// Logs a change that [`sign_change`] made. It is in force from the next
/// statement on. One that is in the log already is not logged again.
///
/// No [`Service`] can have the log open meanwhile. New keys count from its next
/// start on, and it needs their private keys: this looks for them first. The
/// private key of a receipt key that is no longer active is not needed.
///
/// `anchor` is as in [`Service::open_with_anchor`]. If the policy in force names
/// witnesses, they are asked first for what they know of this log, as
/// [`Service::ask_witnesses`] does; `access` says how.
///
/// # Errors
///
/// [`Error`] if the change was logged before and is no longer in force. [`Error`]
/// too if it does not follow the state of the log, if no operator key of the
/// policy in force signed it, if a private key is missing, or if the log cannot
/// be written. While the log is [`read_only`](Service::read_only) only
/// [`Change::Override`] is taken, and not even that if the anchor file or a
/// witness knows a state that this log does not have.
pub fn apply(
    directory: &Path,
    anchor: Option<&Path>,
    access: &WitnessAccess,
    change: Change,
    statement: &[u8],
) -> Result<Applied, Error> {
    apply_change(directory, anchor, access, change, statement, false)
}

/// [`apply`] for a log whose newest entry is more than an hour ahead of the clock of
/// this machine. The change gets the time of that entry, which is wrong.
///
/// # Errors
///
/// Those of [`apply`].
pub fn apply_with_wrong_times(
    directory: &Path,
    anchor: Option<&Path>,
    access: &WitnessAccess,
    change: Change,
    statement: &[u8],
) -> Result<Applied, Error> {
    apply_change(directory, anchor, access, change, statement, true)
}

fn apply_change(
    directory: &Path,
    anchor: Option<&Path>,
    access: &WitnessAccess,
    change: Change,
    statement: &[u8],
    is_allowed: bool,
) -> Result<Applied, Error> {
    let mut log = OpenLog::open(directory, anchor, scan::RECENT)?;
    let statement = store::read_stored(statement)?;
    if Change::of(statement.cose().payload().unwrap_or_default())? != change {
        return Err(Error::new("the statement is of another type"));
    }
    log.ask_witnesses(access)?;
    let (id, form) = policy::registered(&statement);
    if log.rules.policy.is_own(&statement)
        && let Some((index, _)) = log.store.locate(&id)?
    {
        let what = match change {
            Change::Policy => "policy",
            Change::Keys => "keys statement",
            Change::Override if index + 1 != log.store.size() => {
                return Err(Error::new(format!("this override is entry {index} already")));
            }
            Change::Override => return log.applied(index, change),
        };
        if log.rules.in_force(change) != Some(&id) {
            return Err(Error::new(format!(
                "this {what} is entry {index} already, and a newer one is in force. To go back to \
                 what it says, sign that again as the next {what}"
            )));
        }
        // A crash can have come between the entry and the files.
        log.write_public_keys(directory)?;
        return log.applied(index, change);
    }
    let standing = log.store.standing()?;
    match (&standing, change) {
        (Standing::Confirmed, Change::Override) => return Err(Error::new(CONFIRMED)),
        (Standing::Unconfirmed(_), Change::Override) => {}
        (standing, _) => {
            if let Some(why) = standing.read_only() {
                return Err(Error::new(format!("the log is read-only: {why}")));
            }
        }
    }
    let is_from_before = log.store.is_from_before_clock();
    let clock = Clock::new(directory, log.store.numbers(), is_from_before, Box::new(now));
    let now = clock.now()?;
    if is_allowed {
        clock.allow_wrong_times(now);
    }
    clock.check(now).map_err(|wrong| Error::new(format!("the log is read-only: {wrong}")))?;
    clock::check_signed(statement.issued_at(), now)?;
    let next = log.rules.check(&statement, || {
        let State { size, root } = log.store.published().get()?;
        Ok((size, root))
    })?;
    let (keys, leaving) = if let Next::Keys(keys) = &next {
        read_receipt_keys(directory, keys)?;
        (keys, log.rules.keys.leaving(keys))
    } else {
        (&log.rules.keys, None)
    };
    // The first checkpoint that covers new keys is signed as they say, and by a
    // key that leaves with them: whoever knows the log by that one sees why.
    let origin = log.rules.policy.origin();
    let signer = Signer::read(Role::Log, directory, origin, &keys.checkpoint, leaving)?;
    if change == Change::Override {
        log.store.override_anchor(&log.anchor)?;
    }
    let index = log.store.size();
    let time = log.store.not_before(now);
    let entry = Entry { index, id, time, statement: form, classical: false };
    log.store.append(&[entry], Maker::Own, &signer)?;
    if let Some(message) = clock.taken() {
        eprintln!("{message}");
        // The entry is there, and has the time. If this is not stored, the next start
        // takes the clock again.
        if let Err(error) = log.store.knows_clock() {
            eprintln!("scitt-server: CLOCK: {error}");
        }
    }
    log.rules.take(index, id, next);
    log.write_public_keys(directory).map_err(|error| {
        let place = format!("the change is in the log as entry {index}, do the same again");
        error.within(&place)
    })?;
    log.applied(index, change)
}

/// A change that is in the log.
#[derive(Debug)]
pub struct Applied {
    entry: u64,
    rules: Rules,
    /// The checkpoint key that the change took away, and whether it signed the
    /// first checkpoint that covers the change.
    dropped: Option<(KeyLine, bool)>,
}

impl Applied {
    /// The number of its entry.
    #[must_use]
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    /// As [`Service::classical_issuers`].
    pub fn classical_issuers(&self) -> impl Iterator<Item = &str> {
        self.rules.policy.classical_issuers()
    }

    /// As [`Service::receipt_keys`].
    #[must_use]
    pub fn receipt_keys(&self) -> &[ReceiptKey] {
        &self.rules.keys.receipt
    }

    /// The classical checkpoint key that the log has no more after this change,
    /// and whether it signed the first checkpoint that covers the change. It did
    /// not if its private key was gone. **Whoever knows the log by it alone then
    /// sees no checkpoint of the change.**
    #[must_use]
    pub fn dropped_checkpoint_key(&self) -> Option<(&KeyLine, bool)> {
        self.dropped.as_ref().map(|(key, signed)| (key, *signed))
    }
}

/// The private key of an active receipt key.
type ActiveKey = (Algorithm, SigningKey);

/// The private keys of all active receipt keys of `keys`, in their order.
fn read_receipt_keys(directory: &Path, keys: &Keys) -> Result<Vec<ActiveKey>, Error> {
    let mut found = PrivateKeys::read(directory, files::RECEIPT_KEY_NAMES)?;
    let active = keys.receipt.iter().filter(|key| key.is_active());
    active.map(|key| Ok((key.algorithm(), found.take(key.key())?))).collect()
}

/// A log that no other process has open, compared with its anchor file.
#[derive(Debug)]
struct OpenLog {
    store: Store,
    rules: Rules,
    anchor: PathBuf,
    cosigners: Cosigners,
    /// What was not read yet.
    rest: Rest,
    /// The last field, so that it is given back after the database is closed.
    lock: WriteLock,
}

impl OpenLog {
    /// Reads the newest entries, about `most`, or all if the check beside an
    /// earlier service found something.
    fn open(directory: &Path, anchor: Option<&Path>, most: u64) -> Result<Self, Error> {
        let database = directory.join(files::DATABASE);
        if !files::is_file(&database)? {
            let text = format!("{}: there is no log here", directory.display());
            return Err(Error::new(text));
        }
        let lock = WriteLock::take(directory)?;
        let mut store = Store::open(&database)?;
        let rules = store.rules()?;
        // Without the private key the use of the log fails later, and says so.
        let key = PrivateKeys::read(directory, Role::Log.files().1)
            .and_then(|mut keys| keys.take(rules.keys.checkpoint[0].key()));
        let seal = key.map_or(Ok(None), |key| Seal::new(&key, rules.policy.name()))?;
        let damage = directory.join(files::DAMAGE);
        let most = match store.begin(seal, rules.policy.name())? {
            _ if damage.exists() => u64::MAX,
            Known::Record => most,
            Known::Nothing(why) => {
                if store.size() > most {
                    eprintln!(
                        "FULL CHECK: every entry is compared before the log is used, which takes \
                         minutes for a long log, because {why}."
                    );
                }
                u64::MAX
            }
        };
        let now = now()?;
        let mut rest = store.check(&rules, most, now)?;
        let anchor = anchor.map_or_else(|| store.anchor_path(), |path| Ok(path.to_owned()))?;
        let cosigners = Cosigners::new(&rules)?;
        store.confirm(&anchor, cosigners.can_ask(), most == u64::MAX)?;
        // A new file can take the place of one that does not know the log.
        if matches!(store.standing()?, Standing::Confirmed | Standing::Unasked(None)) {
            rest.anchors = store.older_anchors();
        }
        if rest.is_empty() {
            store.set_checked(None, now)?;
        }
        if most == u64::MAX {
            // Somebody has repaired the log.
            files::replace(&damage, "")?;
        }
        Ok(Self { store, rules, anchor, cosigners, rest, lock })
    }

    fn ask_witnesses(&mut self, access: &WitnessAccess) -> Result<(), Error> {
        self.cosigners.set_access(access)?;
        if let Standing::Unasked(_) = self.store.standing()? {
            self.cosigners.load(&mut self.store, &self.rules)?;
            let answers = self.cosigners.ask()?;
            self.cosigners.settle(&mut self.store, &self.anchor, &answers)?;
        }
        Ok(())
    }

    /// What to say of a change that is entry `entry`, the newest of its kind.
    fn applied(self, entry: u64, change: Change) -> Result<Applied, Error> {
        let Self { store, mut rules, .. } = self;
        let dropped = match rules.leaving.take().filter(|_| change == Change::Keys) {
            Some(key) => {
                let note = store.checkpoint(Some(entry + 1))?;
                let note = note.ok_or_else(|| Error::new("the change has no checkpoint"))?;
                let signed = checkpoint::is_signed_by(&note, &key)?;
                Some((key, signed))
            }
            None => None,
        };
        Ok(Applied { entry, rules, dropped })
    }

    /// Lets the files with public keys say what the log says, if this is its
    /// newest state.
    fn write_public_keys(&self, directory: &Path) -> Result<(), Error> {
        write_public_keys_of(&self.store.standing()?, directory, &self.rules)
    }
}

/// A log that takes statements and gives receipts. One process has it open at
/// a time.
#[derive(Debug)]
pub struct Service {
    /// The check of the entries that the start did not read.
    _background: Option<Background>,
    readers: Readers,
    writer: Writer,
    /// After all that only read: the last connection that is closed moves the
    /// write-ahead log into the database, and has to be one that can write.
    pub(crate) store: Arc<SharedStore>,
    rules: Rules,
    /// The key that signs receipts, one for ML-DSA.
    key: ActiveKey,
    /// Those that sign if a client asks for their algorithm.
    other_keys: Vec<ActiveKey>,
    key_set: KeySet,
    url: String,
    pub(crate) numbers: Arc<LogNumbers>,
    directory: PathBuf,
    min_free_disk: u64,
    clock: Arc<Clock>,
    /// When the operator was last told that a checkpoint is missing.
    last_damage_notice: Mutex<Option<Instant>>,
    /// Whether the operator was last told that a disk is almost full, and when.
    disk_notice: Mutex<(bool, Option<Instant>)>,
    refused: Refused,
    /// Only a service that is offered over HTTP has limits.
    rates: Option<Rates>,
    pub(crate) anchor: PathBuf,
    standing: Arc<Mutex<Standing>>,
    pub(crate) cosigners: Cosigners,
    /// The log has new entries, which the witnesses have not signed.
    pub(crate) grown: Notify,
    /// The last field, so that it is given back after the database is closed.
    _lock: WriteLock,
}

/// What becomes of a statement that the policy lets in.
pub(crate) enum Admitted {
    /// It is one of the service itself, and in the log.
    Known(Registered),
    /// It is given to the writer.
    Waits(Ticket),
}

/// What a receipt and the limits need besides the place in the log.
pub(crate) struct Ticket {
    id: Hash,
    subject: String,
    /// It counts for the limit of its issuer.
    reserved: Option<Reserved>,
}

/// A statement that is in the log and on the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    id: Hash,
    pub(crate) index: u64,
    receipt: Option<Vec<u8>>,
}

impl Registered {
    /// The identifier of the entry: the SHA-256 of the statement as it is
    /// registered.
    #[must_use]
    pub const fn id(&self) -> &Hash {
        &self.id
    }

    /// The receipt; `None` if the policy lets it wait for witnesses
    /// ([`Setup::receipt_after_quorum`]). [`Service::receipt`] gives it when enough have
    /// signed: [`serve`](crate::serve) asks them, and so does
    /// [`Service::send_checkpoint`].
    #[must_use]
    pub fn receipt(&self) -> Option<&[u8]> {
        self.receipt.as_deref()
    }
}

impl Service {
    /// Opens the log that [`init`] made in `directory`.
    ///
    /// The tree is computed from the tiles and compared with the newest
    /// checkpoint and its signature. Each of the newest 65,536 statements is
    /// compared with its identifier, and that with the tiles.
    ///
    /// In a longer log the older statements are compared by a thread of their own
    /// while the service runs. If one is wrong, every use of the service is an
    /// error from then on, and the next start reads the whole log first. The file
    /// `damage.txt` says what was found. [`open_checked`](Self::open_checked)
    /// reads everything before it returns.
    ///
    /// Not found is a changed time of registration, which is not in the tree.
    /// The signatures of issuers are for [`verify`](crate::verify) to check.
    ///
    /// The anchor file then says whether this is the newest state of the log.
    /// If it does not, the service gives receipts and registers nothing: see
    /// [`read_only`](Self::read_only). If the policy names witnesses, they have to
    /// be asked first too.
    ///
    /// # Errors
    ///
    /// [`Error`] if another process has the log open, if others than the owner
    /// can use a file with a private key, if the private key of an active receipt
    /// key or of a checkpoint key is missing, or if anything in the log does not
    /// fit.
    pub fn open(directory: &Path) -> Result<Self, Error> {
        Self::open_with_anchor(directory, None)
    }

    /// [`open`](Self::open) with the anchor file at another path than the one
    /// that the log was made with. If there is still a file at that one, it is
    /// compared too: the log is read-only if it knows a newer state.
    ///
    /// # Errors
    ///
    /// Those of [`open`](Self::open).
    pub fn open_with_anchor(directory: &Path, anchor: Option<&Path>) -> Result<Self, Error> {
        Self::start(directory, anchor, scan::RECENT)
    }

    /// [`open_with_anchor`](Self::open_with_anchor), and every statement and tile
    /// is compared before it returns. This takes minutes for each 10 million
    /// entries.
    ///
    /// # Errors
    ///
    /// Those of [`open`](Self::open).
    pub fn open_checked(directory: &Path, anchor: Option<&Path>) -> Result<Self, Error> {
        Self::start(directory, anchor, u64::MAX)
    }

    pub(crate) fn start(directory: &Path, anchor: Option<&Path>, most: u64) -> Result<Self, Error> {
        let log = OpenLog::open(directory, anchor, most)?;
        let keys = &log.rules.keys;
        let mut active = read_receipt_keys(directory, keys)?.into_iter();
        let key = active.next().ok_or_else(|| Error::new("no receipt key is active"))?;
        let origin = log.rules.policy.origin();
        let signer = Signer::read(Role::Log, directory, origin, &keys.checkpoint, None)?;
        let key_set = KeySet::new(&keys.receipt)?;
        // A crash can have come between new keys and the files.
        log.write_public_keys(directory)?;
        let OpenLog { mut store, rules, anchor, cosigners, rest, lock } = log;
        cosigners.load(&mut store, &rules)?;
        let (numbers, published) = (store.numbers(), store.published());
        let (url, standing) = (store.url()?, store.shared_standing());
        let readers = Readers::new(
            &directory.join(files::DATABASE),
            Arc::clone(&published),
            rules.policy.receipt_after_quorum(),
        );
        let is_from_before = store.is_from_before_clock();
        let store = Arc::new(SharedStore::new(store));
        let clock = Clock::new(directory, Arc::clone(&numbers), is_from_before, Box::new(now));
        let clock = Arc::new(clock);
        let of_writer = Arc::clone(&clock);
        // It can have jumped while a statement waited.
        let time = move || {
            let now = of_writer.now()?;
            of_writer.check(now).map_err(|wrong| Refusal::read_only(wrong.for_clients()))?;
            Ok(now)
        };
        let background = (!rest.is_empty()).then(|| {
            let (directory, name) = (directory.to_owned(), rules.policy.name().to_owned());
            let log = Checked { directory, name, store: Arc::clone(&store) };
            Background::start(rest, log, Arc::clone(&numbers), published)
        });
        Ok(Self {
            anchor,
            standing,
            cosigners,
            grown: Notify::new(),
            url,
            numbers,
            writer: Writer::start(Arc::clone(&store), signer, time)?,
            store,
            _background: background.transpose()?,
            readers,
            rules,
            key,
            other_keys: active.collect(),
            key_set,
            directory: directory.to_owned(),
            min_free_disk: MIN_FREE_DISK,
            clock,
            last_damage_notice: Mutex::new(None),
            disk_notice: Mutex::default(),
            refused: Refused::default(),
            rates: None,
            _lock: lock,
        })
    }

    /// Brings a log of 0.1.0 to the format of this version, if this is known to be
    /// its newest state.
    pub(crate) fn convert(&self) -> Result<(), Error> {
        self.store.lock()?.convert()
    }

    /// How the witnesses that the policy names are reached. Without this it is as
    /// [`WitnessAccess::default`] says.
    ///
    /// # Errors
    ///
    /// [`Error`] if a file or a URL in `access` cannot be used.
    pub fn witness_access(mut self, access: &WitnessAccess) -> Result<Self, Error> {
        self.cosigners.set_access(access)?;
        Ok(self)
    }

    /// Whether the policy asks for the signature of a witness.
    #[must_use]
    pub fn needs_witnesses(&self) -> bool {
        !self.rules.policy.witnesses().is_enough(|_| false)
    }

    /// Whether a receipt waits until enough witnesses have signed a checkpoint that
    /// covers its entry.
    #[must_use]
    pub const fn receipt_after_quorum(&self) -> bool {
        self.readers.after_quorum()
    }

    /// What to say of a log that is read-only.
    #[must_use]
    pub const fn what_read_only_means(&self) -> &'static str {
        if self.receipt_after_quorum() {
            "Nothing is registered. Receipts are given, but not those that wait for witnesses: \
             their signatures cannot be stored."
        } else {
            "Receipts are given, and nothing is registered."
        }
    }

    /// Whether enough witnesses have signed the newest checkpoint.
    pub(crate) fn has_quorum(&self) -> Result<bool, Error> {
        self.readers.has_quorum()
    }

    /// In how many seconds a client should ask again for the receipt of the entry
    /// at `index`, which waits for witnesses.
    pub(crate) fn retry_after(&self, index: u64) -> u64 {
        self.cosigners.retry_after(index, self.numbers.uncovered().unwrap_or_default())
    }

    /// What the operator has to hear at each start about the witnesses.
    pub fn witness_warnings(&self) -> impl Iterator<Item = &str> {
        self.cosigners.warnings().iter().map(String::as_str)
    }

    /// The witnesses are asked: a crash can have come between new keys and the
    /// files with the public ones.
    pub(crate) fn has_settled(&self) -> Result<(), Error> {
        write_public_keys_of(&self.standing()?, &self.directory, &self.rules)
    }

    pub(crate) fn standing(&self) -> Result<Standing, Error> {
        Ok(store::lock(&self.standing)?.clone())
    }

    /// Why nothing is registered, if nothing confirms that this is the newest
    /// state of the log. This can change while the service runs: a log whose
    /// policy names witnesses waits for [`ask_witnesses`](Self::ask_witnesses) or
    /// [`serve`](crate::serve), and one of them can show a newer state later.
    #[must_use]
    pub fn read_only(&self) -> Option<String> {
        match self.standing() {
            Ok(standing) => standing.read_only().map(str::to_owned),
            Err(error) => Some(error.to_string()),
        }
    }

    /// Whether the witnesses have still to be asked for what they know.
    #[must_use]
    pub fn waits_for_witnesses(&self) -> bool {
        matches!(self.standing(), Ok(Standing::Unasked(_)))
    }

    /// How many seconds the newest entry is ahead of the clock. The time of an
    /// entry never goes back, so new entries get the time of the newest until
    /// the clock has passed it.
    ///
    /// # Errors
    ///
    /// [`Error`] if the clock is before 1970.
    pub fn clock_behind(&self) -> Result<u64, Error> {
        Ok(self.numbers.ahead_of(now()?))
    }

    /// What the operator has to hear if the newest entry is ahead of the clock.
    ///
    /// # Errors
    ///
    /// Those of [`clock_behind`](Self::clock_behind).
    pub fn clock_warning(&self) -> Result<Option<String>, Error> {
        Ok(clock::behind_warning(self.clock_behind()?, self.clock.allows_wrong_times()))
    }

    /// Lets the log go on while its newest entry is more than an hour ahead of the
    /// clock of this machine. Without this nothing is registered then. Each new entry
    /// gets the time of the newest, which is wrong. Returns whether the log needs that
    /// now.
    ///
    /// # Errors
    ///
    /// Those of [`clock_behind`](Self::clock_behind).
    pub fn allow_wrong_times(&self) -> Result<bool, Error> {
        Ok(self.clock.allow_wrong_times(self.clock.now()?))
    }

    /// Why no entry can be made with the clock of this machine, and what helps. `None`
    /// if one can.
    ///
    /// # Errors
    ///
    /// Those of [`clock_behind`](Self::clock_behind).
    pub fn wrong_clock(&self) -> Result<Option<String>, Error> {
        let wrong = self.clock.check(self.clock.now()?).err();
        Ok(wrong.map(|wrong| wrong.to_string()))
    }

    /// The time of the newest entry, for people.
    #[must_use]
    pub fn newest_time(&self) -> String {
        certificate::utc(self.numbers.not_before(0))
    }

    /// Takes the clock of this machine for right, because the operator has looked
    /// at it. Without this nothing is registered while the clock is more than 31
    /// days ahead of the last good time that the log knows: that of the newest
    /// entry, or the one that [`serve`](crate::serve) writes down once an hour.
    /// Once is enough. Returns the time, for people, and whether the log needed that.
    ///
    /// # Errors
    ///
    /// [`Error`] if the clock is from before this version, or if the time cannot be
    /// written into the directory of the log.
    pub fn confirm_clock(&self) -> Result<(String, bool), Error> {
        let (time, is_needed) = self.clock.confirm()?;
        self.store.lock()?.knows_clock()?;
        Ok((certificate::utc(time), is_needed))
    }

    /// Tells the operator if the clock ends the registration, or lets it go on.
    pub(crate) fn watch_clock(&self) {
        let watched = self.clock.watch();
        let is_written = watched.is_ok();
        match watched {
            Ok(None) => {}
            Ok(Some(message)) => eprintln!("{message}"),
            Err(error) => eprintln!("scitt-server: CLOCK: {error}"),
        }
        if let Some(message) = self.clock.taken() {
            eprintln!("{message}");
            // Without the file the next start has to take the clock again.
            let stored = || self.store.lock().and_then(|mut store| store.knows_clock());
            if is_written && let Err(error) = stored() {
                eprintln!("scitt-server: CLOCK: {error}");
            }
        }
    }

    /// Whether the policy in force takes statements of the issuer `name`.
    #[must_use]
    pub fn has_issuer(&self, name: &str) -> bool {
        self.rules.policy.has_issuer(name)
    }

    /// The issuers that may sign with a classical algorithm, without ML-DSA.
    pub fn classical_issuers(&self) -> impl Iterator<Item = &str> {
        self.rules.policy.classical_issuers()
    }

    /// The JSON with which the operator lets the log go on from the state that
    /// it has now, although nothing confirms it. **If the log ever had
    /// more entries, it then contradicts receipts that are out.**
    ///
    /// # Errors
    ///
    /// [`Error`] if the log is confirmed, or if the anchor file or a witness knows
    /// a state that this log does not have: then nobody can go on. [`Error`] too if
    /// the witnesses have not been [asked](Self::ask_witnesses).
    pub fn next_override(&self) -> Result<String, Error> {
        match self.standing()? {
            Standing::Confirmed => Err(Error::new(CONFIRMED)),
            Standing::Contradicted(why) => Err(Error::new(why)),
            standing @ Standing::Unasked(_) => {
                Err(Error::new(standing.read_only().unwrap_or_default()))
            }
            Standing::Unconfirmed(_) => {
                let State { size, root } = self.readers.published().get()?;
                self.rules.draft_override(size, &root)
            }
        }
    }

    /// Whether the anchor file is on the same file system as the log. One
    /// snapshot of that file system then takes both back, and a start finds
    /// nothing.
    #[must_use]
    pub fn anchor_is_beside_log(&self) -> bool {
        let device = |path: &Path| path.metadata().map(|found| found.dev()).ok();
        let log = device(&self.directory);
        log.is_some() && device(files::parent(&self.anchor)) == log
    }

    /// Registers nothing while fewer bytes than this are free on the disk of
    /// the log. Receipts are given all the same. Without this it is 256 MiB.
    /// The disk of the anchor file needs 1 MiB, or this if it is less.
    #[must_use]
    pub const fn min_free_disk(mut self, bytes: u64) -> Self {
        self.min_free_disk = bytes;
        self
    }

    pub(crate) fn with_client_limits(mut self, limits: ClientLimits) -> Self {
        self.rates = Some(Rates::new(limits));
        self
    }

    pub(crate) const fn rates(&self) -> Option<&Rates> {
        self.rates.as_ref()
    }

    /// The free bytes on the disks of the log and of the anchor file, and
    /// whether one has too few.
    pub(crate) fn disks(&self) -> Disks {
        let free = |path: &Path| {
            let found = rustix::fs::statvfs(path).ok()?;
            Some(found.f_bavail.saturating_mul(found.f_frsize))
        };
        let (log, anchor) = (free(&self.directory), free(files::parent(&self.anchor)));
        let low = |free: Option<u64>, limit| free.is_some_and(|free| free < limit);
        let log_too_low = low(log, self.min_free_disk);
        let too_low = log_too_low || low(anchor, self.min_free_disk.min(MIN_FREE_ANCHOR_DISK));
        Disks { log, anchor, log_too_low, too_low }
    }

    /// What the operator has to hear at the time `now` about the disks: when one is
    /// almost full, and when there is room again. A disk at the limit can go up and
    /// down, so it is at most one line a minute.
    fn disk_news(&self, now: Instant) -> Option<String> {
        let disks = self.disks();
        let mut notice = self.disk_notice.lock().ok()?;
        let is_soon = |last: Instant| now.duration_since(last) < Duration::from_secs(60);
        if disks.too_low == notice.0 || notice.1.is_some_and(is_soon) {
            return None;
        }
        *notice = (disks.too_low, Some(now));
        if !disks.too_low {
            return Some(
                "READ-ONLY ended: the disks of the log and of its anchor file have room again."
                    .to_owned(),
            );
        }
        let (what, path, free, limit) = if disks.log_too_low {
            ("the log", self.directory.as_path(), disks.log, self.min_free_disk)
        } else {
            let limit = self.min_free_disk.min(MIN_FREE_ANCHOR_DISK);
            ("the anchor file", files::parent(&self.anchor), disks.anchor, limit)
        };
        Some(format!(
            "READ-ONLY: the disk of {what}, at {}, has {} KiB free, and {} KiB are needed. Make room, \
             and the log goes on by itself. Until then receipts are given, and nothing is registered.",
            path.display(),
            free.unwrap_or_default() >> 10,
            limit.div_ceil(1024)
        ))
    }

    /// Tells the operator what the disks do to the registration.
    pub(crate) fn watch_disks(&self) {
        if let Some(message) = self.disk_news(Instant::now()) {
            eprintln!("{message}");
        }
    }

    /// The refusal of a statement in the name of `issuer`. The operator hears of it if
    /// the policy has that issuer: another name can be anything.
    fn refuse(&self, issuer: &str, refusal: Refusal) -> RegisterError {
        if self.has_issuer(issuer) {
            self.refused.add(issuer, &refusal);
        }
        refusal.into()
    }

    /// Tells the operator whose statements were refused, and why.
    pub(crate) fn tell_refused(&self) {
        for line in self.refused.take(Instant::now()) {
            eprintln!("{line}");
        }
    }

    /// The numbers for the operator, while `queue` requests use the log.
    pub(crate) fn metrics(&self, counts: &Counts, queue: usize) -> String {
        let disks = self.disks();
        // Only a panic in the middle of a change leaves none.
        let standing = self.standing().unwrap_or(Standing::Unasked(None));
        let mut witnesses = self.cosigners.state(&standing);
        if let Some(state) = witnesses.as_mut().filter(|_| self.receipt_after_quorum()) {
            match self.readers.waiting() {
                Ok(waiting) => state.waiting = Some(waiting),
                // The other numbers are given all the same.
                Err(error) => {
                    self.numbers.add_error();
                    eprintln!("scitt-server: METRICS: the waiting receipts: {error}");
                }
            }
        }
        let by_witness = witnesses.as_ref().is_some_and(|state| state.contradict);
        let unconfirmed = match standing {
            Standing::Confirmed | Standing::Unasked(None) => false,
            Standing::Unasked(Some(_)) | Standing::Unconfirmed(_) => true,
            Standing::Contradicted(_) => !by_witness,
        };
        let time = now().unwrap_or(0);
        let wrong_clock = self.clock.check(time).is_err();
        let now = Now { time, queue, disks, unconfirmed, wrong_clock };
        let rates = self.rates().map(Rates::numbers);
        metrics::text(&self.numbers, counts, rates, now, witnesses.as_ref())
    }

    /// Registers a statement, and returns when it is on the disk. The same
    /// statement again gives a new receipt for the same entry. Statements that
    /// several threads register at once share one write.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Refused`] if the policy says no, and
    /// [`RegisterError::Failed`] if the log cannot be written.
    pub fn register(&self, statement: &[u8]) -> Result<Registered, RegisterError> {
        let (sender, written) = mpsc::sync_channel(1);
        let done = move |place| {
            // The other end is there until the place has come.
            let _ = sender.send(place);
        };
        match self.admit(statement, done)? {
            Admitted::Known(known) => Ok(known),
            Admitted::Waits(ticket) => {
                let place = written.recv().map_err(|_| store::poisoned())??;
                Ok(self.complete(ticket, place)?)
            }
        }
    }

    /// Checks a statement and gives it to the writer, who calls `done` when it is
    /// on the disk. [`complete`](Self::complete) comes next.
    pub(crate) fn admit(
        &self,
        statement: &[u8],
        done: impl FnOnce(Result<Place, RegisterError>) + Send + 'static,
    ) -> Result<Admitted, RegisterError> {
        let statement = Statement::read(statement).map_err(Refusal::from)?;
        let (id, form) = policy::registered(&statement);
        let now = self.clock.now()?;
        let of_clock =
            self.clock.check(now).map_err(|wrong| Refusal::read_only(wrong.for_clients()));
        let time = self.numbers.not_before(now);
        let certificates = match self.rules.policy.check(&statement, time) {
            Ok(certificates) => certificates,
            Err(refusal) => {
                // The service's own statements do not pass, but are in the log. And
                // what is in the log stays there when its certificates expire.
                let is_time = refusal.word() == Category::CertificateTime.as_str();
                let can_be_there = self.rules.policy.is_own(&statement) || is_time;
                if can_be_there && let Some(known) = self.registered(&id, &self.key)? {
                    return Ok(Admitted::Known(known));
                }
                // Not the certificate is wrong then, but the clock.
                if is_time {
                    of_clock?;
                }
                return Err(self.refuse(statement.issuer(), refusal));
            }
        };
        if let Err(refusal) = of_clock {
            let known = self.registered(&id, &self.key)?;
            return known.map(Admitted::Known).ok_or_else(|| refusal.into());
        }
        self.standing()?.check()?;
        if self.disks().too_low {
            let detail = "read-only: the disk of the log or of its anchor file is almost full";
            return Err(Refusal::read_only(detail).into());
        }
        // After the signature, because everybody can send a statement in the name
        // of an issuer. One that is in the log takes nothing from the issuer.
        let reserved = if let Some(rates) = self.rates() {
            if let Some(known) = self.registered(&id, &self.key)? {
                return Ok(Admitted::Known(known));
            }
            let reserved = rates.reserve(statement.issuer(), &id);
            let refuse = |over| self.refuse(statement.issuer(), rates.refuse_issuer(over));
            Some(reserved.map_err(refuse)?)
        } else {
            None
        };
        let classical = policy::is_classical(&statement, certificates.as_ref());
        self.writer.add(New { id, statement: form, classical, certificates }, done)?;
        let subject = statement.subject().to_owned();
        Ok(Admitted::Waits(Ticket { id, subject, reserved }))
    }

    /// The receipt of a statement that the writer has put into the log, or none if
    /// it has to wait for witnesses.
    pub(crate) fn complete(&self, ticket: Ticket, place: Place) -> Result<Registered, Error> {
        let Ticket { id, subject, reserved } = ticket;
        if let Some(reserved) = reserved.filter(|_| place.is_new) {
            reserved.keep();
        }
        self.grown.notify_one();
        let index = place.index;
        let state = if self.receipt_after_quorum() {
            self.readers.state_for(index)?
        } else {
            Some(place.state)
        };
        let receipt = |state| {
            let proof = self.readers.proof(state, index, &id)?;
            self.sign(&id, &subject, place.time, &proof, &self.key)
        };
        let receipt = state.map(receipt).transpose()?;
        Ok(Registered { id, index, receipt })
    }

    /// Why the log cannot be used any more, if the check beside the service found
    /// something or a write failed.
    pub(crate) fn failure(&self) -> Option<Error> {
        self.readers.published().failure().cloned()
    }

    /// How many of the older entries the check beside the service has still to
    /// compare.
    #[must_use]
    pub fn unchecked(&self) -> u64 {
        self.numbers.unchecked()
    }

    /// A new receipt for the entry `id`, under the first active receipt key;
    /// `None` if there is no such entry, and also while the receipt waits for
    /// witnesses ([`Setup::receipt_after_quorum`]): then
    /// [`statement`](Self::statement) has the entry.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read.
    pub fn receipt(&self, id: &Hash) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.registered(id, &self.key)?.and_then(|found| found.receipt))
    }

    /// [`receipt`](Self::receipt) under the first active key with this
    /// algorithm; `None` also if there is no such key.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read.
    pub fn receipt_with_algorithm(
        &self,
        id: &Hash,
        algorithm: Algorithm,
    ) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.registered_under(id, algorithm)?.and_then(|found| found.receipt))
    }

    /// The entry `id` with its receipt, under the first active key or that with an
    /// algorithm; `None` if there is no such entry or key.
    pub(crate) fn find(
        &self,
        id: &Hash,
        algorithm: Option<Algorithm>,
    ) -> Result<Option<Registered>, Error> {
        match algorithm {
            None => self.registered(id, &self.key),
            Some(algorithm) => self.registered_under(id, algorithm),
        }
    }

    fn registered_under(
        &self,
        id: &Hash,
        algorithm: Algorithm,
    ) -> Result<Option<Registered>, Error> {
        let mut keys = std::iter::once(&self.key).chain(&self.other_keys);
        let key = keys.find(|(known, _)| *known == algorithm);
        key.map_or(Ok(None), |key| self.registered(id, key))
    }

    fn registered(&self, id: &Hash, key: &ActiveKey) -> Result<Option<Registered>, Error> {
        let Some((entry, proof)) = self.readers.find_with_proof(id)? else {
            return Ok(None);
        };
        let receipt = |proof| {
            let statement = store::read_stored(&entry.statement)?;
            self.sign(id, statement.subject(), entry.time, &proof, key)
        };
        let receipt = proof.map(receipt).transpose()?;
        Ok(Some(Registered { id: *id, index: entry.index, receipt }))
    }

    /// The signed statement with the policy or the keys in force. There is none
    /// for [`Change::Override`].
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read.
    pub fn in_force(&self, change: Change) -> Result<Option<Vec<u8>>, Error> {
        self.rules.in_force(change).map_or(Ok(None), |id| self.statement(id))
    }

    /// The statement of the entry `id`, as it is registered.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read.
    pub fn statement(&self, id: &Hash) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.readers.find(id)?.map(|entry| entry.statement))
    }

    /// The signed checkpoint of a size, or the newest one, as text. There is
    /// one for each size that the log had after a registration.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read.
    pub fn checkpoint(&self, size: Option<u64>) -> Result<Option<Vec<u8>>, Error> {
        self.readers.checkpoint(size)
    }

    /// The newest signed checkpoint that enough witnesses have signed, if there is
    /// one. If the policy asks for no witness, it is the newest of all.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be read.
    pub fn witnessed_checkpoint(&self) -> Result<Option<Vec<u8>>, Error> {
        self.readers.witnessed_checkpoint()
    }

    /// The [proof file](scitt::log_proof) of the entry with this identifier, for
    /// the checkpoint of [`witnessed_checkpoint`](Self::witnessed_checkpoint).
    ///
    /// # Errors
    ///
    /// If the storage fails.
    pub fn log_proof(&self, id: &Hash) -> Result<EntryProof, Error> {
        let proof = self.readers.log_proof(id)?;
        if let EntryProof::Damaged(what) = &proof {
            self.report_damage(what);
        }
        Ok(proof)
    }

    /// Tells the operator, once a minute at most.
    fn report_damage(&self, what: &str) {
        let Ok(mut last) = self.last_damage_notice.lock() else { return };
        if last.is_none_or(|last| last.elapsed() >= Duration::from_secs(60)) {
            *last = Some(Instant::now());
            eprintln!(
                "scitt-server: DAMAGED DATABASE: {what}. No proof of an entry can be given with \
                 it. Stop the service, and check the log with `scitt-server verify`."
            );
        }
    }

    /// The keys that verify the checkpoints.
    #[must_use]
    pub fn checkpoint_keys(&self) -> &[KeyLine] {
        &self.rules.keys.checkpoint
    }

    pub(crate) fn tile(&self, request: &Request) -> Result<Option<Vec<u8>>, Error> {
        self.readers.tile(request)
    }

    /// 256 statements with their times in CBOR, and whether there are so many.
    pub(crate) fn statements(&self, number: u64) -> Result<Option<(Vec<u8>, bool)>, Error> {
        self.readers.statements(number)
    }

    fn sign(
        &self,
        id: &Hash,
        subject: &str,
        time: u64,
        proof: &InclusionProof,
        (algorithm, key): &ActiveKey,
    ) -> Result<Vec<u8>, Error> {
        let claims = LogClaims::new(self.rules.policy.name(), subject, time);
        let public = key.public_key();
        let unsigned = UnsignedReceipt::new(id, proof, &claims, public, *algorithm)?;
        Ok(unsigned.sign(key)?)
    }

    /// The name of the log in its receipts.
    #[must_use]
    pub fn name(&self) -> &str {
        self.rules.policy.name()
    }

    /// The address at which clients reach the service.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The key that verifies the receipts, one for ML-DSA. A client can ask for
    /// those of another one, see [`receipt_keys`](Self::receipt_keys).
    #[must_use]
    pub const fn receipt_key(&self) -> &PublicKey {
        self.key.1.public_key()
    }

    /// The receipt keys as clients fetch them.
    pub(crate) const fn key_set(&self) -> &KeySet {
        &self.key_set
    }

    /// Every receipt key that the log ever had, in the order of preference.
    #[must_use]
    pub fn receipt_keys(&self) -> &[ReceiptKey] {
        &self.rules.keys.receipt
    }

    /// The number of entries, with the two of the service itself.
    ///
    /// # Errors
    ///
    /// [`Error`] if the log cannot be used any more.
    pub fn size(&self) -> Result<u64, Error> {
        Ok(self.readers.published().get()?.size)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use scitt::statement::{Draft, HashAlgorithm};

    use super::*;

    /// SRV-307, for the disk of the anchor file. Nothing here writes to the paths
    /// that are put in: they only say whose free space counts.
    #[test]
    fn the_disk_of_the_anchor_file_needs_some_space_and_not_as_much() {
        let directory = std::env::temp_dir().join(format!("scitt-service-{}", std::process::id()));
        std::fs::create_dir(&directory).expect("a directory");
        let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let setup = Setup::new("https://log.example").issuer("urn:x", key.public_key().clone());
        let data = directory.join("log");
        init(&data, &setup).expect("a log");
        let statement = |subject| {
            let digest = HashAlgorithm::Sha256.digest(b"content");
            let draft = Draft::hash_envelope("urn:x", subject, HashAlgorithm::Sha256, &digest);
            let draft = draft.expect("a statement").key(key.public_key());
            let unsigned = draft.prepare(Algorithm::MlDsa65).expect("a statement");
            unsigned.sign(&key).expect("a signature")
        };
        let mut service = Service::open(&data).expect("the log").min_free_disk(1);
        let known = service.register(&statement("urn:1")).expect("both disks have space");

        // The file system of /proc has none.
        let anchor = std::mem::replace(&mut service.anchor, "/proc/log.anchor".into());
        let refused = service.register(&statement("urn:2")).expect_err("a full disk");
        assert!(
            matches!(&refused, RegisterError::Refused(refusal)
                if refusal.status() == 503 && refusal.word() == "read-only"),
            "{refused:?}"
        );
        assert!(service.receipt(known.id()).expect("the log").is_some(), "receipts are given");
        assert_eq!(service.size(), Ok(3), "nothing new");

        // The limit of the log is above the free space of the other disk.
        let free = |path: &Path| {
            let found = rustix::fs::statvfs(path).expect("a file system");
            found.f_bavail.saturating_mul(found.f_frsize)
        };
        // scripts/before-pr.sh puts the log in memory too.
        let device = |path: &Path| path.metadata().expect("a directory").dev();
        let others = ["/dev/shm", "/var/tmp"].map(PathBuf::from);
        let other = others.into_iter().find(|other| device(other) != device(&data));
        let mut disks = [data, other.expect("another disk")].map(|path| (free(&path), path));
        disks.sort();
        let [(less, small), (more, large)] = disks;
        assert!(less > MIN_FREE_ANCHOR_DISK, "this test needs {small:?} with some space");
        service.directory.clone_from(&large);
        service.anchor = small.join("log.anchor");
        let mut service = service.min_free_disk(less + (more - less) / 2);
        service.register(&statement("urn:3")).expect("the anchor file needs less than the log");
        service.directory = small;
        service.anchor = large.join("log.anchor");
        assert!(service.disks().too_low, "the log needs all of its limit");

        // The operator hears of the beginning and of the end, and not more often
        // than once a minute.
        let start = Instant::now();
        let mut news = |limit, seconds| {
            service.min_free_disk = limit;
            service.disk_news(start + Duration::from_secs(seconds)).unwrap_or_default()
        };
        assert_eq!(news(1, 0), "", "nothing to tell");
        let told = news(u64::MAX, 1);
        assert!(told.starts_with("READ-ONLY: the disk of the log, at "), "{told}");
        assert!(told.contains(" 18014398509481984 KiB are needed"), "{told}");
        assert_eq!(news(u64::MAX, 100), "", "it is told already");
        assert!(news(1, 100).starts_with("READ-ONLY ended: "));
        assert_eq!(news(u64::MAX, 159), "", "too soon");
        assert_eq!(news(1, 159), "", "it went by");
        assert!(news(u64::MAX, 160).starts_with("READ-ONLY: "));
        service.anchor = "/proc/log.anchor".into();
        service.disk_notice = Mutex::default();
        service.min_free_disk = 1;
        let told = service.disk_news(start).unwrap_or_default();
        assert!(told.starts_with("READ-ONLY: the disk of the anchor file, at /proc, "), "{told}");
        assert!(told.contains(" has 0 KiB free, and 1 KiB are needed"), "{told}");
        service.min_free_disk = 0;
        assert!(!service.disks().too_low, "a full disk has what an operator without a limit wants");
        drop((service, anchor));
        std::fs::remove_dir_all(&directory).expect("the directory");
    }
}
