// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The receipts of one statement, in it or in files of their own, and the
//! services that the user trusts. Section 20.3 of the specification.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use scitt::cbor::Value as Cbor;
use scitt::key::{Algorithm, PublicKey};
use scitt::receipt::{self, InclusionProof, Receipt, TrustedLog, VerifiedReceipt};
use scitt::statement::{CoseStatement, HashAlgorithm};
use scitt::{Category, ccf};
use serde_json::{Value, json};

use crate::commands::{key_to_json, trusted_log};
use crate::files;
use crate::keys::{KeyStates, StatesOptions};
use crate::proof::Proven;
use crate::report::{Exit, Failure, hex, utc};

/// The labels of a receipt: the kind of its tree, and its proofs.
const VDS: i64 = 395;
const VDP: i64 = 396;

/// The most receipts in one statement. Nobody signs label 394, so whoever
/// passes a statement on can fill it.
pub(crate) const MAX_RECEIPTS: usize = 64;

/// The receipts in a statement, not read.
pub(crate) fn receipts_in(statement: &CoseStatement) -> Result<Vec<&[u8]>, Failure> {
    let wrong = |error| Failure::input("the receipts in the statement", error);
    let receipts = statement.receipts().map_err(wrong)?;
    check_count(receipts.len())?;
    Ok(receipts)
}

pub(crate) fn check_count(receipts: usize) -> Result<(), Failure> {
    if receipts <= MAX_RECEIPTS {
        return Ok(());
    }
    let message = format!("{receipts} receipts for one statement: the most is {MAX_RECEIPTS}");
    Err(Failure::new(Exit::Input, "limit", message))
}

/// How the user names receipts and the services that may have signed them.
#[derive(Args)]
pub(crate) struct ReceiptOptions {
    /// A receipt that is not in the statement. The option can be there several
    /// times
    #[arg(long = "receipt", value_name = "FILE", requires = "service_keys")]
    receipts: Vec<PathBuf>,
    #[command(flatten)]
    pub(crate) trust: TrustOptions,
}

/// How the user names the services that count.
#[derive(Args)]
pub(crate) struct TrustOptions {
    /// The public key of a service, or all its keys in one file. It must have
    /// come to you in a way you trust. Once for each service
    #[arg(long = "service-key", value_name = "PEM")]
    service_keys: Vec<PathBuf>,
    /// Require that the receipts of the service name it like this (iss). With
    /// several services: once for each, in the order of their --service-key
    #[arg(long = "service-name", value_name = "NAME", requires = "service_keys")]
    service_names: Vec<String>,
    /// How many services have to have registered the statement: 1 if this is not
    /// there and a --service-key is. Two receipts of one service count once
    #[arg(long, value_name = "N", requires = "service_keys",
          value_parser = clap::value_parser!(u16).range(1..))]
    require_receipts: Option<u16>,
    #[command(flatten)]
    states: StatesOptions,
}

impl TrustOptions {
    /// How many services are needed.
    pub(crate) fn required(&self) -> usize {
        if self.service_keys.is_empty() { 0 } else { self.require_receipts.unwrap_or(1).into() }
    }

    /// The services, each with what is known of the states of its keys.
    pub(crate) fn services(&self) -> Result<Vec<Service>, Failure> {
        let wrong = |word, message| Err(Failure::new(Exit::Input, word, message));
        let count = self.service_keys.len();
        if !matches!(self.service_names.len(), 0) && self.service_names.len() != count {
            let message =
                "give a --service-name for each --service-key, in the same order, or none";
            return wrong("service-name", message.to_owned());
        }
        if self.required() > count {
            let message = format!(
                "{} services are required, and only {count} --service-key are there",
                self.required()
            );
            return wrong("require-receipts", message);
        }
        let mut states = self.states.read_all()?;
        let mut services: Vec<Service> = Vec::with_capacity(count);
        for (at, path) in self.service_keys.iter().enumerate() {
            let keys = files::read_public_keys(path)?;
            if let Some(other) = services.iter().find(|other| other.has_one_of(&keys)) {
                let message = format!(
                    "{} and {} have the same key: they are one service, and its keys belong into \
                     one file",
                    other.path.display(),
                    path.display()
                );
                return wrong("key", message);
            }
            let of_keys = states.iter().position(|states| count == 1 || states.names_one_of(&keys));
            let states = of_keys.map(|at| states.remove(at));
            let name = self.service_names.get(at).map(String::as_str);
            let log = trusted_log(keys.clone(), name, states.as_ref())?;
            let name = states.as_ref().map(KeyStates::name).or(name).map(str::to_owned);
            services.push(Service { path: path.clone(), name, keys, log, states });
        }
        if states.is_empty() {
            return Ok(services);
        }
        let message = "a keys statement is of none of the services that you gave, or of one that \
                       has another keys statement already";
        Err(Failure::new(Exit::Check, "other-log", message))
    }
}

impl ReceiptOptions {
    /// The receipts in `statement`, and then those in files.
    pub(crate) fn sources(&self, statement: &CoseStatement) -> Result<Vec<Source>, Failure> {
        let mut sources = Source::inside(statement)?;
        for path in &self.receipts {
            sources.push(Source::from_file(path)?);
        }
        Ok(sources)
    }
}

/// A service that the user trusts.
pub(crate) struct Service {
    path: PathBuf,
    name: Option<String>,
    keys: Vec<PublicKey>,
    log: TrustedLog,
    pub(crate) states: Option<KeyStates>,
}

impl Service {
    fn has_one_of(&self, keys: &[PublicKey]) -> bool {
        self.keys.iter().any(|key| keys.contains(key))
    }

    #[cfg(feature = "mcp")]
    pub(crate) const fn log(&self) -> &TrustedLog {
        &self.log
    }

    #[cfg(feature = "mcp")]
    pub(crate) fn has_key(&self, key: &PublicKey) -> bool {
        self.keys.contains(key)
    }

    /// Checks a receipt under the keys of this service.
    fn verify(&self, receipt: &AnyReceipt, entry: &[u8; 32]) -> Result<Registration, scitt::Error> {
        let mut found = receipt.verify(entry, &self.log);
        if let (AnyReceipt::Ccf(_), Err(error)) = (receipt, &found) {
            let named = |log: TrustedLog| match &self.name {
                Some(name) => log.named(name),
                None => log,
            };
            let logs = self.keys.iter().cloned().map(TrustedLog::with_key).map(named);
            found = receipt.verify_with_one_of(entry, logs, *error);
        }
        match found {
            // It names another log, whatever key it is under.
            Err(error) if error.category() == Category::Issuer => Err(error),
            // The key need not be among those that the user trusts: fetch-keys
            // leaves it out, and the statement has it. This never proves more.
            Err(error) => {
                let withdrawn = self.states.as_ref().map(KeyStates::withdrawn_keys);
                let logs = withdrawn.unwrap_or_default().into_iter().map(TrustedLog::with_key);
                receipt.verify_with_one_of(entry, logs, error).map_err(|_| error)
            }
            found => found,
        }
    }

    /// Whether `receipt` says that it is of this service: then a check that
    /// fails is a fault, and not a sign that the user does not know the service.
    fn is_named_by(&self, receipt: &AnyReceipt) -> bool {
        let Some(id) = receipt.key_id() else {
            return self.name.is_some() && self.name.as_deref() == receipt.log_name();
        };
        let names = |key: &PublicKey| match receipt {
            // The SHA-256 of the key's SPKI in lower-case hexadecimal digits.
            AnyReceipt::Ccf(_) if id.len() == 64 => {
                id == hex(&HashAlgorithm::Sha256.digest(&key.to_spki())).as_bytes()
            }
            _ => id == key.thumbprint() || id == key.id(),
        };
        let withdrawn = self.states.as_ref().map(KeyStates::withdrawn_keys).unwrap_or_default();
        self.keys.iter().chain(&withdrawn).any(names)
    }
}

/// A receipt of a kind of tree that is known here.
enum AnyReceipt {
    Rfc9162(Receipt),
    Ccf(ccf::Receipt),
    /// A receipt with another tree.
    OtherTree,
    Malformed(scitt::Error),
}

impl AnyReceipt {
    fn read(bytes: &[u8]) -> Self {
        let unsupported = |error: &scitt::Error| error.category() == Category::Unsupported;
        match Receipt::read(bytes) {
            Ok(receipt) => Self::Rfc9162(receipt),
            Err(error) if unsupported(&error) => match ccf::Receipt::read(bytes) {
                Ok(receipt) => Self::Ccf(receipt),
                Err(error) if unsupported(&error) => Self::OtherTree,
                Err(error) => Self::Malformed(error),
            },
            Err(error) => Self::Malformed(error),
        }
    }

    fn verify(&self, entry: &[u8; 32], log: &TrustedLog) -> Result<Registration, scitt::Error> {
        match self {
            Self::Rfc9162(receipt) => receipt.verify(entry, log).map(|found| (&found).into()),
            Self::Ccf(receipt) => receipt.verify(entry, log).map(|found| Registration {
                key: found.key().clone(),
                algorithm: found.algorithm(),
                log_name: found.log_name().map(str::to_owned),
                // Every receipt of that service has the same text there.
                subject: None,
                registered_at: found.registered_at(),
                position: None,
            }),
            Self::Malformed(error) => Err(*error),
            Self::OtherTree => unreachable!("such a receipt is not checked"),
        }
    }

    /// Checks the receipt with each of `logs`, which have one key each, whatever
    /// `kid` it has: that of scitt-ccf-ledger is not the thumbprint of the key.
    /// `error` is what a check before this one said.
    fn verify_with_one_of(
        &self,
        entry: &[u8; 32],
        logs: impl Iterator<Item = TrustedLog>,
        mut error: scitt::Error,
    ) -> Result<Registration, scitt::Error> {
        for log in logs {
            match self.verify(entry, &log) {
                Ok(found) => return Ok(found),
                // A signature that failed says more than a key that does not fit.
                Err(other) if error.category() == Category::Key => error = other,
                Err(_) => {}
            }
        }
        Err(error)
    }

    fn key_id(&self) -> Option<&[u8]> {
        match self {
            Self::Rfc9162(receipt) => receipt.stated_key_id(),
            Self::Ccf(receipt) => receipt.stated_key_id(),
            _ => None,
        }
    }

    fn log_name(&self) -> Option<&str> {
        match self {
            Self::Rfc9162(receipt) => receipt.stated_log_name(),
            Self::Ccf(receipt) => receipt.stated_log_name(),
            _ => None,
        }
    }
}

/// A receipt that is read and not checked.
pub(crate) struct Source {
    /// Its file; `None` if it is in the statement.
    path: Option<PathBuf>,
    bytes: Vec<u8>,
    receipt: AnyReceipt,
}

impl Source {
    /// The receipts in `statement`.
    pub(crate) fn inside(statement: &CoseStatement) -> Result<Vec<Self>, Failure> {
        let inside = receipts_in(statement)?;
        Ok(inside.into_iter().map(|bytes| Self::from_bytes(bytes.to_vec())).collect())
    }

    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        let receipt = AnyReceipt::read(&bytes);
        Self { path: None, bytes, receipt }
    }

    pub(crate) fn from_file(path: &Path) -> Result<Self, Failure> {
        let bytes = files::read(path, receipt::MAX_LEN)?;
        let receipt = AnyReceipt::read(&bytes);
        if let AnyReceipt::Malformed(error) = receipt {
            return Err(Failure::input(&path.display().to_string(), error));
        }
        Ok(Self { path: Some(path.to_owned()), bytes, receipt })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether a `COSE_Sign1` is a receipt, by its headers.
    pub(crate) fn is_receipt(cose: &CoseStatement) -> bool {
        [cose.protected(), cose.unprotected()]
            .iter()
            .any(|map| map.get(VDS).is_some() || map.get(VDP).is_some())
    }

    /// What a receipt says of itself, whether it is true or not.
    pub(crate) fn stated_by(bytes: &[u8]) -> Value {
        let receipt = AnyReceipt::read(bytes);
        // The headers of a kind that is not known here can still be shown.
        let cose = CoseStatement::read(bytes).ok();
        let header = |label| cose.as_ref()?.protected().get(label);
        let name = match cose.as_ref().and_then(CoseStatement::claims).and_then(|map| map.get(1)) {
            Some(Cbor::Text(name)) => Some(name.as_str()),
            _ => receipt.log_name(),
        };
        let key_id = match header(4) {
            Some(Cbor::Bytes(id)) => Some(id.as_slice()),
            _ => receipt.key_id(),
        };
        let tree = match (&receipt, header(VDS)) {
            (AnyReceipt::Rfc9162(_), _) => Some(1),
            (AnyReceipt::Ccf(_), _) => Some(2),
            (_, Some(Cbor::Int(tree))) => Some(*tree),
            _ => None,
        };
        json!({
            "service": name,
            "key_id": key_id.map(hex),
            "algorithm_number": cose.as_ref().map(CoseStatement::algorithm_number),
            "tree": tree,
        })
    }

    /// Checks the receipt for `entry`: is it of one of `services`, and what
    /// does it prove? A classical signature counts only if that is allowed.
    pub(crate) fn check<'a>(
        &self,
        entry: &[u8; 32],
        services: &'a [Service],
        allow_classical: bool,
    ) -> Checked<'a> {
        let none = |outcome| Checked { outcome, found: None };
        if matches!(self.receipt, AnyReceipt::OtherTree) {
            return none(Outcome::Unsupported);
        }
        if let AnyReceipt::Malformed(error) = self.receipt {
            return none(Outcome::Unreadable(error));
        }
        let mut other = None;
        let mut fault = None;
        for (at, service) in services.iter().enumerate() {
            let registration = match service.verify(&self.receipt, entry) {
                Ok(registration) => registration,
                // A proof does not depend on the key.
                Err(error)
                    if error.category() == Category::Proof
                        || service.is_named_by(&self.receipt) =>
                {
                    fault = fault.or(Some(error));
                    continue;
                }
                Err(error) => {
                    other = other.or(Some(error));
                    continue;
                }
            };
            let key = registration.key.thumbprint();
            let outcome =
                if service.states.as_ref().is_some_and(|states| states.doubt(&key).is_some()) {
                    Outcome::Withdrawn
                } else if allow_classical || registration.algorithm.is_post_quantum() {
                    Outcome::Registered
                } else {
                    Outcome::Classical
                };
            return Checked { outcome, found: Some(Found { at, service, registration }) };
        }
        none(fault.map_or(Outcome::NoKey(other), Outcome::Invalid))
    }

    /// The receipt in the output.
    pub(crate) fn to_json(&self, number: usize, checked: &Checked<'_>) -> Value {
        let path = self.path.as_ref().map(|path| path.display().to_string());
        let mut service = checked
            .found
            .as_ref()
            .map(|found| found.registration.to_json(found.service.states.as_ref()));
        // It would look like a time that somebody vouches for.
        if let (Outcome::Withdrawn, Some(Value::Object(service))) = (&checked.outcome, &mut service)
        {
            service.remove("registered_at");
        }
        json!({
            "number": number,
            "file": path,
            "result": checked.outcome.as_str(),
            "service": service,
            // Of one that verifies `service` says it, with a signature.
            "unproven": checked.found.is_none().then(|| Self::stated_by(&self.bytes)),
        })
    }
}

/// What came out of the check of a receipt.
pub(crate) enum Outcome {
    /// A service that the user trusts signed it.
    Registered,
    /// The same, with a classical signature that the user did not allow.
    Classical,
    /// It verifies under a withdrawn key alone.
    Withdrawn,
    /// No key that the user gave is that of its service; with what the check
    /// said under the first of them.
    NoKey(Option<scitt::Error>),
    /// Its kind of tree is not known here.
    Unsupported,
    /// It cannot be read, so nobody can say whose it is.
    Unreadable(scitt::Error),
    /// It is wrong: its proof, or its signature under a key that it names.
    Invalid(scitt::Error),
}

impl Outcome {
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Classical => "classical",
            Self::Withdrawn => "withdrawn-key",
            Self::NoKey(_) => "no-key",
            Self::Unsupported => "unsupported",
            Self::Unreadable(_) => "unreadable",
            Self::Invalid(_) => "invalid",
        }
    }
}

pub(crate) struct Checked<'a> {
    pub(crate) outcome: Outcome,
    /// The service under whose key the receipt verifies.
    pub(crate) found: Option<Found<'a>>,
}

impl Checked<'_> {
    /// What the receipt says, if it counts.
    pub(crate) fn registration(&self) -> Option<&Registration> {
        let found = self.found.as_ref().filter(|_| matches!(self.outcome, Outcome::Registered));
        found.map(|found| &found.registration)
    }

    /// When a service registered the statement, if the receipt counts and says it.
    pub(crate) fn registered_at(&self) -> Option<u64> {
        self.registration()?.registered_at
    }

    /// Whether the receipt rests on a withdrawn key, and `proof` shows that the
    /// statement was in the log before that key was in doubt.
    pub(crate) fn is_settled_by(&self, proof: Option<&Proven<'_>>) -> bool {
        let (Outcome::Withdrawn, Some(found), Some(proof)) = (&self.outcome, &self.found, proof)
        else {
            return false;
        };
        let key = found.registration.key.thumbprint();
        found.service.states.as_ref().is_some_and(|states| proof.settles(states, &key))
    }
}

pub(crate) struct Found<'a> {
    /// The place of the service among those that the user gave.
    at: usize,
    pub(crate) service: &'a Service,
    pub(crate) registration: Registration,
}

/// How many different services the receipts are of. Two files with keys can
/// still be of one service: then its name is the same.
pub(crate) fn services_in<'a>(receipts: impl Iterator<Item = &'a Found<'a>>) -> usize {
    let mut seen: Vec<&Found<'_>> = Vec::new();
    for found in receipts {
        let name = |found: &Found<'_>| found.registration.log_name.clone();
        let same = |other: &&Found<'_>| {
            other.at == found.at || name(found).is_some_and(|own| name(other) == Some(own))
        };
        if !seen.iter().any(same) {
            seen.push(found);
        }
    }
    seen.len()
}

/// How the name of a log begins that `scitt-server try` made.
const TRIAL_NAME: &str = "urn:scitt-server:try:";

/// What to hear of a receipt that counts.
pub(crate) fn warnings(registration: &Registration) -> impl Iterator<Item = String> {
    let trial = registration.is_of_trial().then(|| {
        "The receipt is from a log to try, which scitt-server try made: it proves nothing to others"
            .to_owned()
    });
    trial.into_iter().chain(clock_warning(registration.registered_at))
}

/// What to hear of one that gives a time more than an hour ahead of the clock.
fn clock_warning(registered_at: Option<u64>) -> Option<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    warning_at(now, registered_at)
}

fn warning_at(now: u64, registered_at: Option<u64>) -> Option<String> {
    let time = registered_at.filter(|time| *time > now.saturating_add(3600))?;
    Some(format!(
        "The receipt says that the statement was registered at {}, and the clock of this machine \
         says {}: one of the two is wrong",
        utc(time),
        utc(now)
    ))
}

/// What a receipt that verifies says, whatever its tree is.
pub(crate) struct Registration {
    pub(crate) key: PublicKey,
    pub(crate) algorithm: Algorithm,
    log_name: Option<String>,
    pub(crate) subject: Option<String>,
    pub(crate) registered_at: Option<u64>,
    /// Where the entry is in the log. It is not signed.
    pub(crate) position: Option<InclusionProof>,
}

impl From<&VerifiedReceipt<'_>> for Registration {
    fn from(receipt: &VerifiedReceipt<'_>) -> Self {
        Self {
            key: receipt.key().clone(),
            algorithm: receipt.algorithm(),
            log_name: receipt.log_name().map(str::to_owned),
            subject: receipt.subject().map(str::to_owned),
            registered_at: receipt.registered_at(),
            position: Some(receipt.unproven_position().clone()),
        }
    }
}

impl Registration {
    /// Whether the log is one that proves nothing to others.
    pub(crate) fn is_of_trial(&self) -> bool {
        let start = self.log_name.as_deref().and_then(|name| name.get(..TRIAL_NAME.len()));
        start.is_some_and(|start| start.eq_ignore_ascii_case(TRIAL_NAME))
    }

    /// What the receipt says of the service, and what `states` says of its key.
    pub(crate) fn to_json(&self, states: Option<&KeyStates>) -> Value {
        json!({
            "name": self.log_name,
            "key": key_to_json(&self.key),
            "key_state": states.map(|states| states.state_to_json(&self.key.thumbprint())),
            "registered_at": self.registered_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CLI-122.
    #[test]
    fn a_clock_that_is_an_hour_behind_is_not_told() {
        assert_eq!(warning_at(1000, Some(4600)), None);
        assert!(warning_at(1000, Some(4601)).is_some());
        assert_eq!(warning_at(1000, None), None);
    }
}
