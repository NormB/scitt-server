// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service's own statements, `policy` and `keys`, and the decision whether
//! a statement is registered.

use std::collections::HashMap;
use std::fmt::{Display, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use scitt::cbor::Value;
use scitt::certificate::{CertificatePath, TrustAnchor};
use scitt::checkpoint::{KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::policy::Policy as WitnessPolicy;
use scitt::signer::Signer;
use scitt::statement::{self, ContentType, Draft, HashAlgorithm, HashOnlyProfile, Statement};
use scitt::tree::Hash;
use serde::{Deserialize, Deserializer, Serialize};

use crate::json_error;
use crate::outgoing::Address;
use crate::roots::{self, Roots, Table};
use crate::store::read_stored;
use crate::{Error, Refusal};

/// The version of the form of a policy. Version 1 had one list of algorithms for
/// all issuers.
const POLICY_VERSION: u32 = 3;
/// Version 2 of 0.1.0-alpha.3 does not have `entry_rule` and `receipt_profile`.
/// Such a log has the rules that [`EntryRule`] and [`ReceiptProfile`] name.
const OLDEST_POLICY_VERSION: u32 = 2;
/// The version of the form of the other statements.
const VERSION: u32 = 1;
const JSON: &str = "application/json";
/// The policy of a log without witnesses, in the format of C2SP.
const NO_WITNESSES: &str = "quorum none\n";
/// The longest reason for the withdrawal of a key.
const MAX_REASON_CHARS: usize = 256;

/// COSE header labels.
const CONTENT_TYPE: i64 = 3;
const X5CHAIN: i64 = 33;
const X5T: i64 = 34;

/// The algorithms of statements that every issuer may use: ML-DSA. An operator
/// can add classical ones to a single issuer.
const ALGORITHMS: [Algorithm; 2] = [Algorithm::MlDsa65, Algorithm::MlDsa87];
/// Those that a classical root adds.
const CLASSICAL: &[Algorithm] = &[
    Algorithm::Es256,
    Algorithm::Esp256,
    Algorithm::Es384,
    Algorithm::Esp384,
    Algorithm::Ed25519,
    Algorithm::Ps256,
];
const HASH_ALGORITHMS: [HashAlgorithm; 3] =
    [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];

/// An enum with one name: a member that can have one value only.
macro_rules! constant {
    ($type:ident, $variant:ident, $name:literal) => {
        #[derive(Debug, Clone, Copy, Serialize, Deserialize)]
        enum $type {
            #[serde(rename = $name)]
            $variant,
        }
    };
}
constant!(PolicyType, Policy, "policy");
constant!(KeysType, Keys, "keys");
constant!(OverrideType, Override, "override");
constant!(Order, None, "none");
// How an entry is made from a statement: SHA-256 of the tagged COSE_Sign1 with
// an empty unprotected header (LIB-301, LIB-302).
constant!(EntryRule, Sha256, "sha-256-of-cose-sign1-empty-unprotected");
// The profile of the receipts, by its name at IANA.
constant!(ReceiptProfile, Rfc9162, "RFC9162_SHA256");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyText {
    r#type: PolicyType,
    version: u32,
    number: u64,
    previous: Option<String>,
    name: String,
    origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry_rule: Option<EntryRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_profile: Option<ReceiptProfile>,
    operator_keys: Vec<String>,
    hash_algorithms: Vec<i64>,
    extra_headers: Vec<i64>,
    limits: Limits,
    /// Certificates in DER and base64 that the rows can name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted_certificates: Vec<String>,
    issuers: Vec<IssuerText>,
    witnesses: String,
    receipt_after_quorum: bool,
    removal: bool,
    order: Order,
    runs_until: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    statement: usize,
    iss: usize,
    sub: usize,
    certificates: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerText {
    iss: String,
    /// It has a key, or a root, or both.
    keys: Vec<String>,
    /// The signature algorithms of this issuer's statements.
    #[serde(default = "ml_dsa")]
    algorithms: Vec<i64>,
    /// The SHA-256 of trusted certificates that lead to those of the issuer.
    #[serde(default)]
    roots: Vec<String>,
    /// The certificate has to have the name `iss`.
    #[serde(default = "yes")]
    name_in_certificate: bool,
    /// What the certificate has to be for, as object identifiers.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    purposes: Option<Vec<String>>,
    #[serde(default)]
    sub_prefixes: Vec<String>,
}

/// The operator lets the log go on although nothing confirmed its state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverrideText {
    r#type: OverrideType,
    version: u32,
    name: String,
    origin: String,
    size: u64,
    /// In hexadecimal.
    root: String,
}

/// A change that the operator signs, in the three steps next, sign and apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Change {
    /// Who may register, and with which rules.
    Policy,
    /// Which keys sign the receipts and the checkpoints.
    Keys,
    /// The log goes on although no anchor file confirms its state.
    Override,
}

impl Change {
    /// The kind that a JSON text says it is.
    pub(crate) fn of(json: &[u8]) -> Result<Self, Error> {
        #[derive(Deserialize)]
        struct Any {
            r#type: String,
        }
        match from_json::<Any>(json)?.r#type.as_str() {
            "policy" => Ok(Self::Policy),
            "keys" => Ok(Self::Keys),
            "override" => Ok(Self::Override),
            _ => Err(Error::new("this version does not support a statement of this type")),
        }
    }
}

fn ml_dsa() -> Vec<i64> {
    ALGORITHMS.map(Algorithm::number).to_vec()
}

const fn yes() -> bool {
    true
}

/// Who may register what, as a `policy` statement says it.
#[derive(Debug)]
pub(crate) struct Policy {
    text: PolicyText,
    operator_keys: Vec<PublicKey>,
    /// The keys of each row of `text.issuers`, with their thumbprints.
    issuer_keys: Vec<Vec<(Hash, PublicKey)>>,
    issuer_roots: Vec<Roots>,
    /// The row of each issuer, so that a policy with thousands of them takes no
    /// longer to ask than one with a few.
    rows: HashMap<String, usize>,
    profile: HashOnlyProfile,
    /// What `text.witnesses` says.
    witnesses: WitnessPolicy,
    /// The keys of all its witnesses.
    witness_keys: Vec<KeyLine>,
}

/// Reads the witnesses of the log `origin`, in the format of
/// [tlog-policy](https://c2sp.org/tlog-policy).
fn read_witnesses(text: &str, origin: &str) -> Result<WitnessPolicy, Error> {
    let error = |why: &str| Error::new(format!("policy: witnesses: {why}"));
    let policy = WitnessPolicy::read(text.as_bytes()).map_err(|found| error(&found.to_string()))?;
    if !policy.logs().is_empty() {
        return Err(error("leave out the `log` lines: the log is the one of this policy"));
    }
    for witness in policy.witnesses() {
        let name = witness.key.name();
        // A signature in the name of the log is one of the log.
        if name == origin {
            return Err(error("a witness has the name of the log"));
        }
        if let Some(Err(why)) = witness.url.as_deref().map(Address::read) {
            return Err(error(&format!("the URL of {name}: {why}")));
        }
    }
    Ok(policy)
}

/// What the operator has to know about the quorum of a policy, before it is
/// signed and at each start.
pub(crate) fn quorum_warnings(policy: &WitnessPolicy) -> Vec<String> {
    let mut found = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    let mut addresses: Vec<Address> = Vec::new();
    for witness in policy.witnesses() {
        let name = witness.key.name();
        let address = witness.url.as_deref().and_then(|url| Address::read(url).ok());
        let has_address = address.as_ref().is_some_and(|address| addresses.contains(address));
        if has_address || names.contains(&name) {
            found.push(format!(
                "ONE WITNESS TWICE: {name} has the name or the address of another witness, and the \
                 quorum counts both. Whoever runs them can give both signatures."
            ));
        }
        names.push(name);
        addresses.extend(address);
    }
    if !policy.is_enough(|witness| witness.url.is_some()) {
        found.push(
            "NO QUORUM POSSIBLE: the log sends its checkpoints only to witnesses with a URL, and \
             those are too few for the quorum."
                .to_owned(),
        );
    }
    if !policy.is_enough(|witness| witness.key.signature_type().is_post_quantum()) {
        found.push(
            "CLASSICAL QUORUM: the witnesses with a key for ML-DSA are too few for the quorum. It \
             needs signatures with Ed25519, which are not post-quantum."
                .to_owned(),
        );
    }
    found
}

pub(crate) fn write_key(key: &PublicKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_cose_key())
}

fn read_key(text: &str) -> Result<PublicKey, Error> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::new("a key is not base64url"))?;
    Ok(PublicKey::from_cose_key(&bytes)?)
}

fn read_keys(texts: &[String]) -> Result<Vec<PublicKey>, Error> {
    texts.iter().map(|text| read_key(text)).collect()
}

/// Refuses what this version cannot do, so that no operator relies on it.
fn supported(is_supported: bool, member: &str) -> Result<(), Error> {
    if is_supported {
        return Ok(());
    }
    Err(Error::new(format!("policy: this version does not support the value of `{member}`")))
}

/// Refuses the JSON of a policy of another version. Its members can be others
/// too, so this comes before they are read.
fn check_policy_version(json: &[u8]) -> Result<(), Error> {
    #[derive(Deserialize)]
    struct Any {
        version: u32,
    }
    let Any { version } = from_json(json)?;
    if (OLDEST_POLICY_VERSION..=POLICY_VERSION).contains(&version) {
        return Ok(());
    }
    let why = if version < OLDEST_POLICY_VERSION {
        "scitt-server 0.1.0-alpha.2 or before made it, and it cannot be converted: make the \
         changes again in what `policy next` prints"
    } else {
        "It was made by a newer version"
    };
    Err(Error::new(format!(
        "policy: it has version {version}, and this version of scitt-server has {POLICY_VERSION}. \
         {why}"
    )))
}

/// Whether the text is a day of the calendar as `2030-12-31`.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let form_ok = bytes.len() == 10
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    if !form_ok {
        return false;
    }
    let number =
        |digits: &[u8]| digits.iter().fold(0, |sum, digit| 10 * sum + u32::from(digit - b'0'));
    let (year, month, day) = (number(&bytes[..4]), number(&bytes[5..7]), number(&bytes[8..]));
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    };
    (1..=days).contains(&day)
}

/// Only the first statement of a kind has none before it.
fn check_number(kind: &str, number: u64, previous: Option<&String>) -> Result<(), Error> {
    if (number == 1) == previous.is_none() && number != 0 {
        return Ok(());
    }
    Err(Error::new(format!("{kind}: only number 1 has no {kind} before it")))
}

fn from_json<'a, T: Deserialize<'a>>(json: &'a [u8]) -> Result<T, Error> {
    serde_json::from_slice(json)
        .map_err(|error| Error::new(format!("JSON: {}", json_error::problem(&error))))
}

fn to_json(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|error| Error::new(format!("JSON: {error}")))
}

impl Policy {
    /// The first policy of a log, as JSON.
    pub(crate) fn first(
        name: &str,
        origin: &str,
        operators: &[PublicKey],
        issuers: &[NewIssuer],
        subject_prefixes: &[(String, String)],
        removal: bool,
        (witnesses, receipt_after_quorum): (Option<&str>, bool),
    ) -> Result<Vec<u8>, Error> {
        let default = HashOnlyProfile::default();
        let mut text = PolicyText {
            r#type: PolicyType::Policy,
            version: POLICY_VERSION,
            number: 1,
            previous: None,
            name: name.to_owned(),
            origin: origin.to_owned(),
            entry_rule: Some(EntryRule::Sha256),
            receipt_profile: Some(ReceiptProfile::Rfc9162),
            operator_keys: operators.iter().map(write_key).collect(),
            hash_algorithms: HASH_ALGORITHMS.map(HashAlgorithm::number).to_vec(),
            extra_headers: Vec::new(),
            limits: Limits {
                statement: default.max_statement_len,
                iss: default.max_issuer_chars,
                sub: default.max_subject_chars,
                certificates: default.max_certificates,
            },
            trusted_certificates: Vec::new(),
            issuers: Vec::new(),
            witnesses: witnesses.unwrap_or(NO_WITNESSES).to_owned(),
            receipt_after_quorum,
            removal,
            order: Order::None,
            runs_until: None,
        };
        for issuer in issuers {
            text.add_issuer(issuer)?;
        }
        for (name, prefix) in subject_prefixes {
            text.add_subject_prefix(name, prefix)?;
        }
        let json = to_json(&text)?;
        Self::read(&json)?;
        Ok(json)
    }

    pub(crate) fn read(json: &[u8]) -> Result<Self, Error> {
        check_policy_version(json)?;
        let text: PolicyText = from_json(json)?;
        let has_rules = text.version > OLDEST_POLICY_VERSION;
        if text.entry_rule.is_some() != has_rules || text.receipt_profile.is_some() != has_rules {
            return Err(Error::new(
                "policy: `entry_rule` and `receipt_profile` are in every one from version 3 on, \
                 and in none before",
            ));
        }
        supported(text.extra_headers.is_empty(), "extra_headers")?;
        let known = |number: &i64| {
            Algorithm::from_number(*number).is_some_and(|known| known != Algorithm::EdDsa)
        };
        let known =
            |row: &IssuerText| !row.algorithms.is_empty() && row.algorithms.iter().all(known);
        supported(text.issuers.iter().all(known), "algorithms")?;
        let known = |number: &i64| HashAlgorithm::from_number(*number).is_some();
        supported(text.hash_algorithms.iter().all(known), "hash_algorithms")?;
        supported(text.limits.statement <= statement::MAX_LEN, "limits")?;

        let name_ok = text.name.split_once(':').is_some_and(|(_, rest)| !rest.is_empty())
            && text.name.chars().all(|c| c.is_ascii_graphic());
        if !name_ok {
            return Err(Error::new("policy: the name of the log is not a URI"));
        }
        if text.operator_keys.is_empty() {
            return Err(Error::new("policy: there is no operator key"));
        }
        check_number("policy", text.number, text.previous.as_ref())?;
        if text.runs_until.as_ref().is_some_and(|date| !is_date(date)) {
            return Err(Error::new("policy: `runs_until` is not a date such as 2030-12-31"));
        }
        let witnesses = read_witnesses(&text.witnesses, &text.origin)?;
        if text.receipt_after_quorum
            && (witnesses.is_enough(|_| false) || !witnesses.is_enough(|one| one.url.is_some()))
        {
            return Err(Error::new(
                "policy: `receipt_after_quorum` needs a quorum that the witnesses with a URL can \
                 satisfy: without it receipts would not wait for anybody, or for ever",
            ));
        }
        let mut rows = HashMap::with_capacity(text.issuers.len());
        for (index, row) in text.issuers.iter().enumerate() {
            if row.iss.is_empty() || (row.keys.is_empty() && row.roots.is_empty()) {
                return Err(Error::new("policy: an issuer has no name, or no key and no root"));
            }
            if row.iss == text.name {
                return Err(Error::new("policy: an issuer has the name of the log"));
            }
            let numbers = &row.algorithms;
            if (1..numbers.len()).any(|at| numbers[..at].contains(&numbers[at])) {
                return Err(Error::new("policy: an issuer has an algorithm twice"));
            }
            if rows.insert(row.iss.clone(), index).is_some() {
                return Err(Error::new("policy: an issuer is there twice"));
            }
        }
        let mut profile = HashOnlyProfile::default();
        profile.max_statement_len = text.limits.statement;
        profile.max_issuer_chars = text.limits.iss;
        profile.max_subject_chars = text.limits.sub;
        profile.max_certificates = text.limits.certificates;
        let operator_keys = read_keys(&text.operator_keys)?;
        if !operator_keys.iter().all(is_ml_dsa) {
            return Err(Error::new(
                "policy: an operator key is not one for ML-DSA-65 or ML-DSA-87",
            ));
        }
        let issuer_keys = text.issuers.iter().map(|row| {
            let keys = read_keys(&row.keys)?;
            let usable = |key: &PublicKey| {
                algorithms_of(key).iter().any(|usable| row.algorithms.contains(&usable.number()))
            };
            if keys.iter().all(usable) {
                return Ok(keys.into_iter().map(|key| (key.thumbprint(), key)).collect());
            }
            Err(Error::new(format!(
                "policy: the issuer {:?} has a key that none of its algorithms can use",
                row.iss
            )))
        });
        let table = Table::read(&text.trusted_certificates)?;
        let issuer_roots = text.issuers.iter().map(|row| {
            let classical = row.classical().next().is_some();
            let purposes = row.purposes.as_deref();
            Roots::read(&table, &row.roots, row.name_in_certificate, purposes, classical)
        });
        Ok(Self {
            issuer_keys: issuer_keys.collect::<Result<_, _>>()?,
            issuer_roots: issuer_roots.collect::<Result<_, _>>()?,
            operator_keys,
            profile,
            witness_keys: witnesses.witnesses().iter().map(|one| one.key.clone()).collect(),
            witnesses,
            rows,
            text,
        })
    }

    /// The policy in entry 0, signed by an operator key that it lists.
    pub(crate) fn from_statement(statement: &Statement) -> Result<Self, Error> {
        let payload = statement.cose().payload().unwrap_or_default();
        let policy = Self::read(payload)?;
        if policy.text.number != 1 {
            return Err(Error::new("policy: the first one has the number 1"));
        }
        policy.check_own(statement)?;
        Ok(policy)
    }

    /// The policy that follows this one, which is entry `id`: signed by an
    /// operator key of this one.
    fn next(&self, id: &Hash, statement: &Statement) -> Result<Self, Error> {
        // Read first: one of 0.1.0-alpha.2 also has another operator key, and
        // its version says more.
        let next = Self::read(statement.cose().payload().unwrap_or_default())?;
        self.check_own(statement)?;
        self.check_next(id, &next)?;
        Ok(next)
    }

    /// Refuses `next` if it does not follow this policy, which is entry `id`.
    fn check_next(&self, id: &Hash, next: &Self) -> Result<(), Error> {
        let (old, new) = (&self.text, &next.text);
        if new.number != old.number + 1 || new.previous != Some(hex(id)) {
            return Err(Error::new(format!(
                "policy: the next one has number {} and previous {}",
                old.number + 1,
                hex(id)
            )));
        }
        self.check_name(&new.name, &new.origin)?;
        if new.version < old.version {
            return Err(Error::new("policy: the next one has an older version"));
        }
        // So it is on only if every policy since entry 0 has said so, and
        // whoever registered something knew it.
        if new.removal && !old.removal {
            return Err(Error::new(
                "policy: `removal` is off in this log, and cannot be turned on: every policy from \
                 the first one on has to announce it",
            ));
        }
        Ok(())
    }

    pub(crate) fn summary(&self) -> String {
        let text = &self.text;
        let mut lines = vec![format!("policy {} of {}", text.number, text.name)];
        let ids = |what: &str, ids: &mut dyn Iterator<Item = Hash>| {
            let ids: Vec<String> = ids.map(|id| hex(&id)).collect();
            format!("{what}: {}", ids.join(", "))
        };
        let operators = &mut self.operator_keys.iter().map(PublicKey::thumbprint);
        lines.push(ids("  operator keys", operators));
        let known = self.issuer_keys.iter().zip(&self.issuer_roots);
        for (row, (issuer_keys, roots)) in text.issuers.iter().zip(known) {
            // In quotes, with anything that is not plain text written out.
            let issuer = format!("  issuer {:?}", row.iss);
            lines.push(if issuer_keys.is_empty() {
                format!("{issuer}, by certificates alone")
            } else {
                ids(&issuer, &mut issuer_keys.iter().map(|(id, _)| *id))
            });
            lines.extend(roots.summary());
            let classical: Vec<String> = row.classical().map(|name| format!("{name:?}")).collect();
            if !classical.is_empty() {
                lines.push(format!(
                    "    CLASSICAL: may also sign without ML-DSA: {}",
                    classical.join(", ")
                ));
            }
            if !row.sub_prefixes.is_empty() {
                lines.push(format!("    subjects that start with {:?}", row.sub_prefixes));
            }
        }
        lines.push(format!("  hash algorithms: {:?}", text.hash_algorithms));
        let Limits { statement, iss, sub, certificates } = text.limits;
        lines.push(format!(
            "  limits: statement {statement}, iss {iss}, sub {sub}, certificates {certificates}"
        ));
        let rule = "SHA-256 of the statement with an empty unprotected header";
        lines.push(format!("  entries: {rule}; receipts: RFC9162_SHA256"));
        lines.push(
            if text.removal {
                "  removal: statements may be removed one day, by a signed statement of the operator"
            } else {
                "  removal: no statement can be removed, and no later policy can change that"
            }
            .to_owned(),
        );
        if let Some(date) = &text.runs_until {
            lines.push(format!("  runs until {date:?}"));
        }
        lines.push("  witnesses:".to_owned());
        for line in text.witnesses.lines().map(str::trim).filter(|line| !line.is_empty()) {
            // A key for ML-DSA has 1,800 characters, and its id tells it too.
            let short = |word: &str| match word.splitn(3, '+').collect::<Vec<_>>()[..] {
                [name, id, key] if key.len() > 60 => format!("{name}+{id}+..."),
                _ => word.to_owned(),
            };
            let words: Vec<String> = line.split_whitespace().map(short).collect();
            lines.push(format!("    {:?}", words.join(" ")));
        }
        if text.receipt_after_quorum {
            lines.push(
                "  receipts: none before enough witnesses have signed a checkpoint with the entry"
                    .to_owned(),
            );
        }
        lines.extend(quorum_warnings(&self.witnesses).into_iter().map(|line| format!("  {line}")));
        lines.join("\n")
    }

    /// Who may sign the next policy and the next keys.
    pub(crate) fn operator_keys(&self) -> &[PublicKey] {
        &self.operator_keys
    }

    /// The witnesses, and which of them are enough.
    pub(crate) const fn witnesses(&self) -> &WitnessPolicy {
        &self.witnesses
    }

    /// Whether a receipt waits for a checkpoint that enough of them have signed.
    pub(crate) const fn receipt_after_quorum(&self) -> bool {
        self.text.receipt_after_quorum
    }

    /// The keys of all witnesses.
    pub(crate) fn witness_keys(&self) -> &[KeyLine] {
        &self.witness_keys
    }

    /// The name of the log: `iss` in its receipts.
    pub(crate) fn name(&self) -> &str {
        &self.text.name
    }

    /// The name of the log in its checkpoints.
    pub(crate) fn origin(&self) -> &str {
        &self.text.origin
    }

    /// Compares the name and the origin in the JSON of a statement of the
    /// service with those of the log, which never change.
    fn check_name(&self, name: &str, origin: &str) -> Result<(), Error> {
        if (name, origin) == (self.name(), self.origin()) {
            return Ok(());
        }
        Err(Error::new("a statement of the service has another name or origin than the log"))
    }

    /// Whether `statement` is, or says it is, one of the service itself. No
    /// issuer has the name of the log.
    pub(crate) fn is_own(&self, statement: &Statement) -> bool {
        statement.issuer() == self.text.name
    }

    /// Checks a statement of the service itself.
    fn check_own(&self, statement: &Statement) -> Result<(), Error> {
        let content_type = statement.cose().protected().get(CONTENT_TYPE);
        if !matches!(content_type, Some(Value::Text(text)) if text == JSON) {
            return Err(Error::new("a statement of the service is not JSON"));
        }
        if statement.issuer() != self.text.name || statement.subject() != self.text.origin {
            return Err(Error::new("a statement of the service names another log"));
        }
        let key = find_key(&self.operator_keys, statement)
            .ok_or_else(|| Error::new("a statement of the service names no operator key"))?;
        let _verified = statement.verify(key)?;
        Ok(())
    }

    /// Whether the policy has an issuer of this name.
    pub(crate) fn has_issuer(&self, name: &str) -> bool {
        self.text.issuers.iter().any(|row| row.iss == name)
    }

    /// The issuers that may sign without ML-DSA.
    pub(crate) fn classical_issuers(&self) -> impl Iterator<Item = &str> {
        let rows = self.text.issuers.iter().filter(|row| row.classical().next().is_some());
        rows.map(|row| row.iss.as_str())
    }

    /// Decides whether `statement` is registered at `time`: its form, its issuer,
    /// and the issuer's signature. Returns the path of its certificates, if it
    /// has some: nothing else depends on the time.
    pub(crate) fn check(
        &self,
        statement: &Statement,
        time: u64,
    ) -> Result<Option<CertificatePath>, Refusal> {
        self.profile.check(statement)?;
        let hash = statement.hash_envelope()?.map(|(hash, _)| hash.number());
        if !hash.is_some_and(|hash| self.text.hash_algorithms.contains(&hash)) {
            return Err(statement::ProfileError::HashAlgorithm.into());
        }
        let row = self.rows.get(statement.issuer()).copied();
        let row = row.ok_or_else(|| {
            Refusal::rejected("issuer: the issuer is not one that this log takes statements from")
        })?;
        let prefixes = &self.text.issuers[row].sub_prefixes;
        if !prefixes.is_empty() && !prefixes.iter().any(|p| statement.subject().starts_with(p)) {
            let detail = "subject: the subject is not one that this issuer may use";
            return Err(Refusal::rejected(detail));
        }
        let protected = statement.cose().protected();
        let roots = &self.issuer_roots[row];
        let has_chain = protected.get(X5CHAIN).is_some();
        if has_chain && roots.is_empty() {
            let detail = "chain: the policy has no certificates for this issuer";
            return Err(Refusal::rejected(detail));
        }
        if !has_chain && protected.get(X5T).is_some() {
            let detail = "chain: x5t names a certificate that is not in the statement";
            return Err(Refusal::rejected(detail));
        }
        let algorithms = &self.text.issuers[row].algorithms;
        if !algorithms.contains(&statement.cose().algorithm_number()) {
            let detail = "algorithm: the policy does not let this issuer sign with this algorithm";
            return Err(Refusal::new(400, "Bad Signature Algorithm", detail));
        }
        let id = statement.key_id();
        let mut keys = self.issuer_keys[row].iter();
        let key = keys.find(|(thumbprint, _)| id.is_some_and(|id| id == thumbprint));
        let key = key.map(|(_, key)| key);
        if has_chain {
            return roots.check(statement, key, time).map(Some);
        }
        let key = key.ok_or_else(|| {
            Refusal::rejected(
                "key: the issuer has no key with this kid: it is the thumbprint of the key, RFC 9679",
            )
        })?;
        let _verified = statement.verify(key).map_err(|error| roots::refusal(&error))?;
        Ok(None)
    }

    /// Makes the decision about an entry again that is said to be of `time`, for
    /// everybody who checks a log. Returns whether its mark for a classical
    /// signature has to be set.
    pub(crate) fn judge(&self, statement: &Statement, time: u64) -> Result<bool, Error> {
        let path = self.check(statement, time);
        let path = path.map_err(|refusal| Error::new(refusal.to_string()))?;
        Ok(is_classical(statement, path.as_ref()))
    }
}

impl IssuerText {
    /// The algorithms that are not ML-DSA.
    fn classical(&self) -> impl Iterator<Item = Algorithm> {
        let algorithms = self.algorithms.iter().copied().filter_map(Algorithm::from_number);
        algorithms.filter(|algorithm| !ALGORITHMS.contains(algorithm))
    }
}

/// Whether a statement, or a certificate in the path that it was checked with, is
/// signed with a classical algorithm, and so without ML-DSA.
pub(crate) fn is_classical(statement: &Statement, path: Option<&CertificatePath>) -> bool {
    let number = statement.cose().algorithm_number();
    !ALGORITHMS.iter().any(|algorithm| algorithm.number() == number)
        || path.is_some_and(|path| !path.is_post_quantum())
}

/// Whether the key is one for the ML-DSA of statements and receipts.
pub(crate) fn is_ml_dsa(key: &PublicKey) -> bool {
    matches!(key.key_type(), KeyType::MlDsa65 | KeyType::MlDsa87)
}

/// The algorithms that a new policy lets a key be used with.
fn algorithms_of(key: &PublicKey) -> &'static [Algorithm] {
    match key.key_type() {
        KeyType::P256 => &[Algorithm::Es256, Algorithm::Esp256],
        KeyType::P384 => &[Algorithm::Es384, Algorithm::Esp384],
        KeyType::Ed25519 => &[Algorithm::Ed25519],
        KeyType::Rsa => &[Algorithm::Ps256, Algorithm::Ps384, Algorithm::Ps512, Algorithm::Rs256],
        KeyType::MlDsa65 => &[Algorithm::MlDsa65],
        KeyType::MlDsa87 => &[Algorithm::MlDsa87],
        _ => &[],
    }
}

/// By what a new policy knows an issuer.
#[derive(Debug, Clone)]
pub(crate) enum KnownBy {
    Key(Box<PublicKey>),
    Root(TrustAnchor),
}

/// An issuer with a key or a root, for a new policy.
#[derive(Debug, Clone)]
pub(crate) struct NewIssuer {
    pub(crate) name: String,
    pub(crate) known_by: KnownBy,
    /// The operator says that the key is a classical one.
    pub(crate) classical: bool,
}

/// The key that the `kid` of a statement names by its thumbprint.
fn find_key<'a>(keys: &'a [PublicKey], statement: &Statement) -> Option<&'a PublicKey> {
    let id = statement.key_id()?;
    keys.iter().find(|key| key.thumbprint() == id)
}

/// Writes a statement of the service, signed by the operator.
pub(crate) fn write_own(
    name: &str,
    origin: &str,
    time: u64,
    json: Vec<u8>,
    operator: &(impl Signer<Error: Display> + ?Sized),
    algorithm: Algorithm,
) -> Result<Vec<u8>, Error> {
    let time = i64::try_from(time).map_err(|_| Error::new("the clock is wrong"))?;
    let unsigned = Draft::with_content(name, origin, ContentType::from(JSON), json)?
        .key(operator.public_key())
        .issued_at(time)
        .prepare(algorithm)?;
    unsigned.sign_with(operator).map_err(|error| Error::new(error.to_string()))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysText {
    r#type: KeysType,
    version: u32,
    number: u64,
    previous: Option<String>,
    name: String,
    origin: String,
    receipt_keys: Vec<ReceiptKeyText>,
    checkpoint_keys: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptKeyText {
    alg: i64,
    key: String,
    state: StateText,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StateText {
    Active,
    Retired,
    Withdrawn,
}

/// A member that can be left out, and cannot be `null`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

/// What a receipt key of the log is good for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyState {
    /// It signs receipts.
    Active,
    /// It signs no more, and its receipts stay good.
    Retired,
    /// It was stolen, or nobody can be sure that it was not. **Its receipts
    /// prove nothing by themselves.**
    Withdrawn {
        /// Since when the operator doubts it, in seconds since 1970.
        at: u64,
        /// Why, in the words of the operator.
        reason: String,
    },
}

impl KeyState {
    /// Whether a key can go from this state to `next`. None comes back.
    fn can_become(&self, next: &Self) -> bool {
        match self {
            Self::Active => true,
            Self::Retired => *next != Self::Active,
            Self::Withdrawn { .. } => self == next,
        }
    }
}

/// A key that signs receipts, or did, as the log names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptKey {
    key: PublicKey,
    algorithm: Algorithm,
    state: KeyState,
}

impl ReceiptKey {
    /// A key that signs with this algorithm from now on.
    pub(crate) const fn active(key: PublicKey, algorithm: Algorithm) -> Self {
        Self { key, algorithm, state: KeyState::Active }
    }

    fn read(text: ReceiptKeyText) -> Result<Self, Error> {
        let ReceiptKeyText { alg, key, state, at, reason } = text;
        let key = read_key(&key)?;
        // The library signs no receipt with RSA or with the old number of EdDSA.
        let signs = |known: &Algorithm| {
            known.key_type() == key.key_type()
                && known.key_type() != KeyType::Rsa
                && *known != Algorithm::EdDsa
        };
        let algorithm = Algorithm::from_number(alg).filter(signs).ok_or_else(|| {
            Error::new("keys: a receipt key cannot sign receipts with its algorithm")
        })?;
        let state = match (state, at, reason) {
            (StateText::Active, None, None) => KeyState::Active,
            (StateText::Retired, None, None) => KeyState::Retired,
            (StateText::Withdrawn, Some(at), Some(reason)) => {
                if reason.chars().count() > MAX_REASON_CHARS {
                    let text =
                        format!("keys: a reason has more than {MAX_REASON_CHARS} characters");
                    return Err(Error::new(text));
                }
                KeyState::Withdrawn { at, reason }
            }
            (StateText::Withdrawn, ..) => {
                return Err(Error::new("keys: a withdrawn key has no `at` or no `reason`"));
            }
            _ => {
                let text = "keys: a key that is not withdrawn has `at` or `reason`";
                return Err(Error::new(text));
            }
        };
        Ok(Self { key, algorithm, state })
    }

    fn to_text(&self) -> ReceiptKeyText {
        let (state, at, reason) = match &self.state {
            KeyState::Active => (StateText::Active, None, None),
            KeyState::Retired => (StateText::Retired, None, None),
            KeyState::Withdrawn { at, reason } => {
                (StateText::Withdrawn, Some(*at), Some(reason.clone()))
            }
        };
        ReceiptKeyText {
            alg: self.algorithm.number(),
            key: write_key(&self.key),
            state,
            at,
            reason,
        }
    }

    /// The public key.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The algorithm that the key signs with.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Whether it signs, and whether its receipts are good.
    #[must_use]
    pub const fn state(&self) -> &KeyState {
        &self.state
    }

    /// Whether it signs without ML-DSA, for clients that know nothing else.
    #[must_use]
    pub fn is_classical(&self) -> bool {
        !is_ml_dsa(&self.key)
    }

    pub(crate) fn is_active(&self) -> bool {
        self.state == KeyState::Active
    }
}

/// The keys with which the log signs, as a `keys` statement says it.
#[derive(Debug, Clone)]
pub(crate) struct Keys {
    name: String,
    origin: String,
    number: u64,
    previous: Option<String>,
    /// Every key that the log ever had, in the order of preference. One is
    /// active, and the first that is has ML-DSA-65 or ML-DSA-87.
    pub(crate) receipt: Vec<ReceiptKey>,
    /// The one with ML-DSA-44 is the first, and is there.
    pub(crate) checkpoint: Vec<KeyLine>,
}

impl Keys {
    /// The first keys of the log `name`.
    pub(crate) fn first(
        name: &str,
        origin: &str,
        receipt: Vec<ReceiptKey>,
        checkpoint: Vec<KeyLine>,
    ) -> Self {
        let (name, origin) = (name.to_owned(), origin.to_owned());
        Self { name, origin, number: 1, previous: None, receipt, checkpoint }
    }

    fn to_text(&self) -> KeysText {
        KeysText {
            r#type: KeysType::Keys,
            version: VERSION,
            number: self.number,
            previous: self.previous.clone(),
            name: self.name.clone(),
            origin: self.origin.clone(),
            receipt_keys: self.receipt.iter().map(ReceiptKey::to_text).collect(),
            checkpoint_keys: self.checkpoint.iter().map(ToString::to_string).collect(),
        }
    }

    pub(crate) fn to_json(&self) -> Result<Vec<u8>, Error> {
        to_json(&self.to_text())
    }

    /// The JSON, in lines that a person can edit.
    pub(crate) fn to_pretty_json(&self) -> Result<String, Error> {
        pretty(&self.to_text())
    }

    /// Checks all that can be checked without the log.
    pub(crate) fn read(json: &[u8]) -> Result<Self, Error> {
        let text: KeysText = from_json(json)?;
        if text.version != VERSION {
            return Err(Error::new(format!(
                "keys: this version does not support a statement of version {}",
                text.version
            )));
        }
        check_number("keys", text.number, text.previous.as_ref())?;
        let mut receipt: Vec<ReceiptKey> = Vec::with_capacity(text.receipt_keys.len());
        for key in text.receipt_keys {
            let key = ReceiptKey::read(key)?;
            if receipt.iter().any(|other| other.key == key.key) {
                return Err(Error::new("keys: a receipt key is there twice"));
            }
            receipt.push(key);
        }
        let first = receipt.iter().find(|key| key.is_active());
        let first = first.ok_or_else(|| Error::new("keys: no receipt key is active"))?;
        if first.is_classical() {
            return Err(Error::new(
                "keys: the first active receipt key is not one for ML-DSA-65 or ML-DSA-87",
            ));
        }
        let lines = text.checkpoint_keys.iter().map(|line| line.parse());
        let checkpoint: Vec<KeyLine> = lines.collect::<Result<_, _>>()?;
        let kinds: Vec<_> = checkpoint.iter().map(KeyLine::signature_type).collect();
        let kinds_ok = matches!(
            kinds.as_slice(),
            [SignatureType::MlDsa44Cosignature]
                | [SignatureType::MlDsa44Cosignature, SignatureType::Ed25519]
        );
        if !kinds_ok || checkpoint.iter().any(|line| line.name() != text.origin) {
            return Err(Error::new("keys: the checkpoint keys are not those of this log"));
        }
        if receipt.iter().any(|key| checkpoint.iter().any(|line| *line.key() == key.key)) {
            return Err(Error::new("keys: a receipt key signs checkpoints too"));
        }
        let KeysText { name, origin, number, previous, .. } = text;
        Ok(Self { name, origin, number, previous, receipt, checkpoint })
    }

    /// The keys in a statement that `policy` lets in.
    fn from_statement(statement: &Statement, policy: &Policy) -> Result<Self, Error> {
        policy.check_own(statement)?;
        let keys = Self::read(statement.cose().payload().unwrap_or_default())?;
        keys.check_policy(policy)?;
        Ok(keys)
    }

    /// Refuses keys of another log, and a key that the operator has too.
    fn check_policy(&self, policy: &Policy) -> Result<(), Error> {
        policy.check_name(&self.name, &self.origin)?;
        self.check_other_keys(policy)
    }

    /// Refuses a policy that gives a key of the service to the operator, or to a
    /// witness: the log would be its own.
    fn check_other_keys(&self, policy: &Policy) -> Result<(), Error> {
        let receipt = self.receipt.iter().map(ReceiptKey::key);
        let mut all = self.checkpoint.iter().map(KeyLine::key).chain(receipt);
        if all.any(|key| policy.operator_keys.contains(key)) {
            return Err(Error::new("a key of the service is an operator key"));
        }
        let mut witnesses = policy.witness_keys.iter().map(KeyLine::key);
        if witnesses.any(|key| self.checkpoint.iter().any(|line| line.key() == key)) {
            return Err(Error::new("a key of the service is the key of a witness"));
        }
        Ok(())
    }

    /// Refuses `next` if it does not follow these keys, which are entry `id`.
    fn check_next(&self, id: &Hash, next: &Self) -> Result<(), Error> {
        if next.number != self.number + 1 || next.previous != Some(hex(id)) {
            return Err(Error::new(format!(
                "keys: the next ones have number {} and previous {}",
                self.number + 1,
                hex(id)
            )));
        }
        for old in &self.receipt {
            let id = hex(&old.key.thumbprint());
            let new = next.receipt.iter().find(|new| new.key == old.key);
            let new =
                new.ok_or_else(|| Error::new(format!("keys: the receipt key {id} is left out")))?;
            if new.algorithm != old.algorithm {
                return Err(Error::new(format!("keys: the receipt key {id} has another `alg`")));
            }
            if !old.state.can_become(&new.state) {
                return Err(Error::new(format!(
                    "keys: the receipt key {id} is retired or withdrawn, and stays that"
                )));
            }
        }
        if next.checkpoint.first() != self.checkpoint.first() {
            return Err(Error::new(
                "keys: the ML-DSA-44 key for checkpoints is another one. Others know the log by \
                 that key, so it never changes",
            ));
        }
        Ok(())
    }

    /// The classical checkpoint key of these keys that `next` does not have.
    pub(crate) fn leaving(&self, next: &Self) -> Option<&KeyLine> {
        self.checkpoint.iter().find(|line| !next.checkpoint.contains(line))
    }

    fn summary(&self) -> String {
        let mut lines = vec![format!("keys {} of {:?}", self.number, self.name)];
        for ReceiptKey { key, algorithm, state } in &self.receipt {
            let state = match state {
                KeyState::Active => "active".to_owned(),
                KeyState::Retired => "retired, signs no more".to_owned(),
                KeyState::Withdrawn { at, reason } => {
                    format!("WITHDRAWN, in doubt since {at}: {reason:?}")
                }
            };
            let id = hex(&key.thumbprint());
            lines.push(format!("  receipt key {id}, {algorithm:?}: {state}"));
            if !is_ml_dsa(key) {
                lines.push("    CLASSICAL: signs without ML-DSA".to_owned());
            }
        }
        for line in &self.checkpoint {
            let (id, kind) = (hex(&line.key().thumbprint()), line.key().key_type());
            lines.push(format!("  checkpoint key {id}, {kind:?}"));
            if line.signature_type() == SignatureType::Ed25519 {
                lines.push("    CLASSICAL: signs without ML-DSA".to_owned());
            }
        }
        if self.number > 1 {
            // The JSON does not say which one the log has now.
            lines.push(
                "  If the log has an Ed25519 checkpoint key that is not listed here, whoever knows \
                 the log\n  by that key alone sees another log after this change"
                    .to_owned(),
            );
        }
        lines.join("\n")
    }

    /// Adds a receipt key before the others, or a classical one after the first
    /// that is active. A classical key is taken only if the operator calls it
    /// that.
    pub(crate) fn add_receipt_key(
        &mut self,
        key: &PublicKey,
        classical: bool,
    ) -> Result<(), Error> {
        if is_ml_dsa(key) == classical {
            return Err(Error::new(if classical {
                "the key is one for ML-DSA, not a classical one"
            } else {
                "the key is not one for ML-DSA-65 or ML-DSA-87. For clients that do not know \
                 ML-DSA, add it as a classical receipt key"
            }));
        }
        let algorithm = algorithms_of(key).first();
        let algorithm = algorithm.ok_or_else(|| Error::new("the key is not one for receipts"))?;
        let first = self.receipt.iter().position(ReceiptKey::is_active);
        let at = if classical { first.map_or(0, |first| first + 1) } else { 0 };
        self.receipt.insert(at, ReceiptKey::active(key.clone(), *algorithm));
        Ok(())
    }

    /// Changes the state of the receipt key with this thumbprint, given in
    /// hexadecimal.
    pub(crate) fn set_state(&mut self, id: &str, state: KeyState) -> Result<(), Error> {
        let key = self.receipt.iter_mut().find(|key| hex(&key.key.thumbprint()) == id);
        let key =
            key.ok_or_else(|| Error::new(format!("{id}: the log has no such receipt key")))?;
        key.state = state;
        Ok(())
    }

    /// Lets this key sign checkpoints beside the one with ML-DSA-44, or none.
    pub(crate) fn set_classical_checkpoint_key(
        &mut self,
        key: Option<&PublicKey>,
    ) -> Result<(), Error> {
        if key.is_none() && self.checkpoint.len() == 1 {
            return Err(Error::new("the log has no classical checkpoint key"));
        }
        self.checkpoint.truncate(1);
        if let Some(key) = key {
            self.checkpoint.push(KeyLine::new(&self.origin, SignatureType::Ed25519, key.clone())?);
        }
        Ok(())
    }
}

/// What a statement of the service changes.
#[derive(Debug)]
pub(crate) enum Next {
    Policy(Box<Policy>),
    Keys(Keys),
    /// The log goes on with the rules that it has.
    Same,
}

/// What is in force after an entry: the newest policy and the newest keys.
#[derive(Debug)]
pub(crate) struct Rules {
    pub(crate) policy: Policy,
    pub(crate) keys: Keys,
    /// The entry of the policy.
    policy_id: Hash,
    /// The entry of the keys.
    keys_id: Hash,
    /// The checkpoint key that the newest statement of the service took away. It
    /// can still sign the first checkpoint that covers this statement.
    pub(crate) leaving: Option<KeyLine>,
    /// Who had to sign the checkpoints, from the first policy on.
    eras: Vec<Era>,
}

/// The entries during which the policy asked for the same witnesses.
#[derive(Debug, Clone)]
pub(crate) struct Era {
    /// The entry of the policy that began it.
    from: u64,
    /// The entry of the policy that ended it.
    until: Option<u64>,
    witnesses: WitnessPolicy,
    keys: Vec<KeyLine>,
    receipts_wait: bool,
}

impl Era {
    fn new(from: u64, policy: &Policy) -> Self {
        Self {
            from,
            until: None,
            witnesses: policy.witnesses.clone(),
            keys: policy.witness_keys.clone(),
            receipts_wait: policy.receipt_after_quorum(),
        }
    }

    /// Whether `note`, a checkpoint of the log with the key `log`, has the
    /// signatures that this policy asked for. One that is newer than the era does
    /// not count.
    pub(crate) fn has_quorum(&self, note: &SignedCheckpoint, log: &KeyLine) -> bool {
        self.until.is_none_or(|until| note.checkpoint().size() <= until)
            && note
                .verify(std::slice::from_ref(log), &self.keys)
                .is_ok_and(|signed| self.witnesses.witnessed(&signed).is_some())
    }
}

impl Rules {
    /// Since which entry receipts wait for witnesses, and for which: those of now
    /// and those before them, but none from before the policy last let receipts
    /// wait. `None` if they do not.
    pub(crate) fn receipts_wait(&self) -> Option<(u64, &[Era])> {
        let without = self.eras.iter().rposition(|era| !era.receipts_wait);
        let eras = &self.eras[without.map_or(0, |at| at + 1)..];
        Some((eras.first()?.from, eras))
    }

    /// All who ever had to sign, for checks of what is stored.
    pub(crate) fn eras(&self) -> &[Era] {
        &self.eras
    }

    /// The rules that entries 0 and 1 make.
    pub(crate) fn first(first: &[u8], second: &[u8]) -> Result<Self, Error> {
        let first = read_stored(first)?;
        let policy = Policy::from_statement(&first).map_err(|error| error.within("entry 0"))?;
        let read = || -> Result<_, Error> {
            let second = read_stored(second)?;
            let keys = Keys::from_statement(&second, &policy)?;
            if keys.number != 1 {
                return Err(Error::new("keys: the first ones have the number 1"));
            }
            Ok((keys, second.cose().entry()))
        };
        let (keys, keys_id) = read().map_err(|error| error.within("entry 1"))?;
        let eras = vec![Era::new(0, &policy)];
        Ok(Self { policy, keys, policy_id: first.cose().entry(), keys_id, leaving: None, eras })
    }

    /// What `statement`, one of the service itself, changes, if it can be the
    /// next one. `state` gives the size and the root of the log before it.
    pub(crate) fn check(
        &self,
        statement: &Statement,
        state: impl FnOnce() -> Result<(u64, Hash), Error>,
    ) -> Result<Next, Error> {
        let payload = statement.cose().payload().unwrap_or_default();
        match Change::of(payload)? {
            Change::Policy => {
                let policy = self.policy.next(&self.policy_id, statement)?;
                self.keys.check_other_keys(&policy)?;
                Ok(Next::Policy(Box::new(policy)))
            }
            Change::Keys => {
                let keys = Keys::from_statement(statement, &self.policy)?;
                self.keys.check_next(&self.keys_id, &keys)?;
                Ok(Next::Keys(keys))
            }
            Change::Override => {
                self.policy.check_own(statement)?;
                let text: OverrideText = from_json(payload)?;
                self.policy.check_name(&text.name, &text.origin)?;
                let (size, root) = state()?;
                if text.version != VERSION || (text.size, text.root) != (size, hex(&root)) {
                    return Err(Error::new("override: it is for another state of the log"));
                }
                Ok(Next::Same)
            }
        }
    }

    /// Puts the change in force that entry `number` makes, whose identifier is `id`.
    pub(crate) fn take(&mut self, number: u64, id: Hash, next: Next) {
        self.leaving = None;
        match next {
            Next::Policy(policy) => {
                let asks = |policy: &Policy| {
                    (policy.text.witnesses.clone(), policy.text.receipt_after_quorum)
                };
                if asks(&self.policy) != asks(&policy) {
                    if let Some(last) = self.eras.last_mut() {
                        last.until = Some(number);
                    }
                    self.eras.push(Era::new(number, &policy));
                }
                (self.policy, self.policy_id) = (*policy, id);
            }
            Next::Keys(keys) => {
                self.leaving = self.keys.leaving(&keys).cloned();
                (self.keys, self.keys_id) = (keys, id);
            }
            Next::Same => {}
        }
    }

    /// [`check`](Self::check) and [`take`](Self::take), for entry `number` of the
    /// log.
    pub(crate) fn next(
        &mut self,
        number: u64,
        statement: &Statement,
        state: impl FnOnce() -> Result<(u64, Hash), Error>,
    ) -> Result<(), Error> {
        let next = self.check(statement, state)?;
        self.take(number, statement.cose().entry(), next);
        Ok(())
    }

    /// The entry of the statement in force of this kind. An override is not
    /// one that stays in force.
    pub(crate) const fn in_force(&self, change: Change) -> Option<&Hash> {
        match change {
            Change::Policy => Some(&self.policy_id),
            Change::Keys => Some(&self.keys_id),
            Change::Override => None,
        }
    }

    /// The keys in force with the number and the previous entry of the next
    /// ones.
    pub(crate) fn draft_keys(&self) -> Keys {
        let mut keys = self.keys.clone();
        keys.number += 1;
        keys.previous = Some(hex(&self.keys_id));
        keys
    }

    /// Refuses the JSON of keys that cannot be the next ones, whoever signs
    /// them.
    pub(crate) fn check_draft_keys(&self, json: &[u8]) -> Result<(), Error> {
        let keys = Keys::read(json)?;
        keys.check_policy(&self.policy)?;
        self.keys.check_next(&self.keys_id, &keys)
    }

    /// The JSON with which the operator lets the log go on from this state.
    pub(crate) fn draft_override(&self, size: u64, root: &Hash) -> Result<String, Error> {
        pretty(&OverrideText {
            r#type: OverrideType::Override,
            version: VERSION,
            name: self.policy.name().to_owned(),
            origin: self.policy.origin().to_owned(),
            size,
            root: hex(root),
        })
    }

    /// The policy in force as JSON with the number and the previous entry of
    /// the next one.
    pub(crate) fn draft(&self) -> PolicyText {
        let mut text = self.policy.text.clone();
        text.version = POLICY_VERSION;
        text.entry_rule = Some(EntryRule::Sha256);
        text.receipt_profile = Some(ReceiptProfile::Rfc9162);
        text.number += 1;
        text.previous = Some(hex(&self.policy_id));
        text
    }
}

/// The changes that `scitt-server policy next` can make by itself.
impl PolicyText {
    /// Lets the holder of the key register, beside the keys that this issuer
    /// has, or those with a certificate under the root. A classical key is taken
    /// only if the operator calls it that.
    pub(crate) fn add_issuer(&mut self, new: &NewIssuer) -> Result<(), Error> {
        let NewIssuer { name, known_by, classical } = new;
        let key = match known_by {
            KnownBy::Key(key) => key,
            KnownBy::Root(root) => root.key(),
        };
        if is_ml_dsa(key) == *classical {
            let what = if *classical {
                "the key is one for ML-DSA, not a classical one"
            } else {
                "the key is not one for ML-DSA. If this issuer cannot use ML-DSA yet, add it as a \
                 classical issuer: everybody can see that in the policy"
            };
            return Err(Error::new(format!("issuer {name:?}: {what}")));
        }
        let at = self.issuers.iter().position(|row| row.iss == *name).unwrap_or_else(|| {
            self.issuers.push(IssuerText {
                iss: name.clone(),
                keys: Vec::new(),
                algorithms: ml_dsa(),
                roots: Vec::new(),
                name_in_certificate: true,
                purposes: None,
                sub_prefixes: Vec::new(),
            });
            self.issuers.len() - 1
        });
        let row = &mut self.issuers[at];
        // The others for RSA are only for a policy that is edited by hand.
        let algorithms = match known_by {
            // The keys below a root can be of any type.
            KnownBy::Root(_) if *classical => CLASSICAL,
            KnownBy::Root(_) => &[],
            KnownBy::Key(key) => algorithms_of(key),
        };
        let algorithms = algorithms.iter().filter(|known| {
            !matches!(known, Algorithm::Ps384 | Algorithm::Ps512 | Algorithm::Rs256)
        });
        for number in algorithms.map(|algorithm| algorithm.number()) {
            if !row.algorithms.contains(&number) {
                row.algorithms.push(number);
            }
        }
        let (list, text) = match known_by {
            KnownBy::Key(key) => (&mut row.keys, write_key(key)),
            KnownBy::Root(root) => {
                let certificate = roots::write(root);
                if !self.trusted_certificates.contains(&certificate) {
                    self.trusted_certificates.push(certificate);
                }
                (&mut row.roots, hex(&root.fingerprint()))
            }
        };
        if !list.contains(&text) {
            list.push(text);
        }
        Ok(())
    }

    /// Lets this issuer use subjects that start with `prefix`, beside those that
    /// it is kept to already. An issuer without any may use every subject.
    pub(crate) fn add_subject_prefix(&mut self, name: &str, prefix: &str) -> Result<(), Error> {
        if prefix.is_empty() {
            let what = "every subject starts with an empty text, so it limits nothing";
            return Err(Error::new(format!("issuer {name:?}: {what}")));
        }
        let row = self.issuers.iter_mut().find(|row| row.iss == name);
        let row =
            row.ok_or_else(|| Error::new(format!("{name}: the policy has no such issuer")))?;
        if !row.sub_prefixes.iter().any(|known| known == prefix) {
            row.sub_prefixes.push(prefix.to_owned());
        }
        Ok(())
    }

    /// Has checkpoints signed by the witnesses in `text`, a file in the format
    /// of tlog-policy.
    pub(crate) fn set_witnesses(&mut self, text: &str) -> Result<(), Error> {
        read_witnesses(text, &self.origin)?;
        text.clone_into(&mut self.witnesses);
        Ok(())
    }

    /// Lets receipts wait for the witnesses, or not. That there is a quorum is
    /// checked with the whole policy.
    pub(crate) const fn set_receipt_after_quorum(&mut self, waits: bool) {
        self.receipt_after_quorum = waits;
    }

    /// Takes an issuer out with all its keys.
    pub(crate) fn remove_issuer(&mut self, name: &str) -> Result<(), Error> {
        let row = self.issuers.iter().position(|row| row.iss == name);
        let row =
            row.ok_or_else(|| Error::new(format!("{name}: the policy has no such issuer")))?;
        let removed = self.issuers.remove(row);
        // Those that only this issuer needed. Others that nobody names stay: the
        // operator put them there.
        let unused = |root: &&String| !self.issuers.iter().any(|row| row.roots.contains(root));
        let unused: Vec<&String> = removed.roots.iter().filter(unused).collect();
        self.trusted_certificates.retain(|text| !unused.iter().any(|id| roots::is(text, id)));
        Ok(())
    }

    /// The JSON, in lines that a person can edit.
    pub(crate) fn to_pretty_json(&self) -> Result<String, Error> {
        pretty(self)
    }
}

fn pretty(value: &impl Serialize) -> Result<String, Error> {
    serde_json::to_string_pretty(value).map_err(|error| Error::new(format!("JSON: {error}")))
}

/// Signs the JSON of a change with an operator key. Returns the statement and
/// what it says.
pub(crate) fn sign(
    change: Change,
    json: &[u8],
    operator: &(impl Signer<Error: Display> + ?Sized),
    time: u64,
) -> Result<(Vec<u8>, String), Error> {
    if Change::of(json)? != change {
        return Err(Error::new("the JSON is of another type than this command signs"));
    }
    let algorithm = match operator.public_key().key_type() {
        KeyType::MlDsa65 => Algorithm::MlDsa65,
        KeyType::MlDsa87 => Algorithm::MlDsa87,
        _ => return Err(Error::new("an operator key is one for ML-DSA-65 or ML-DSA-87")),
    };
    let (name, origin, summary) = match change {
        Change::Policy => {
            let policy = Policy::read(json)?;
            let summary = policy.summary();
            (policy.text.name, policy.text.origin, summary)
        }
        Change::Keys => {
            let keys = Keys::read(json)?;
            let summary = keys.summary();
            (keys.name, keys.origin, summary)
        }
        Change::Override => {
            let OverrideText { name, origin, size, root, .. } = from_json(json)?;
            let summary = format!(
                "override for {name:?}: go on with {size} entries and the root {root:?}.\n  If the \
                 log ever had more entries, this makes a FORK, which nobody can undo"
            );
            (name, origin, summary)
        }
    };
    let statement = write_own(&name, &origin, time, json.to_vec(), operator, algorithm)?;
    Ok((statement, summary))
}

/// Bytes in hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string does not fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The registered form of a statement and its entry identifier.
pub(crate) fn registered(statement: &Statement) -> (Hash, Vec<u8>) {
    (statement.cose().entry(), statement.cose().registered_form())
}

#[cfg(test)]
mod tests {
    use super::*;
    use scitt::signer::SigningKey;

    use crate::checkpoint::{Role, Signer};

    fn key(key_type: KeyType) -> PublicKey {
        SigningKey::generate(key_type).expect("a key").public_key().clone()
    }

    fn issuer(key: PublicKey, classical: bool) -> NewIssuer {
        let (name, known_by) = ("https://issuer.example".to_owned(), KnownBy::Key(Box::new(key)));
        NewIssuer { name, known_by, classical }
    }

    fn policy() -> String {
        let key = key(KeyType::MlDsa65);
        let issuers = [issuer(key.clone(), false)];
        let operators = std::slice::from_ref(&key);
        let json = Policy::first(
            "https://log.example",
            "log.example/tlog/1",
            operators,
            &issuers,
            &[],
            false,
            (None, false),
        );
        String::from_utf8(json.expect("a policy")).expect("a text")
    }

    /// D19: classical keys are there only where the operator said so.
    #[test]
    fn a_classical_key_has_to_be_called_one() {
        let (name, origin) = ("https://log.example", "log.example/tlog/1");
        let (new, old) = (key(KeyType::MlDsa87), key(KeyType::P256));
        let first = |operator: &PublicKey, issuers: &[NewIssuer]| {
            Policy::first(
                name,
                origin,
                std::slice::from_ref(operator),
                issuers,
                &[],
                false,
                (None, false),
            )
        };
        assert!(first(&old, &[issuer(new.clone(), false)]).is_err(), "a classical operator key");
        for (key, classical) in [(&old, false), (&new, true)] {
            assert!(first(&new, &[issuer(key.clone(), classical)]).is_err(), "{classical}");
        }
        for (key_type, numbers) in [
            (KeyType::P256, "[-49,-50,-7,-9]"),
            (KeyType::P384, "[-49,-50,-35,-51]"),
            (KeyType::Ed25519, "[-49,-50,-19]"),
        ] {
            let issuers = [issuer(new.clone(), false), issuer(key(key_type), true)];
            let json = first(&new, &issuers).expect("a policy");
            let text = String::from_utf8(json.clone()).expect("a text");
            assert!(text.contains(&format!("\"algorithms\":{numbers}")), "{key_type:?}: {text}");
            let read = Policy::read(&json).expect("a policy");
            assert_eq!(read.issuer_keys[0].len(), 2, "both keys in one row");
            assert_eq!(read.classical_issuers().count(), 1, "and it is seen");
            assert!(read.summary().contains("CLASSICAL"), "{}", read.summary());
            // The numbers are taken away, and the key stays.
            let without = text.replace(numbers, "[-49,-50]");
            assert!(Policy::read(without.as_bytes()).is_err(), "a key without a use");
        }
        // An RSA key gets PS256. The other algorithms are for whoever writes them
        // into the policy, and then the issuer is seen as classical.
        let vectors = include_str!("../../../docs/vectors/keys.json");
        let vectors: serde_json::Value = serde_json::from_str(vectors).expect("JSON");
        let rsa = vectors["rsa_keys"][0]["cose_key"].as_str().expect("a key");
        let rsa = PublicKey::from_cose_key(&hex::decode(rsa).expect("hexadecimal"));
        let json = first(&new, &[issuer(rsa.expect("a key"), true)]).expect("a policy");
        let text = String::from_utf8(json).expect("a text");
        for numbers in ["[-38]", "[-39]", "[-257]"] {
            let by_hand = text.replace("[-49,-50,-37]", numbers);
            assert_ne!(by_hand, text, "{text}");
            let read = Policy::read(by_hand.as_bytes()).expect("a policy");
            assert_eq!(read.classical_issuers().count(), 1, "{numbers}");
        }
        let read = Policy::read(policy().as_bytes()).expect("a policy");
        assert_eq!(read.classical_issuers().count(), 0, "the usual policy has none");
        assert!(!read.summary().contains("CLASSICAL"), "{}", read.summary());
    }

    /// SRV-205, SRV-216, SRV-218, SRV-219, and what this version cannot do.
    #[test]
    fn a_policy_that_is_not_understood_is_refused() {
        let good = policy();
        Policy::read(good.as_bytes()).expect("the good one");
        for (what, from, to) in [
            ("an unknown member", "{", "{\"new\":1,"),
            ("a repeated member", "{", "{\"removal\":false,"),
            ("a missing member", "\"removal\":false,", ""),
            ("a wrong type", "\"removal\":false", "\"removal\":0"),
            ("another type", "\"type\":\"policy\"", "\"type\":\"keys\""),
            ("an older version", "\"version\":3", "\"version\":1"),
            ("a newer version", "\"version\":3", "\"version\":4"),
            ("rules in version 2", "\"version\":3", "\"version\":2"),
            ("another entry rule", "sha-256-of", "sha-512-of"),
            ("another profile", "RFC9162_SHA256", "CCF_LEDGER_SHA256"),
            ("witnesses", "quorum none", "quorum w"),
            (
                "receipts after no quorum",
                "\"receipt_after_quorum\":false",
                "\"receipt_after_quorum\":true",
            ),
            ("number 2 without a previous one", "\"number\":1", "\"number\":2"),
            ("number 0", "\"number\":1", "\"number\":0"),
            ("roots", "\"roots\":[]", "\"roots\":[\"AA==\"]"),
            ("other headers", "\"extra_headers\":[]", "\"extra_headers\":[260]"),
            ("ML-DSA-44", "\"algorithms\":[-49", "\"algorithms\":[-49,-48"),
            ("EdDSA by its old number", "\"algorithms\":[-49", "\"algorithms\":[-49,-8"),
            ("no algorithm", "\"algorithms\":[-49,-50]", "\"algorithms\":[]"),
            ("one that the key is not for", "\"algorithms\":[-49,", "\"algorithms\":["),
            ("an unknown hash", "\"hash_algorithms\":[-16", "\"hash_algorithms\":[-15"),
            ("a long statement", "\"statement\":49152", "\"statement\":65537"),
            ("the log as issuer", "https://issuer.example", "https://log.example"),
        ] {
            let changed = good.replacen(from, to, 1);
            assert_ne!(changed, good, "{what} is a change");
            assert!(Policy::read(changed.as_bytes()).is_err(), "{what}");
        }
        let start = good.find("\"operator_keys\":[").expect("the operator keys") + 17;
        let end = start + good[start..].find(']').expect("their end");
        let without = [&good[..start], &good[end..]].concat();
        assert!(Policy::read(without.as_bytes()).is_err(), "no operator key");
    }

    /// SRV-602, SRV-610: what the text about the witnesses can say.
    #[test]
    fn witnesses_that_cannot_be_used_are_refused_or_seen() {
        let line = |name: &str, with: KeyType, kind| {
            KeyLine::new(name, kind, key(with)).expect("a key line").to_string()
        };
        let (ml_dsa, ed25519) =
            (SignatureType::MlDsa44Cosignature, SignatureType::Ed25519Cosignature);
        let one = line("w.example", KeyType::MlDsa44, ml_dsa);
        let two = line("v.example", KeyType::Ed25519, ed25519);
        let three = line("u.example", KeyType::MlDsa44, ml_dsa);
        let same_name = line("w.example", KeyType::MlDsa44, ml_dsa);
        let read = |witnesses: &str| {
            let mut json: serde_json::Value = serde_json::from_str(&policy()).expect("JSON");
            json["witnesses"] = witnesses.into();
            Policy::read(json.to_string().as_bytes())
        };
        let url = "https://w.example/w1";
        for (what, text, warnings) in [
            ("one", format!("witness w {one} {url}\nquorum w\n"), 0),
            ("no quorum", format!("witness w {one}\nquorum none\n"), 0),
            ("no URL", format!("witness w {one}\nquorum w\n"), 1),
            ("a classical one", format!("witness w {two} {url}\nquorum w\n"), 1),
            (
                "one of two",
                format!(
                    "witness w {one} {url}\nwitness v {two} {url}/v\ngroup g 1 w v\nquorum g\n"
                ),
                0,
            ),
            (
                "both of two",
                format!(
                    "witness w {one} {url}\nwitness v {two} {url}/v\ngroup g 2 w v\nquorum g\n"
                ),
                1,
            ),
            (
                "one address twice",
                format!("witness w {one} {url}\nwitness v {three} {url}/\nquorum w\n"),
                1,
            ),
            (
                "one name twice",
                format!("witness w {one} {url}\nwitness v {same_name}\nquorum w\n"),
                1,
            ),
        ] {
            let read = read(&text).expect(what);
            assert_eq!(quorum_warnings(read.witnesses()).len(), warnings, "{what}");
            let summary = read.summary();
            assert!(summary.contains("\"quorum "), "{summary}");
            assert_eq!(summary.contains("+..."), text.contains(&one), "a short key: {summary}");
        }
        // SRV-507: receipts wait only for a quorum that can come.
        let waits = |witnesses: &str| {
            let mut json: serde_json::Value = serde_json::from_str(&policy()).expect("JSON");
            json["witnesses"] = witnesses.into();
            json["receipt_after_quorum"] = true.into();
            Policy::read(json.to_string().as_bytes())
        };
        let good = waits(&format!("witness w {one} {url}\nquorum w\n")).expect("a policy");
        assert!(good.receipt_after_quorum() && good.summary().contains("receipts: none before"));
        for text in [
            format!("witness w {one} {url}\nquorum none\n"),
            format!("witness w {one}\nquorum w\n"),
            format!("witness w {one} {url}\nwitness v {two}\ngroup g all w v\nquorum g\n"),
        ] {
            let error = waits(&text).expect_err(&text).to_string();
            assert!(error.contains("`receipt_after_quorum` needs a quorum"), "{error}");
        }
        let own = line("log.example/tlog/1", KeyType::MlDsa44, ml_dsa);
        for (what, text) in [
            ("no quorum line", format!("witness w {one} {url}\n")),
            ("http on a network", format!("witness w {one} http://w.example\nquorum w\n")),
            ("no URL", format!("witness w {one} w.example\nquorum w\n")),
            ("a log line", format!("log {own}\nquorum none\n")),
            ("the name of the log", format!("witness w {own} {url}\nquorum w\n")),
            ("nothing", String::new()),
        ] {
            assert!(read(&text).is_err(), "{what}");
        }
    }

    /// The cases of docs/vectors/service.json.
    #[test]
    fn the_vectors_have_the_same_verdicts() {
        let load = |name: &str| -> serde_json::Value {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/");
            let text = std::fs::read_to_string(format!("{path}{name}")).expect("the vectors");
            serde_json::from_str(&text).expect("JSON")
        };
        let keys = load("keys.json");
        let keys: Vec<(String, String)> = keys["keys"]
            .as_array()
            .expect("the keys")
            .iter()
            .map(|key| {
                let bytes = hex::decode(key["cose_key"].as_str().expect("a key"));
                let name = key["name"].as_str().expect("a name");
                (format!("<{name}>"), URL_SAFE_NO_PAD.encode(bytes.expect("a key")))
            })
            .collect();
        let filled = |json: &serde_json::Value| {
            let json = json.as_str().expect("a text").to_owned();
            let json = keys.iter().fold(json, |json, (mark, key)| json.replace(mark, key));
            json.into_bytes()
        };
        let file = load("service.json");
        let cases = file["cases"].as_array().expect("the cases");
        assert!(cases.len() >= 30, "{} cases", cases.len());
        for case in cases {
            let json = filled(&case["json"]);
            let verdict = if json.starts_with(b"{\"type\": \"policy\"") {
                Policy::read(&json).map(|_| ())
            } else {
                Keys::read(&json).map(|_| ())
            };
            let (name, note) = (&case["name"], &case["note"]);
            assert_eq!(verdict.is_ok(), case["accept"] == true, "{name}: {note}: {verdict:?}");
        }

        // SRV-801: from one policy to the next.
        let transitions = file["policy_transitions"].as_array().expect("the transitions");
        assert!(transitions.len() >= 4, "{} transitions", transitions.len());
        for case in transitions {
            let before = Policy::read(&filled(&case["before"])).expect("the policy before");
            let id = hex::decode(case["before_entry"].as_str().expect("a text")).expect("a hash");
            let id = Hash::try_from(id).expect("an entry");
            let verdict = Policy::read(&filled(&case["after"]))
                .and_then(|after| before.check_next(&id, &after));
            let (name, note) = (&case["name"], &case["note"]);
            assert_eq!(verdict.is_ok(), case["accept"] == true, "{name}: {note}: {verdict:?}");
        }

        // SRV-230, SRV-236, SRV-237: from one `keys` statement to the next.
        let transitions = file["transitions"].as_array().expect("the transitions");
        assert!(transitions.len() >= 17, "{} transitions", transitions.len());
        for case in transitions {
            let before = Keys::read(&filled(&case["before"])).expect("the keys before");
            let id = hex::decode(case["before_entry"].as_str().expect("a text")).expect("a hash");
            let id = Hash::try_from(id).expect("an entry");
            let verdict = Keys::read(&filled(&case["after"]))
                .and_then(|after| before.check_next(&id, &after));
            let (name, note) = (&case["name"], &case["note"]);
            assert_eq!(verdict.is_ok(), case["accept"] == true, "{name}: {note}: {verdict:?}");
        }
    }

    /// What the vectors do not have.
    #[test]
    fn keys_that_are_not_understood_are_refused() {
        let signer = Signer::generate(Role::Log, "log.example/tlog/1", true).expect("keys");
        let checkpoint = signer.lines();
        let keys = |receipt| {
            let (name, origin) = ("https://log.example", "log.example/tlog/1");
            Keys::first(name, origin, receipt, checkpoint.clone())
        };
        let new = ReceiptKey::active(key(KeyType::MlDsa65), Algorithm::MlDsa65);
        let mut old = ReceiptKey::active(key(KeyType::P256), Algorithm::Es256);
        old.state = KeyState::Withdrawn { at: 1, reason: "\u{e9}".repeat(256) };
        let good = keys(vec![new.clone(), old.clone()]).to_json().expect("JSON");
        let good = String::from_utf8(good).expect("a text");
        Keys::read(good.as_bytes()).expect("the good one");
        for (what, from, to) in [
            ("an unknown member", "{", "{\"new\":1,"),
            ("another version", "\"version\":1", "\"version\":2"),
            ("number 0", "\"number\":1", "\"number\":0"),
            ("number 2 without a previous one", "\"number\":1", "\"number\":2"),
            ("a longer reason", "\"reason\":\"", "\"reason\":\"1"),
            ("no time", "\"at\":1,", ""),
            ("a time that is null", "\"active\"", "\"active\",\"at\":null"),
            ("a time in quotes", "\"at\":1", "\"at\":\"1\""),
            ("an unknown state", "\"withdrawn\"", "\"gone\""),
            ("ES256 for ML-DSA", "\"alg\":-49", "\"alg\":-7"),
        ] {
            let changed = good.replacen(from, to, 1);
            assert_ne!(changed, good, "{what} is a change");
            assert!(Keys::read(changed.as_bytes()).is_err(), "{what}");
        }
        let both = ReceiptKey::active(checkpoint[1].key().clone(), Algorithm::Ed25519);
        let json = keys(vec![new.clone(), both]).to_json().expect("JSON");
        let error = Keys::read(&json).expect_err("one key with two uses").to_string();
        assert!(error.contains("signs checkpoints too"), "{error}");

        // The algorithm of a key that stays.
        let active = ReceiptKey::active(old.key.clone(), Algorithm::Es256);
        let before = keys(vec![new.clone(), active]);
        let mut after = before.clone();
        (after.number, after.previous) = (2, Some(hex(&[7; 32])));
        before.check_next(&[7; 32], &after).expect("the same keys");
        after.receipt[1].algorithm = Algorithm::Esp256;
        let error = before.check_next(&[7; 32], &after).expect_err("another alg").to_string();
        assert!(error.contains("another `alg`"), "{error}");
    }

    /// SRV-233: a plain request gets a post-quantum receipt after each change.
    #[test]
    fn a_new_key_comes_first_and_a_classical_one_does_not() {
        let signer = Signer::generate(Role::Log, "log.example/tlog/1", false);
        let first = ReceiptKey::active(key(KeyType::MlDsa65), Algorithm::MlDsa65);
        let lines = signer.expect("keys").lines();
        let mut keys = Keys::first("https://log.example", "log.example/tlog/1", vec![first], lines);
        let (new, old) = (key(KeyType::MlDsa87), key(KeyType::P256));
        assert!(keys.add_receipt_key(&old, false).is_err(), "a classical one without its name");
        assert!(keys.add_receipt_key(&new, true).is_err(), "ML-DSA as a classical one");
        let of_checkpoints = key(KeyType::MlDsa44);
        assert!(keys.add_receipt_key(&of_checkpoints, false).is_err(), "ML-DSA-44");
        assert!(keys.add_receipt_key(&of_checkpoints, true).is_err(), "ML-DSA-44");
        keys.add_receipt_key(&old, true).expect("a classical key");
        keys.add_receipt_key(&new, false).expect("a new key");
        let order: Vec<i64> = keys.receipt.iter().map(|key| key.algorithm.number()).collect();
        assert_eq!(order, [-50, -49, -7], "the order");
    }

    /// SRV-209.
    #[test]
    fn the_keys_of_another_log_are_refused() {
        let operator = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let (name, origin) = ("https://log.example", "log.example/tlog/1");
        let issuers = [issuer(operator.public_key().clone(), false)];
        let operators = std::slice::from_ref(operator.public_key());
        let policy = Policy::first(name, origin, operators, &issuers, &[], false, (None, false));
        let policy = Policy::read(&policy.expect("a policy")).expect("a policy");
        let receipt = key(KeyType::MlDsa87);
        let read = |receipt: &PublicKey, stated_name: &str, stated_origin: &str| {
            let signer = Signer::generate(Role::Log, stated_origin, false).expect("keys");
            let receipt = vec![ReceiptKey::active(receipt.clone(), Algorithm::MlDsa87)];
            let keys = Keys::first(stated_name, stated_origin, receipt, signer.lines());
            let json = keys.to_json().expect("JSON");
            let bytes = write_own(name, origin, 1, json, &operator, Algorithm::MlDsa65);
            let statement = Statement::read(&bytes.expect("a statement")).expect("a statement");
            Keys::from_statement(&statement, &policy)
        };
        for (stated_name, stated_origin, good) in [
            (name, origin, true),
            ("https://other.example", origin, false),
            (name, "log.example/tlog/2", false),
        ] {
            let read = read(&receipt, stated_name, stated_origin);
            assert_eq!(read.is_ok(), good, "{stated_name} {stated_origin}: {read:?}");
        }
    }

    /// One of several prefixes is enough.
    #[test]
    fn a_subject_outside_the_prefixes_is_refused() {
        let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let json = policy()
            .replace("\"sub_prefixes\":[]", "\"sub_prefixes\":[\"urn:a:\",\"urn:b:\"]")
            .replace("\"hash_algorithms\":[-16,", "\"hash_algorithms\":[");
        let policy = Policy::read(json.as_bytes()).expect("a policy");
        for (subject, hash, word) in [
            ("urn:c:1", HashAlgorithm::Sha384, "subject"),
            ("urn:b:1", HashAlgorithm::Sha384, "key"),
            ("urn:b:1", HashAlgorithm::Sha256, "hash-algorithm"),
        ] {
            let digest = hash.digest(b"content");
            let draft = Draft::hash_envelope("https://issuer.example", subject, hash, &digest);
            let draft = draft.expect("a statement").key(issuer.public_key());
            let unsigned = draft.prepare(Algorithm::MlDsa65).expect("a statement");
            let bytes = unsigned.sign(&issuer).expect("a signature");
            let refusal = policy.check(&Statement::read(&bytes).expect("a statement"), 0);
            let refusal = refusal.expect_err("a refusal");
            assert!(refusal.detail().starts_with(&format!("{word}: ")), "{refusal}");
        }
    }
}
