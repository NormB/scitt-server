// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service's own statements, `policy` and `keys`, and the decision whether
//! a statement is registered.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use scitt::Category;
use scitt::cbor::Value;
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::signer::SigningKey;
use scitt::statement::{self, ContentType, Draft, HashAlgorithm, HashOnlyProfile, Statement};
use scitt::tree::Hash;
use serde::{Deserialize, Serialize};

use crate::store::read_stored;
use crate::{Error, Refusal};

/// The version of the form of a policy. Version 1 had one list of algorithms for
/// all issuers.
const POLICY_VERSION: u32 = 2;
/// The version of the form of the other statements.
const VERSION: u32 = 1;
const JSON: &str = "application/json";
/// The policy of a log without witnesses, in the format of C2SP.
const NO_WITNESSES: &str = "quorum none\n";

/// COSE header labels.
const CONTENT_TYPE: i64 = 3;
const X5CHAIN: i64 = 33;
const X5T: i64 = 34;

/// The algorithms of statements that every issuer may use: ML-DSA. An operator
/// can add classical ones to a single issuer.
const ALGORITHMS: [Algorithm; 2] = [Algorithm::MlDsa65, Algorithm::MlDsa87];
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyText {
    r#type: PolicyType,
    version: u32,
    number: u64,
    previous: Option<String>,
    name: String,
    origin: String,
    operator_keys: Vec<String>,
    hash_algorithms: Vec<i64>,
    extra_headers: Vec<i64>,
    limits: Limits,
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
    keys: Vec<String>,
    /// The signature algorithms of this issuer's statements.
    #[serde(default = "ml_dsa")]
    algorithms: Vec<i64>,
    #[serde(default)]
    roots: Vec<String>,
    #[serde(default = "yes")]
    name_in_certificate: bool,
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
    /// The keys of each row of `text.issuers`.
    issuer_keys: Vec<Vec<PublicKey>>,
    profile: HashOnlyProfile,
}

fn write_key(key: &PublicKey) -> String {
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
    if version == POLICY_VERSION {
        return Ok(());
    }
    let why = if version < POLICY_VERSION {
        "An earlier alpha made it, and it cannot be converted: make the changes again in what \
         `policy next` prints"
    } else {
        "It was made by a newer version"
    };
    Err(Error::new(format!(
        "policy: it has version {version}, and this version of scitt-server has {POLICY_VERSION}. \
         {why}"
    )))
}

fn from_json<'a, T: Deserialize<'a>>(json: &'a [u8]) -> Result<T, Error> {
    serde_json::from_slice(json).map_err(|error| Error::new(format!("JSON: {error}")))
}

fn to_json(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|error| Error::new(format!("JSON: {error}")))
}

impl Policy {
    /// The first policy of a log, as JSON.
    pub(crate) fn first(
        name: &str,
        origin: &str,
        operator: &PublicKey,
        issuers: &[NewIssuer],
    ) -> Result<Vec<u8>, Error> {
        let default = HashOnlyProfile::default();
        let mut text = PolicyText {
            r#type: PolicyType::Policy,
            version: POLICY_VERSION,
            number: 1,
            previous: None,
            name: name.to_owned(),
            origin: origin.to_owned(),
            operator_keys: vec![write_key(operator)],
            hash_algorithms: HASH_ALGORITHMS.map(HashAlgorithm::number).to_vec(),
            extra_headers: Vec::new(),
            limits: Limits {
                statement: default.max_statement_len,
                iss: default.max_issuer_chars,
                sub: default.max_subject_chars,
                certificates: default.max_certificates,
            },
            issuers: Vec::new(),
            witnesses: NO_WITNESSES.to_owned(),
            receipt_after_quorum: false,
            removal: false,
            order: Order::None,
            runs_until: None,
        };
        for issuer in issuers {
            text.add_issuer(issuer)?;
        }
        let json = to_json(&text)?;
        Self::read(&json)?;
        Ok(json)
    }

    pub(crate) fn read(json: &[u8]) -> Result<Self, Error> {
        check_policy_version(json)?;
        let text: PolicyText = from_json(json)?;
        supported(text.extra_headers.is_empty(), "extra_headers")?;
        supported(text.issuers.iter().all(|row| row.roots.is_empty()), "roots")?;
        supported(text.witnesses == NO_WITNESSES, "witnesses")?;
        supported(!text.receipt_after_quorum, "receipt_after_quorum")?;
        supported(!text.removal, "removal")?;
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
        if (text.number == 1) != text.previous.is_none() || text.number == 0 {
            return Err(Error::new("policy: only number 1 has no policy before it"));
        }
        for (index, row) in text.issuers.iter().enumerate() {
            if row.iss.is_empty() || row.keys.is_empty() {
                return Err(Error::new("policy: an issuer has no name or no key"));
            }
            if row.iss == text.name {
                return Err(Error::new("policy: an issuer has the name of the log"));
            }
            let numbers = &row.algorithms;
            if (1..numbers.len()).any(|at| numbers[..at].contains(&numbers[at])) {
                return Err(Error::new("policy: an issuer has an algorithm twice"));
            }
            if text.issuers[..index].iter().any(|other| other.iss == row.iss) {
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
                return Ok(keys);
            }
            Err(Error::new(format!(
                "policy: the issuer {:?} has a key that none of its algorithms can use",
                row.iss
            )))
        });
        Ok(Self {
            issuer_keys: issuer_keys.collect::<Result<_, _>>()?,
            operator_keys,
            profile,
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
        // Read first: one of an earlier alpha also has another operator key, and
        // its version says more.
        let next = Self::read(statement.cose().payload().unwrap_or_default())?;
        self.check_own(statement)?;
        let (old, new) = (&self.text, &next.text);
        if new.number != old.number + 1 || new.previous != Some(hex(id)) {
            return Err(Error::new(format!(
                "policy: the next one has number {} and previous {}",
                old.number + 1,
                hex(id)
            )));
        }
        self.check_name(&new.name, &new.origin)?;
        Ok(next)
    }

    fn summary(&self) -> String {
        let text = &self.text;
        let mut lines = vec![format!("policy {} of {}", text.number, text.name)];
        let keys = |what: &str, keys: &[PublicKey]| {
            let ids: Vec<String> = keys.iter().map(|key| hex(&key.thumbprint())).collect();
            format!("{what}: {}", ids.join(", "))
        };
        lines.push(keys("  operator keys", &self.operator_keys));
        for (row, issuer_keys) in text.issuers.iter().zip(&self.issuer_keys) {
            // In quotes, with anything that is not plain text written out.
            lines.push(keys(&format!("  issuer {:?}", row.iss), issuer_keys));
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
        if let Some(date) = &text.runs_until {
            lines.push(format!("  runs until {date:?}"));
        }
        lines.join("\n")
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

    /// The issuers that may sign without ML-DSA.
    pub(crate) fn classical_issuers(&self) -> impl Iterator<Item = &str> {
        let rows = self.text.issuers.iter().filter(|row| row.classical().next().is_some());
        rows.map(|row| row.iss.as_str())
    }

    /// Decides whether `statement` is registered: its form, its issuer, and
    /// the issuer's signature.
    pub(crate) fn check(&self, statement: &Statement) -> Result<(), Refusal> {
        self.profile.check(statement)?;
        let hash = statement.hash_envelope()?.map(|(hash, _)| hash.number());
        if !hash.is_some_and(|hash| self.text.hash_algorithms.contains(&hash)) {
            return Err(statement::ProfileError::HashAlgorithm.into());
        }
        let row = self.text.issuers.iter().position(|row| row.iss == statement.issuer());
        let row = row.ok_or_else(|| {
            Refusal::rejected("issuer: the issuer is not one that this log takes statements from")
        })?;
        let prefixes = &self.text.issuers[row].sub_prefixes;
        if !prefixes.is_empty() && !prefixes.iter().any(|p| statement.subject().starts_with(p)) {
            let detail = "subject: the subject is not one that this issuer may use";
            return Err(Refusal::rejected(detail));
        }
        let protected = statement.cose().protected();
        if [X5CHAIN, X5T].iter().any(|label| protected.get(*label).is_some()) {
            let detail = "chain: this version of the service does not take certificates";
            return Err(Refusal::rejected(detail));
        }
        let algorithms = &self.text.issuers[row].algorithms;
        if !algorithms.contains(&statement.cose().algorithm_number()) {
            let detail = "algorithm: the policy does not let this issuer sign with this algorithm";
            return Err(Refusal::new(400, "Bad Signature Algorithm", detail));
        }
        let key = find_key(&self.issuer_keys[row], statement)
            .ok_or_else(|| Refusal::rejected("key: the issuer has no key with this kid"))?;
        match statement.verify(key) {
            Ok(_verified) => Ok(()),
            Err(error) if error.category() == Category::Signature => {
                Err(Refusal::rejected("signature: the signature does not verify"))
            }
            Err(_) => Err(Refusal::rejected("key: the key is not one for the algorithm")),
        }
    }
}

impl IssuerText {
    /// The algorithms that are not ML-DSA.
    fn classical(&self) -> impl Iterator<Item = Algorithm> {
        let algorithms = self.algorithms.iter().copied().filter_map(Algorithm::from_number);
        algorithms.filter(|algorithm| !ALGORITHMS.contains(algorithm))
    }
}

/// Whether a statement is signed with a classical algorithm, and so without
/// ML-DSA.
pub(crate) fn is_classical(statement: &Statement) -> bool {
    let number = statement.cose().algorithm_number();
    !ALGORITHMS.iter().any(|algorithm| algorithm.number() == number)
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
        KeyType::Rsa => &[Algorithm::Ps256, Algorithm::Rs256],
        KeyType::MlDsa65 => &[Algorithm::MlDsa65],
        KeyType::MlDsa87 => &[Algorithm::MlDsa87],
        _ => &[],
    }
}

/// An issuer with a key, for a new policy.
#[derive(Debug, Clone)]
pub(crate) struct NewIssuer {
    pub(crate) name: String,
    pub(crate) key: PublicKey,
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
    operator: &SigningKey,
    algorithm: Algorithm,
) -> Result<Vec<u8>, Error> {
    let time = i64::try_from(time).map_err(|_| Error::new("the clock is wrong"))?;
    let unsigned = Draft::with_content(name, origin, ContentType::from(JSON), json)?
        .key(operator.public_key())
        .issued_at(time)
        .prepare(algorithm)?;
    Ok(unsigned.sign(operator)?)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysText {
    r#type: KeysType,
    version: u32,
    name: String,
    origin: String,
    number: u64,
    previous: Option<String>,
    receipt_keys: Vec<ReceiptKeyText>,
    checkpoint_keys: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptKeyText {
    alg: i64,
    key: String,
    state: KeyState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum KeyState {
    Active,
}

/// The keys with which the log signs, as entry 1 says it.
#[derive(Debug, Clone)]
pub(crate) struct Keys {
    /// The key for receipts, and its algorithm.
    pub(crate) receipt: PublicKey,
    pub(crate) algorithm: Algorithm,
    pub(crate) checkpoint: Vec<KeyLine>,
}

impl Keys {
    /// The first `keys` statement of the log `name`, as JSON.
    pub(crate) fn first(&self, name: &str, origin: &str) -> Result<Vec<u8>, Error> {
        to_json(&KeysText {
            r#type: KeysType::Keys,
            version: VERSION,
            name: name.to_owned(),
            origin: origin.to_owned(),
            number: 1,
            previous: None,
            receipt_keys: vec![ReceiptKeyText {
                alg: self.algorithm.number(),
                key: write_key(&self.receipt),
                state: KeyState::Active,
            }],
            checkpoint_keys: self.checkpoint.iter().map(ToString::to_string).collect(),
        })
    }

    /// The keys in entry 1, a statement that `policy` lets in.
    pub(crate) fn from_statement(statement: &Statement, policy: &Policy) -> Result<Self, Error> {
        policy.check_own(statement)?;
        let text: KeysText = from_json(statement.cose().payload().unwrap_or_default())?;
        policy.check_name(&text.name, &text.origin)?;
        let [key] = text.receipt_keys.as_slice() else {
            return Err(Error::new("keys: this version supports exactly one receipt key"));
        };
        let first = text.version == VERSION && text.number == 1 && text.previous.is_none();
        if !first {
            return Err(Error::new("keys: this version does not support the statement"));
        }
        let algorithm = Algorithm::from_number(key.alg)
            .ok_or_else(|| Error::new("keys: the algorithm is not supported"))?;
        let receipt = read_key(&key.key)?;
        if !is_ml_dsa(&receipt) || algorithm.key_type() != receipt.key_type() {
            return Err(Error::new("keys: the receipt key is not one for ML-DSA-65 or ML-DSA-87"));
        }
        let lines = text.checkpoint_keys.iter().map(|line| line.parse());
        let checkpoint: Vec<KeyLine> = lines.collect::<Result<_, _>>()?;
        let kinds: Vec<_> = checkpoint.iter().map(KeyLine::signature_type).collect();
        let kinds_ok = matches!(
            kinds.as_slice(),
            [SignatureType::MlDsa44Cosignature]
                | [SignatureType::MlDsa44Cosignature, SignatureType::Ed25519]
        );
        if !kinds_ok || checkpoint.iter().any(|line| line.name() != policy.origin()) {
            return Err(Error::new("keys: the checkpoint keys are not those of this log"));
        }
        let keys = Self { receipt, algorithm, checkpoint };
        keys.check_operator_keys(policy)?;
        Ok(keys)
    }

    /// Refuses a policy that gives a key of the service to the operator.
    fn check_operator_keys(&self, policy: &Policy) -> Result<(), Error> {
        let mut all = self.checkpoint.iter().map(KeyLine::key).chain([&self.receipt]);
        if all.any(|key| policy.operator_keys.contains(key)) {
            return Err(Error::new("a key of the service is an operator key"));
        }
        Ok(())
    }
}

/// What is in force after an entry: the newest policy and the newest keys.
#[derive(Debug)]
pub(crate) struct Rules {
    pub(crate) policy: Policy,
    pub(crate) keys: Keys,
    /// The entry of the policy.
    policy_id: Hash,
}

impl Rules {
    /// The rules that entries 0 and 1 make.
    pub(crate) fn first(first: &[u8], second: &[u8]) -> Result<Self, Error> {
        let first = read_stored(first)?;
        let policy = Policy::from_statement(&first).map_err(|error| error.within("entry 0"))?;
        let keys = read_stored(second);
        let keys = keys.and_then(|statement| Keys::from_statement(&statement, &policy));
        let keys = keys.map_err(|error| error.within("entry 1"))?;
        Ok(Self { policy, keys, policy_id: first.cose().entry() })
    }

    /// The rules after `statement`, one of the service itself. `state` gives
    /// the size and the root of the log before it.
    pub(crate) fn next(
        &mut self,
        statement: &Statement,
        state: impl FnOnce() -> Result<(u64, Hash), Error>,
    ) -> Result<(), Error> {
        let payload = statement.cose().payload().unwrap_or_default();
        if Change::of(payload)? == Change::Override {
            self.policy.check_own(statement)?;
            let text: OverrideText = from_json(payload)?;
            self.policy.check_name(&text.name, &text.origin)?;
            let (size, root) = state()?;
            if text.version != VERSION || (text.size, text.root) != (size, hex(&root)) {
                return Err(Error::new("override: it is for another state of the log"));
            }
            return Ok(());
        }
        let policy = self.policy.next(&self.policy_id, statement)?;
        self.keys.check_operator_keys(&policy)?;
        self.policy = policy;
        self.policy_id = statement.cose().entry();
        Ok(())
    }

    /// Whether `id` is the entry of the policy in force.
    pub(crate) fn is_in_force(&self, id: &Hash) -> bool {
        self.policy_id == *id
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
        text.number += 1;
        text.previous = Some(hex(&self.policy_id));
        text
    }
}

/// The changes that `scitt-server policy next` can make by itself.
impl PolicyText {
    /// Lets the holder of the key register, beside the keys that this issuer
    /// has. A classical key is taken only if the operator calls it that.
    pub(crate) fn add_issuer(&mut self, new: &NewIssuer) -> Result<(), Error> {
        let NewIssuer { name, key, classical } = new;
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
                sub_prefixes: Vec::new(),
            });
            self.issuers.len() - 1
        });
        let row = &mut self.issuers[at];
        // RS256 is only for a policy that is edited by hand.
        let algorithms = algorithms_of(key).iter().filter(|known| **known != Algorithm::Rs256);
        for number in algorithms.map(|algorithm| algorithm.number()) {
            if !row.algorithms.contains(&number) {
                row.algorithms.push(number);
            }
        }
        let key = write_key(key);
        if !row.keys.contains(&key) {
            row.keys.push(key);
        }
        Ok(())
    }

    /// Takes an issuer out with all its keys.
    pub(crate) fn remove_issuer(&mut self, name: &str) -> Result<(), Error> {
        let row = self.issuers.iter().position(|row| row.iss == name);
        let row =
            row.ok_or_else(|| Error::new(format!("{name}: the policy has no such issuer")))?;
        self.issuers.remove(row);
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
    operator: &SigningKey,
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

    fn key(key_type: KeyType) -> PublicKey {
        SigningKey::generate(key_type).expect("a key").public_key().clone()
    }

    fn issuer(key: PublicKey, classical: bool) -> NewIssuer {
        NewIssuer { name: "https://issuer.example".to_owned(), key, classical }
    }

    fn policy() -> String {
        let key = key(KeyType::MlDsa65);
        let issuers = [issuer(key.clone(), false)];
        let json = Policy::first("https://log.example", "log.example/tlog/1", &key, &issuers);
        String::from_utf8(json.expect("a policy")).expect("a text")
    }

    /// D19: classical keys are there only where the operator said so.
    #[test]
    fn a_classical_key_has_to_be_called_one() {
        let (name, origin) = ("https://log.example", "log.example/tlog/1");
        let (new, old) = (key(KeyType::MlDsa87), key(KeyType::P256));
        let first = |operator: &PublicKey, issuers: &[NewIssuer]| {
            Policy::first(name, origin, operator, issuers)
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
            ("an older version", "\"version\":2", "\"version\":1"),
            ("removal", "\"removal\":false", "\"removal\":true"),
            ("witnesses", "quorum none", "quorum w"),
            ("a quorum", "\"receipt_after_quorum\":false", "\"receipt_after_quorum\":true"),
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

    /// The cases of docs/vectors/service.json.
    #[test]
    fn the_vectors_have_the_same_verdicts() {
        // More than one receipt key comes with the rotation of keys.
        const NOT_YET: [&str; 1] = ["keys-classical-second"];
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
        let operator = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let (name, origin) = ("https://log.example", "log.example/tlog/1");
        let issuers = [issuer(operator.public_key().clone(), false)];
        let policy = Policy::first(name, origin, operator.public_key(), &issuers);
        let policy = Policy::read(&policy.expect("a policy")).expect("a policy");
        let file = load("service.json");
        let cases = file["cases"].as_array().expect("the cases");
        assert!(cases.len() >= 30, "{} cases", cases.len());
        for case in cases {
            let text = |member: &str| case[member].as_str().expect("a text");
            let json = keys.iter().fold(text("json").to_owned(), |json, (mark, key)| {
                json.replace(mark.as_str(), key)
            });
            let verdict = if json.starts_with("{\"type\": \"policy\"") {
                Policy::read(json.as_bytes()).map(|_| ())
            } else {
                let time = 1;
                let json = json.into_bytes();
                let bytes = write_own(name, origin, time, json, &operator, Algorithm::MlDsa65);
                let statement = read_stored(&bytes.expect("a statement")).expect("a statement");
                Keys::from_statement(&statement, &policy).map(|_| ())
            };
            let expected = case["accept"] == true && !NOT_YET.contains(&text("name"));
            assert_eq!(
                verdict.is_ok(),
                expected,
                "{}: {}: {verdict:?}",
                text("name"),
                text("note")
            );
        }
    }

    /// SRV-209.
    #[test]
    fn the_keys_of_another_log_are_refused() {
        let operator = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let (name, origin) = ("https://log.example", "log.example/tlog/1");
        let issuers = [issuer(operator.public_key().clone(), false)];
        let policy = Policy::first(name, origin, operator.public_key(), &issuers);
        let policy = Policy::read(&policy.expect("a policy")).expect("a policy");
        let signer = crate::checkpoint::Signer::generate(origin, false).expect("keys");
        let keys = |key_type, algorithm| Keys {
            receipt: key(key_type),
            algorithm,
            checkpoint: signer.lines(),
        };
        let read = |keys: &Keys, stated_name, stated_origin| {
            let json = keys.first(stated_name, stated_origin).expect("JSON");
            let bytes = write_own(name, origin, 1, json, &operator, Algorithm::MlDsa65);
            let statement = Statement::read(&bytes.expect("a statement")).expect("a statement");
            Keys::from_statement(&statement, &policy)
        };
        let classical = keys(KeyType::P256, Algorithm::Es256);
        assert!(read(&classical, name, origin).is_err(), "a classical receipt key");
        let mixed = keys(KeyType::MlDsa65, Algorithm::MlDsa87);
        assert!(read(&mixed, name, origin).is_err(), "a key of another algorithm");
        let keys = keys(KeyType::MlDsa87, Algorithm::MlDsa87);
        for (stated_name, stated_origin, good) in [
            (name, origin, true),
            ("https://other.example", origin, false),
            (name, "log.example/tlog/2", false),
        ] {
            let read = read(&keys, stated_name, stated_origin);
            assert_eq!(read.is_ok(), good, "{stated_name} {stated_origin}: {read:?}");
        }
    }

    /// The prefixes of a row, which only a policy made by hand has so far.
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
            let refusal = policy.check(&Statement::read(&bytes).expect("a statement"));
            let refusal = refusal.expect_err("a refusal");
            assert!(refusal.detail().starts_with(&format!("{word}: ")), "{refusal}");
        }
    }
}
