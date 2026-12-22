// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service's own statements, `policy` and `keys`, and the decision whether
//! a statement is registered.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use scitt::Category;
use scitt::cbor::Value;
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::key::{Algorithm, PublicKey};
use scitt::statement::{self, ContentType, Draft, HashAlgorithm, HashOnlyProfile, Statement};
use scitt::tree::Hash;
use serde::{Deserialize, Serialize};

use crate::{Error, Refusal};

const VERSION: u32 = 1;
const JSON: &str = "application/json";
/// The policy of a log without witnesses, in the format of C2SP.
const NO_WITNESSES: &str = "quorum none\n";

/// COSE header labels.
const CONTENT_TYPE: i64 = 3;
const X5CHAIN: i64 = 33;
const X5T: i64 = 34;

/// The algorithms of statements that a new policy allows.
const ALGORITHMS: [Algorithm; 8] = [
    Algorithm::Es256,
    Algorithm::Esp256,
    Algorithm::Es384,
    Algorithm::Esp384,
    Algorithm::Ed25519,
    Algorithm::Ps256,
    Algorithm::MlDsa65,
    Algorithm::MlDsa87,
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
constant!(Order, None, "none");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyText {
    r#type: PolicyType,
    version: u32,
    number: u64,
    previous: Option<String>,
    name: String,
    origin: String,
    operator_keys: Vec<String>,
    algorithms: Vec<i64>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    roots: Vec<String>,
    name_in_certificate: bool,
    sub_prefixes: Vec<String>,
}

/// Who may register what, as entry 0 of the log says it.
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
        issuers: &[(String, Vec<PublicKey>)],
    ) -> Result<Vec<u8>, Error> {
        let default = HashOnlyProfile::default();
        let issuers = issuers.iter().map(|(iss, keys)| IssuerText {
            iss: iss.clone(),
            keys: keys.iter().map(write_key).collect(),
            roots: Vec::new(),
            name_in_certificate: true,
            sub_prefixes: Vec::new(),
        });
        let json = to_json(&PolicyText {
            r#type: PolicyType::Policy,
            version: VERSION,
            number: 1,
            previous: None,
            name: name.to_owned(),
            origin: origin.to_owned(),
            operator_keys: vec![write_key(operator)],
            algorithms: ALGORITHMS.map(Algorithm::number).to_vec(),
            hash_algorithms: HASH_ALGORITHMS.map(HashAlgorithm::number).to_vec(),
            extra_headers: Vec::new(),
            limits: Limits {
                statement: default.max_statement_len,
                iss: default.max_issuer_chars,
                sub: default.max_subject_chars,
                certificates: default.max_certificates,
            },
            issuers: issuers.collect(),
            witnesses: NO_WITNESSES.to_owned(),
            receipt_after_quorum: false,
            removal: false,
            order: Order::None,
            runs_until: None,
        })?;
        Self::read(&json)?;
        Ok(json)
    }

    fn read(json: &[u8]) -> Result<Self, Error> {
        let text: PolicyText = from_json(json)?;
        supported(text.version == VERSION, "version")?;
        supported(text.number == 1 && text.previous.is_none(), "number")?;
        supported(text.extra_headers.is_empty(), "extra_headers")?;
        supported(text.issuers.iter().all(|row| row.roots.is_empty()), "roots")?;
        supported(text.witnesses == NO_WITNESSES, "witnesses")?;
        supported(!text.receipt_after_quorum, "receipt_after_quorum")?;
        supported(!text.removal, "removal")?;
        let known = |number: &i64| Algorithm::from_number(*number).is_some();
        supported(text.algorithms.iter().all(known), "algorithms")?;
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
        for (index, row) in text.issuers.iter().enumerate() {
            if row.iss.is_empty() || row.keys.is_empty() {
                return Err(Error::new("policy: an issuer has no name or no key"));
            }
            if row.iss == text.name {
                return Err(Error::new("policy: an issuer has the name of the log"));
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
        Ok(Self {
            operator_keys: read_keys(&text.operator_keys)?,
            issuer_keys: text
                .issuers
                .iter()
                .map(|row| read_keys(&row.keys))
                .collect::<Result<_, _>>()?,
            profile,
            text,
        })
    }

    /// The policy in entry 0, signed by an operator key that it lists.
    pub(crate) fn from_statement(statement: &Statement) -> Result<Self, Error> {
        let payload = statement.cose().payload().unwrap_or_default();
        let policy = Self::read(payload)?;
        policy.check_own(statement)?;
        Ok(policy)
    }

    /// The name of the log: `iss` in its receipts.
    pub(crate) fn name(&self) -> &str {
        &self.text.name
    }

    /// The name of the log in its checkpoints.
    pub(crate) fn origin(&self) -> &str {
        &self.text.origin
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

    /// Decides whether `statement` is registered: its form, its issuer, and
    /// the issuer's signature.
    pub(crate) fn check(&self, statement: &Statement) -> Result<(), Refusal> {
        if !self.text.algorithms.contains(&statement.cose().algorithm_number()) {
            let detail = "algorithm: the signature algorithm is not one that this log takes";
            return Err(Refusal::new(400, "Bad Signature Algorithm", detail));
        }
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
    operator: &scitt::signer::SigningKey,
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
    /// The first `keys` statement of a log, as JSON.
    pub(crate) fn first(&self) -> Result<Vec<u8>, Error> {
        to_json(&KeysText {
            r#type: KeysType::Keys,
            version: VERSION,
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
        let lines = text.checkpoint_keys.iter().map(|line| line.parse());
        let checkpoint: Vec<KeyLine> = lines.collect::<Result<_, _>>()?;
        let kinds: Vec<_> = checkpoint.iter().map(KeyLine::signature_type).collect();
        let kinds_ok = matches!(
            kinds.as_slice(),
            [SignatureType::Ed25519] | [SignatureType::Ed25519, SignatureType::MlDsa44Cosignature]
        );
        if !kinds_ok || checkpoint.iter().any(|line| line.name() != policy.origin()) {
            return Err(Error::new("keys: the checkpoint keys are not those of this log"));
        }
        let mut all: Vec<&PublicKey> = checkpoint.iter().map(KeyLine::key).collect();
        all.push(&receipt);
        if all.iter().any(|key| policy.operator_keys.contains(key)) {
            return Err(Error::new("keys: a key of the service is an operator key"));
        }
        Ok(Self { receipt, algorithm, checkpoint })
    }
}

/// The policy and the keys from entries 0 and 1.
pub(crate) fn read_first(first: &[u8], second: &[u8]) -> Result<(Policy, Keys), Error> {
    let read = |bytes| Statement::read(bytes).map_err(Error::from);
    let policy = read(first).and_then(|statement| Policy::from_statement(&statement));
    let policy = policy.map_err(|error| error.within("entry 0"))?;
    let keys = read(second).and_then(|statement| Keys::from_statement(&statement, &policy));
    let keys = keys.map_err(|error| error.within("entry 1"))?;
    Ok((policy, keys))
}

/// The registered form of a statement and its entry identifier.
pub(crate) fn registered(statement: &Statement) -> (Hash, Vec<u8>) {
    (statement.cose().entry(), statement.cose().registered_form())
}

#[cfg(test)]
mod tests {
    use scitt::key::KeyType;
    use scitt::signer::SigningKey;

    use super::*;

    fn policy() -> String {
        let key = SigningKey::generate(KeyType::P256).expect("a key").public_key().clone();
        let issuers = [("https://issuer.example".to_owned(), vec![key.clone()])];
        let json = Policy::first("https://log.example", "log.example/tlog/1", &key, &issuers);
        String::from_utf8(json.expect("a policy")).expect("a text")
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
            ("another version", "\"version\":1", "\"version\":2"),
            ("removal", "\"removal\":false", "\"removal\":true"),
            ("witnesses", "quorum none", "quorum w"),
            ("a quorum", "\"receipt_after_quorum\":false", "\"receipt_after_quorum\":true"),
            ("roots", "\"roots\":[]", "\"roots\":[\"AA==\"]"),
            ("other headers", "\"extra_headers\":[]", "\"extra_headers\":[260]"),
            ("an unknown algorithm", "\"algorithms\":[-7", "\"algorithms\":[-48"),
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

    /// The prefixes of a row, which only a policy made by hand has so far.
    #[test]
    fn a_subject_outside_the_prefixes_is_refused() {
        let issuer = SigningKey::generate(KeyType::P256).expect("a key");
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
            let unsigned = draft.prepare(Algorithm::Es256).expect("a statement");
            let bytes = unsigned.sign(&issuer).expect("a signature");
            let refusal = policy.check(&Statement::read(&bytes).expect("a statement"));
            let refusal = refusal.expect_err("a refusal");
            assert!(refusal.detail().starts_with(&format!("{word}: ")), "{refusal}");
        }
    }
}
