// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The signed statement of a service about its keys: which sign receipts, and
//! which are retired or withdrawn. Sections 11.3 and 20 of the specification.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::statement::Statement;
use scitt_client::{MAX_KEYS_STATEMENT_LEN, signs_post_quantum_receipts};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::commands::{algorithm_name, key_to_json};
use crate::files;
use crate::report::{Exit, Failure, hex, members};

/// The longest reason for which a key is withdrawn, in characters.
const MAX_REASON_CHARS: usize = 256;

const ONLY_ITS_WORD: &str = "Which keys are active or retired is ONLY THE WORD OF THE SERVICE, and \
    proves nothing: nobody checked who signed the keys statement. With --operator-key it is checked.";

const PERHAPS_OLD: &str = "It is not known whether this is the newest keys statement of the \
    service. An old one hides that a key was withdrawn since. --known-statement compares it with \
    one that you have.";

const SAME: &str = "This is the keys statement that you have already. It is not known whether this \
    is the newest one of the service: an old one hides that a key was withdrawn since.";

const NOT_NAMED: &str = "The keys statement does not name the key that signed the receipt. Either \
    the key is newer than the statement, or it is not a key of this log.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    r#type: String,
    version: u64,
    number: u64,
    previous: Option<String>,
    name: String,
    origin: String,
    receipt_keys: Vec<KeyText>,
    checkpoint_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyText {
    alg: i64,
    key: String,
    state: StateText,
    #[serde(default, deserialize_with = "present")]
    at: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    reason: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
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

/// What a key of the service is good for, as the statement says it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum State {
    Active,
    /// It signs no more, and its receipts are as good as before.
    Retired,
    Withdrawn {
        /// Since when it is in doubt, in seconds since 1970.
        at: u64,
        /// Free text of somebody else. It can hold anything.
        reason: String,
    },
}

impl State {
    fn read(state: StateText, at: Option<u64>, reason: Option<String>) -> Result<Self, String> {
        match (state, at, reason) {
            (StateText::Active, None, None) => Ok(Self::Active),
            (StateText::Retired, None, None) => Ok(Self::Retired),
            (StateText::Withdrawn, Some(at), Some(reason))
                if reason.chars().count() <= MAX_REASON_CHARS =>
            {
                Ok(Self::Withdrawn { at, reason })
            }
            _ => Err("the state of a key has a wrong form".to_owned()),
        }
    }

    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Withdrawn { .. } => "withdrawn",
        }
    }

    /// Whether a later statement can say `next` of the same key.
    fn can_become(&self, next: &Self) -> bool {
        match self {
            Self::Active => true,
            Self::Retired => *next != Self::Active,
            Self::Withdrawn { .. } => self == next,
        }
    }

    /// The state in JSON, with its reason as it is.
    fn to_json(&self) -> Value {
        let (at, reason) = match self {
            Self::Withdrawn { at, reason } => (Some(at), Some(reason)),
            _ => (None, None),
        };
        json!({ "state": self.as_str(), "in_doubt_since": at, "reason": reason })
    }
}

struct ServiceKey {
    key: PublicKey,
    algorithm: Algorithm,
    state: State,
}

/// What a `keys` statement says.
struct Content {
    name: String,
    origin: String,
    number: u64,
    previous: Option<String>,
    /// Every receipt key that the log ever had, in the order of preference.
    keys: Vec<ServiceKey>,
    /// Where a key is in `keys`, by its thumbprint.
    places: HashMap<[u8; 32], usize>,
    /// How many keys have an algorithm that is not known here.
    skipped: usize,
    /// The ML-DSA-44 key for checkpoints. It is the same as long as the log is.
    checkpoint_key: KeyLine,
}

impl Content {
    /// Reads the JSON. The error says which rule it breaks.
    fn read(json: &[u8]) -> Result<Self, String> {
        // The text of this error can have parts of the input in it.
        let text: Text = serde_json::from_slice(json)
            .map_err(|error| format!("JSON: {}", error.to_string().escape_debug()))?;
        if text.r#type != "keys" || text.version != 1 {
            return Err("it is not a keys statement of version 1".to_owned());
        }
        if text.number == 0 || (text.number == 1) != text.previous.is_none() {
            return Err("only the statement with number 1 has none before it".to_owned());
        }
        let mut keys: Vec<ServiceKey> = Vec::with_capacity(text.receipt_keys.len());
        let mut places = HashMap::with_capacity(text.receipt_keys.len());
        let (mut skipped, mut any_active) = (0, false);
        for KeyText { alg, key, state, at, reason } in text.receipt_keys {
            let state = State::read(state, at, reason)?;
            let algorithm = Algorithm::from_number(alg);
            if state == State::Active && !any_active {
                any_active = true;
                if algorithm.is_some_and(|algorithm| !algorithm.is_post_quantum()) {
                    return Err("the first active key is not one for ML-DSA".to_owned());
                }
            }
            // A newer service can have keys that nothing here can use.
            let Some(algorithm) = algorithm else {
                skipped += 1;
                continue;
            };
            let key = read_key(&key, algorithm)?;
            if places.insert(key.thumbprint(), keys.len()).is_some() {
                return Err("a key is there twice".to_owned());
            }
            keys.push(ServiceKey { key, algorithm, state });
        }
        if !any_active {
            return Err("no key is active".to_owned());
        }
        let Text { name, origin, number, previous, checkpoint_keys, .. } = text;
        // The others are for clients that read checkpoints.
        let checkpoint_key = checkpoint_keys
            .first()
            .and_then(|line| line.parse::<KeyLine>().ok())
            .filter(|line| line.signature_type() == SignatureType::MlDsa44Cosignature)
            .filter(|line| line.name() == origin)
            .ok_or("the first checkpoint key is not one of this log for ML-DSA-44")?;
        Ok(Self { name, origin, number, previous, keys, places, skipped, checkpoint_key })
    }

    /// What it says of the key with this thumbprint. `None` if it does not name
    /// the key.
    fn key(&self, thumbprint: &[u8; 32]) -> Option<&ServiceKey> {
        self.places.get(thumbprint).map(|&place| &self.keys[place])
    }

    /// Refuses this if it cannot follow `known`, which has a lower number and is
    /// the entry `known_entry`. The error says why.
    fn check_follows(&self, known: &Self, known_entry: &str) -> Result<(), String> {
        // The statements in between, if there are any, are not here.
        if self.number - known.number == 1 && self.previous.as_deref() != Some(known_entry) {
            return Err("the newer one names another one before it".to_owned());
        }
        if self.checkpoint_key != known.checkpoint_key {
            return Err(
                "the ML-DSA-44 key for checkpoints is another one, and it never changes".to_owned()
            );
        }
        for (thumbprint, &place) in &known.places {
            let before = &known.keys[place];
            let id = hex(thumbprint);
            let after = self.key(thumbprint).ok_or_else(|| format!("the key {id} is left out"))?;
            if after.algorithm != before.algorithm {
                return Err(format!("the key {id} has another algorithm, and it never changes"));
            }
            if before.state.can_become(&after.state) {
                continue;
            }
            let (was, is) = (before.state.as_str(), after.state.as_str());
            return Err(if was == is {
                format!("since when or why the key {id} is withdrawn was changed")
            } else {
                format!("the key {id} was {was}, and that cannot become {is}")
            });
        }
        Ok(())
    }
}

fn read_key(text: &str, algorithm: Algorithm) -> Result<PublicKey, String> {
    let key = URL_SAFE_NO_PAD.decode(text).map_err(|_| "a key is not base64url")?;
    let key = PublicKey::from_cose_key(&key).map_err(|error| error.to_string())?;
    // No receipt is signed with RSA or with the old number of EdDSA.
    let signs = algorithm != Algorithm::EdDsa && algorithm.key_type() != KeyType::Rsa;
    if signs && algorithm.key_type() == key.key_type() {
        Ok(key)
    } else {
        Err("a key cannot sign receipts with its algorithm".to_owned())
    }
}

/// What is known of how new a statement is.
#[derive(Clone, Copy)]
pub(crate) enum Newness {
    /// There was nothing to compare it with.
    Unknown,
    /// It is the one that the user had. That says nothing about newer ones.
    Same,
    /// It is newer than the one that the user had, which has this number. There
    /// can be a newer one still.
    Newer(u64),
}

impl Newness {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Same => "same",
            Self::Newer(_) => "newer",
        }
    }
}

/// A `keys` statement that is read. **Who signed it is not checked.**
pub(crate) struct KeysStatement {
    bytes: Vec<u8>,
    statement: Statement,
    content: Content,
}

impl KeysStatement {
    /// Reads a statement. The error says which rule it breaks.
    pub(crate) fn read(bytes: Vec<u8>) -> Result<Self, String> {
        let statement = Statement::read_within(&bytes, MAX_KEYS_STATEMENT_LEN)
            .map_err(|error| error.to_string())?;
        let content = Content::read(statement.cose().payload().ok_or("it has no payload")?)?;
        if statement.issuer() != content.name || statement.subject() != content.origin {
            return Err("its issuer and subject are not the log that it names".to_owned());
        }
        Ok(Self { bytes, statement, content })
    }

    pub(crate) fn from_file(path: &Path) -> Result<Self, Failure> {
        let bytes = files::read(path, MAX_KEYS_STATEMENT_LEN)?;
        Self::read(bytes).map_err(|rule| {
            let message = format!("{} is not a keys statement: {rule}", path.display());
            Failure::new(Exit::Input, "keys-statement", message)
        })
    }

    /// The bytes as they came.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) const fn statement(&self) -> &Statement {
        &self.statement
    }

    pub(crate) const fn number(&self) -> u64 {
        self.content.number
    }

    /// What it says of the key with this thumbprint. `None` if it does not name
    /// the key.
    pub(crate) fn state(&self, thumbprint: &[u8; 32]) -> Option<&State> {
        self.content.key(thumbprint).map(|key| &key.state)
    }

    fn is_of_log_of(&self, other: &Self) -> bool {
        let (own, other) = (&self.content, &other.content);
        (&own.name, &own.origin) == (&other.name, &other.origin)
    }

    /// Refuses this statement if `known`, which the user has already, shows that
    /// it is an old one, or if not both can be true.
    pub(crate) fn compare(&self, known: Option<&Self>) -> Result<Newness, Failure> {
        let Some(known) = known else { return Ok(Newness::Unknown) };
        let (new, old) = (&self.content, &known.content);
        if !self.is_of_log_of(known) {
            let message = format!(
                "the keys statement is of the log {:?} ({:?}), and the one that you have is of \
                 {:?} ({:?})",
                new.name, new.origin, old.name, old.origin
            );
            return Err(Failure::new(Exit::Check, "other-log", message));
        }
        let (number, old_number) = (new.number, old.number);
        if number < old_number {
            let message = format!(
                "the keys statement has number {number}, and you have number {old_number}. An old \
                 one hides what was withdrawn since, so it is refused"
            );
            return Err(Failure::new(Exit::Check, "old-keys-statement", message));
        }
        let follows = if number > old_number {
            new.check_follows(old, &hex(&known.statement.cose().entry()))
        } else if self.bytes == known.bytes {
            return Ok(Newness::Same);
        } else {
            Err("they are not the same bytes".to_owned())
        };
        follows.map(|()| Newness::Newer(old_number)).map_err(|what| {
            let message = format!(
                "the keys statement with number {number} and the one that you have, with number \
                 {old_number}, contradict each other: {what}. Keep yours, and ask the operator"
            );
            Failure::new(Exit::Check, "keys-contradiction", message)
        })
    }

    /// Checks that one of `operators` signed it. It came from the file `path`.
    fn check_operator(&self, path: &Path, operators: &[PublicKey]) -> Result<(), Failure> {
        check_operator(&self.statement, &path.display().to_string(), operators)
    }

    /// The name of the log in its checkpoints.
    pub(crate) fn origin(&self) -> &str {
        &self.content.origin
    }

    /// The ML-DSA-44 key by which the log signs its checkpoints.
    pub(crate) const fn checkpoint_key(&self) -> &KeyLine {
        &self.content.checkpoint_key
    }

    /// What it says, in JSON.
    pub(crate) fn to_json(&self, by_operator: bool, newness: Newness) -> Value {
        let key = |key: &ServiceKey| {
            let mut out = members(key_to_json(&key.key));
            out.insert("algorithm".to_owned(), algorithm_name(key.algorithm).into());
            out.append(&mut members(key.state.to_json()));
            Value::Object(out)
        };
        let algorithm = Algorithm::from_number(self.statement.cose().algorithm_number());
        json!({
            "name": self.content.name,
            "origin": self.content.origin,
            "number": self.content.number,
            "newness": newness.as_str(),
            "entry": hex(&self.statement.cose().entry()),
            "algorithm": algorithm.map(algorithm_name),
            "post_quantum": algorithm.map(Algorithm::is_post_quantum),
            "operator_key": self.statement.key_id().map(hex),
            "operator_signature": if by_operator { "verified" } else { "not-checked" },
            "receipt_keys": self.content.keys.iter().map(key).collect::<Value>(),
            "skipped": self.content.skipped,
        })
    }
}

/// How the user names the statement of the service about its keys.
#[derive(Args)]
pub(crate) struct StatesOptions {
    /// The signed statement of the service about its keys, which fetch-keys
    /// saves. A receipt under a key that it calls withdrawn proves nothing
    #[arg(long = "keys-statement", value_name = "FILE")]
    keys_statements: Vec<PathBuf>,
    /// The public key of the operator of the service, or several in one file, to
    /// check who signed the keys statement. It must have come to you in a way
    /// you trust
    #[arg(long, value_name = "PEM", requires = "keys_statements")]
    operator_key: Option<PathBuf>,
    /// A keys statement that you have from before. An older one than this, or
    /// one that contradicts it, is refused
    #[arg(long = "known-statement", value_name = "FILE", requires = "keys_statements")]
    known_statements: Vec<PathBuf>,
}

impl StatesOptions {
    /// Reads and checks what the user gave about one service.
    pub(crate) fn read(&self) -> Result<Option<KeyStates>, Failure> {
        if self.keys_statements.len() > 1 {
            let message = "one service has one keys statement, and several are there";
            return Err(Failure::new(Exit::Input, "keys-statement", message));
        }
        Ok(self.read_all()?.pop())
    }

    /// Reads and checks what the user gave, for each service a statement at
    /// most.
    pub(crate) fn read_all(&self) -> Result<Vec<KeyStates>, Failure> {
        let from_files = |paths: &[PathBuf]| -> Result<Vec<KeysStatement>, Failure> {
            paths.iter().map(|path| KeysStatement::from_file(path)).collect()
        };
        let statements = from_files(&self.keys_statements)?;
        let mut known = from_files(&self.known_statements)?;
        let operators = self.operator_key.as_deref().map(read_operator_keys).transpose()?;
        if let Some(operators) = &operators {
            let paths = self.keys_statements.iter().chain(&self.known_statements);
            for (statement, path) in statements.iter().chain(&known).zip(paths) {
                statement.check_operator(path, operators)?;
            }
        }
        let mut all: Vec<KeyStates> = Vec::with_capacity(statements.len());
        for statement in statements {
            let same = known.iter().position(|known| known.is_of_log_of(&statement));
            let same = same.map(|at| known.remove(at));
            let newness = statement.compare(same.as_ref())?;
            all.push(KeyStates { statement, by_operator: operators.is_some(), newness });
        }
        // One of another log: the comparison says which.
        if let (Some(states), Some(other)) = (all.first(), known.first()) {
            states.statement.compare(Some(other))?;
        }
        Ok(all)
    }
}

/// Checks that one of `operators` signed `statement`, which is `name` for people.
pub(crate) fn check_operator(
    statement: &Statement,
    name: &str,
    operators: &[PublicKey],
) -> Result<(), Failure> {
    let id = statement.key_id();
    let named = |key: &&PublicKey| id.is_some_and(|id| id == key.thumbprint());
    let Some(operator) = operators.iter().find(named) else {
        let message = format!(
            "{name} names an operator key that you did not give. If the operator changed the key, \
             give both in one file"
        );
        return Err(Failure::new(Exit::Check, "key", message));
    };
    statement.verify(operator).map(|_| ()).map_err(|error| Failure::check(name, error))
}

pub(crate) fn read_operator_keys(path: &Path) -> Result<Vec<PublicKey>, Failure> {
    let keys = files::read_public_keys(path)?;
    // An operator key has the types of the post-quantum receipt keys.
    if keys.iter().all(signs_post_quantum_receipts) {
        return Ok(keys);
    }
    let message =
        format!("{}: an operator key is one for ML-DSA-65 or ML-DSA-87 (FIPS 204)", path.display());
    Err(Failure::new(Exit::Input, "key", message))
}

/// A `keys` statement that the user relies on, as far as it was checked.
pub(crate) struct KeyStates {
    statement: KeysStatement,
    /// Whether an operator key that the user gave signed it.
    by_operator: bool,
    newness: Newness,
}

impl KeyStates {
    pub(crate) const fn statement(&self) -> &KeysStatement {
        &self.statement
    }

    pub(crate) const fn by_operator(&self) -> bool {
        self.by_operator
    }

    pub(crate) const fn newness(&self) -> Newness {
        self.newness
    }

    /// The name of the log, if the statement is about the log with these keys
    /// and, if the user gave one, this name.
    pub(crate) fn log_name(&self, keys: &[PublicKey], name: Option<&str>) -> Result<&str, Failure> {
        let own = self.name();
        if let Some(name) = name.filter(|name| *name != own) {
            let message = format!("the keys statement is of the service {own:?}, not {name:?}");
            return Err(Failure::new(Exit::Check, "issuer", message));
        }
        if self.names_one_of(keys) {
            return Ok(own);
        }
        let message = "the keys statement names none of the service keys that you gave: it is of \
                       another log, or older than these keys";
        Err(Failure::new(Exit::Check, "other-log", message))
    }

    /// The name of the log.
    pub(crate) fn name(&self) -> &str {
        &self.statement.content.name
    }

    /// Whether the statement names one of `keys`.
    pub(crate) fn names_one_of(&self, keys: &[PublicKey]) -> bool {
        keys.iter().any(|key| self.statement.state(&key.thumbprint()).is_some())
    }

    /// The keys that are withdrawn, whether the user trusts them or not.
    pub(crate) fn withdrawn_keys(&self) -> Vec<PublicKey> {
        let keys = self.statement.content.keys.iter();
        let withdrawn = keys.filter(|key| matches!(key.state, State::Withdrawn { .. }));
        withdrawn.map(|key| key.key.clone()).collect()
    }

    /// Since when the key with this thumbprint is in doubt, if it is withdrawn.
    pub(crate) fn in_doubt_since(&self, thumbprint: &[u8; 32]) -> Option<u64> {
        match self.statement.state(thumbprint)? {
            State::Withdrawn { at, .. } => Some(*at),
            _ => None,
        }
    }

    /// Since when and why the key with this thumbprint is in doubt, for people,
    /// if it is withdrawn.
    pub(crate) fn doubt(&self, thumbprint: &[u8; 32]) -> Option<String> {
        let state = self.statement.state(thumbprint)?;
        let who = if self.by_operator {
            "The operator says"
        } else {
            "The service says, and nobody checked that its operator does,"
        };
        doubt(state).map(|doubt| format!("{who} that {doubt}"))
    }

    /// The state of the key with this thumbprint in JSON.
    pub(crate) fn state_to_json(&self, thumbprint: &[u8; 32]) -> Value {
        self.statement.state(thumbprint).map_or(Value::Null, State::to_json)
    }

    pub(crate) fn to_json(&self) -> Value {
        self.statement.to_json(self.by_operator, self.newness)
    }

    pub(crate) fn warnings(&self) -> Vec<&'static str> {
        warnings(self.by_operator, self.newness)
    }

    /// What the user has to know if the statement does not name the key with
    /// this thumbprint, which signed a receipt.
    pub(crate) fn not_named(&self, thumbprint: &[u8; 32]) -> Option<&'static str> {
        self.statement.state(thumbprint).is_none().then_some(NOT_NAMED)
    }
}

/// What the user has to know about a statement, whatever it says.
pub(crate) fn warnings(by_operator: bool, newness: Newness) -> Vec<&'static str> {
    let word = (!by_operator).then_some(ONLY_ITS_WORD);
    let age = match newness {
        Newness::Unknown => Some(PERHAPS_OLD),
        Newness::Same => Some(SAME),
        Newness::Newer(_) => None,
    };
    word.into_iter().chain(age).collect()
}

/// Since when and why a key is in doubt, if it is. The reason is in quotation
/// marks, with every control character written out, so that it cannot look like
/// a line of this program.
pub(crate) fn doubt(state: &State) -> Option<String> {
    let State::Withdrawn { at, reason } = state else { return None };
    Some(format!(
        "the key is in doubt since {at} (seconds since 1970), for this reason: {reason:?}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(name: &str) -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/");
        let text = std::fs::read_to_string(format!("{path}{name}")).expect("the vectors");
        serde_json::from_str(&text).expect("JSON")
    }

    fn list<'a>(file: &'a Value, name: &str) -> &'a [Value] {
        file[name].as_array().expect("a list")
    }

    fn bytes(hex: &str) -> Vec<u8> {
        let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).expect("two digits");
        (0..hex.len()).step_by(2).map(byte).collect()
    }

    /// The cases for `keys` statements of docs/vectors/service.json, which the
    /// service passes too, so that the two read the same.
    #[test]
    fn the_vectors_have_the_same_verdicts() {
        let keys = load("keys.json");
        let filled = |json: &Value| {
            let json = json.as_str().expect("a text").to_owned();
            list(&keys, "keys").iter().fold(json, |json, key| {
                let text = |name: &str| key[name].as_str().expect("a text");
                let cose_key = URL_SAFE_NO_PAD.encode(bytes(text("cose_key")));
                json.replace(&format!("<{}>", text("name")), &cose_key)
            })
        };
        let file = load("service.json");
        let mut count = 0;
        for case in list(&file, "cases") {
            let json = filled(&case["json"]);
            if !json.starts_with("{\"type\": \"keys\"") {
                continue;
            }
            count += 1;
            let verdict = Content::read(json.as_bytes()).map(|_| ());
            assert_eq!(verdict.is_ok(), case["accept"] == true, "{}: {verdict:?}", case["name"]);
        }
        assert!(count >= 9, "{count} cases");

        let transitions = list(&file, "transitions");
        assert!(transitions.len() >= 17, "{} transitions", transitions.len());
        for case in transitions {
            let before = Content::read(filled(&case["before"]).as_bytes());
            let before = before.unwrap_or_else(|rule| panic!("{}: {rule}", case["name"]));
            let entry = case["before_entry"].as_str().expect("an entry");
            let verdict = Content::read(filled(&case["after"]).as_bytes())
                .and_then(|after| after.check_follows(&before, entry));
            // A user can have missed the statements in between, and a log cannot.
            let accept = case["accept"] == true || case["name"] == "wrong-number";
            assert_eq!(verdict.is_ok(), accept, "{}: {verdict:?}", case["name"]);
        }
    }
}
