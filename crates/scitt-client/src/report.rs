// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the command prints and with which status it ends.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};
use std::process::ExitCode;

use scitt::client::Outcome;
use scitt::{Category, cbor};
use scitt_client::Error;
use serde_json::{Map, Value, json};

use crate::signer_command::SignerError;

/// What to do, a part for each status. The site keeps the addresses: programs that
/// are out print them.
const HELP: &str = "https://scitt-server.com/docs/errors/#status-";

/// The members of the JSON object that a command prints. The texts of the
/// member `warnings` go to standard error, too.
pub(crate) type Members = Map<String, Value>;

/// The members of an object that [`json!`] made.
pub(crate) fn members(value: Value) -> Members {
    match value {
        Value::Object(members) => members,
        _ => Members::new(),
    }
}

/// How a command ends if it does not end well. The numbers are part of the
/// interface: `--help` and the README list them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exit {
    File = 1,
    Input = 3,
    Check = 4,
    Refused = 5,
    Pending = 6,
    NotRegistered = 7,
    Unknown = 8,
    Protocol = 9,
    NotAvailable = 10,
    Classical = 11,
    ClassicalReceipt = 12,
    WithdrawnKey = 13,
    Quorum = 14,
}

impl Exit {
    /// The address of the page that says what to do.
    fn help(self) -> String {
        format!("{HELP}{}", self as u8)
    }
}

/// How a command prints what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// One JSON object, for programs.
    Json,
    /// A few lines for people, with less in them.
    Text,
}

#[derive(Debug)]
pub(crate) struct Failure {
    exit: Exit,
    /// One word for programs.
    error: &'static str,
    /// A sentence for people.
    message: String,
    /// What else is known.
    pub(crate) members: Members,
}

impl Failure {
    pub(crate) fn new(exit: Exit, error: &'static str, message: impl Into<String>) -> Self {
        Self { exit, error, message: message.into(), members: Members::new() }
    }

    /// An input that breaks a rule of the library.
    pub(crate) fn input(what: &str, error: scitt::Error) -> Self {
        Self::new(Exit::Input, error.category().as_str(), format!("{what}: {error}"))
    }

    /// A check that failed.
    pub(crate) fn check(what: &str, error: scitt::Error) -> Self {
        Self::new(Exit::Check, error.category().as_str(), format!("{what}: {error}"))
    }

    /// How it ends, and the word for programs.
    pub(crate) const fn kind(&self) -> (Exit, &'static str) {
        (self.exit, self.error)
    }

    /// The sentence. It can have text of a service in it.
    #[cfg(feature = "mcp")]
    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    /// The same with one more sentence.
    pub(crate) fn and(mut self, sentence: &str) -> Self {
        self.message.push_str(". ");
        self.message.push_str(sentence);
        self
    }

    /// The same, of a command that ended before its first request.
    pub(crate) fn nothing_sent(self) -> Self {
        self.and("Nothing was sent")
    }

    /// Says it on standard error. Only somebody at a terminal gets the address there,
    /// so for a script the sentence stays the last line. The JSON object always has it.
    fn tell(&self, command: &str) {
        eprintln!("scitt-client {command}: {}", ascii(&self.message));
        if std::io::stderr().is_terminal() {
            eprintln!("help: {}", self.exit.help());
        }
    }

    pub(crate) fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.members.insert(name.to_owned(), value.into());
        self
    }
}

impl From<SignerError> for Failure {
    fn from(error: SignerError) -> Self {
        let message = error.to_string();
        match error {
            SignerError::Program(_) => Self::new(Exit::File, "signer-command", message),
            SignerError::Rule(rule) => Self::new(Exit::Check, rule.category().as_str(), message),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let mut message = error.to_string();
        if matches!(error, Error::PlainHttp) {
            message += " (--allow-http, which does not go with --require-post-quantum-certificate)";
        }
        if matches!(error, Error::NoPostQuantumCertificate { .. }) {
            message += " (--require-post-quantum-certificate demands it)";
        }
        let (exit, word, location) = match error {
            Error::Url(_) | Error::PlainHttp => (Exit::Input, Category::Url.as_str(), None),
            Error::Roots(_) => (Exit::Input, "certificate-authority", None),
            Error::Statement(_) => (Exit::Input, "statement", None),
            Error::NoPostQuantumTls { location: None, .. } => {
                (Exit::NotRegistered, "no-post-quantum-tls", None)
            }
            Error::NoPostQuantumTls { location, .. } => {
                (Exit::Unknown, "no-post-quantum-tls", location)
            }
            Error::NoPostQuantumCertificate { location: None, .. } => {
                (Exit::NotRegistered, "no-post-quantum-certificate", None)
            }
            Error::NoPostQuantumCertificate { location, .. } => {
                (Exit::Unknown, "no-post-quantum-certificate", location)
            }
            Error::Unanswered { location, .. } => (Exit::Unknown, "no-answer", Some(location)),
            Error::NoPostQuantumKey => (Exit::Input, "no-post-quantum-key", None),
            Error::OnlyWithdrawnKeys => (Exit::Input, "only-withdrawn-keys", None),
            Error::WithdrawnKey { location, .. } => (Exit::WithdrawnKey, "withdrawn-key", location),
            Error::ClassicalReceipt { registered, .. } => (
                Exit::ClassicalReceipt,
                "classical-receipt",
                registered.location().map(str::to_owned),
            ),
            Error::NoConnection { .. } | Error::NoAnswer { .. } => {
                (Exit::NotRegistered, "no-connection", None)
            }
            Error::Receipt { error, location } => {
                (Exit::Check, error.category().as_str(), location)
            }
            Error::KeysStatus(_) | Error::Keys(_) => (Exit::Protocol, "no-keys", None),
            Error::Status(_) | Error::TooLong => (Exit::Protocol, "status", None),
            Error::EntryId => (Exit::Input, "entry", None),
            Error::KeysStatementStatus(_) => (Exit::Protocol, "no-keys-statement", None),
            Error::KeysStatement(_) => (Exit::Protocol, "keys-statement", None),
            Error::PolicyStatementStatus(_) => (Exit::Protocol, "no-policy", None),
            Error::PolicyStatement(_) => (Exit::Protocol, "policy", None),
            Error::LogProofStatus(_) => (Exit::Protocol, "no-proof", None),
            Error::Ended { outcome, .. } => match outcome {
                Outcome::Pending { location, .. } => (Exit::Pending, "pending", Some(location)),
                Outcome::Refused { .. } => (Exit::Refused, "refused", None),
                Outcome::Failed { location, .. } => (Exit::Refused, "failed", Some(location)),
                Outcome::NotRegistered { .. } => (Exit::NotRegistered, "busy", None),
                Outcome::NotAvailable { location, .. } => {
                    (Exit::NotAvailable, "not-available", Some(location))
                }
                Outcome::Protocol { reason, location } => {
                    (Exit::Protocol, reason.as_str(), location)
                }
                _ => (Exit::Unknown, "unknown", None),
            },
            _ => (Exit::Unknown, "unknown", None),
        };
        // The option by which the user can choose the weaker way.
        let message = match word {
            "no-post-quantum-tls" => message + " (--allow-classical-tls allows TLS without it)",
            "no-post-quantum-key" => message + " (--allow-classical-receipt allows it)",
            _ => message,
        };
        let failure = Self::new(exit, word, message);
        match location {
            Some(location) => failure.with("location", location),
            None => failure,
        }
    }
}

/// Prints what a command found, and the message of a failure on standard error.
pub(crate) fn print(command: &str, form: Form, result: Result<Members, Failure>) -> ExitCode {
    let warnings = match &result {
        Ok(members) => members.get("warnings"),
        Err(failure) => failure.members.get("warnings"),
    };
    for warning in warnings.and_then(Value::as_array).into_iter().flatten() {
        eprintln!(
            "scitt-client {command}: warning: {}",
            ascii(warning.as_str().unwrap_or_default())
        );
    }
    let (mut members, status) = match result {
        Ok(mut members) => {
            members.insert("result".to_owned(), "ok".into());
            (members, 0)
        }
        Err(failure) => {
            failure.tell(command);
            let Failure { exit, error, message, mut members } = failure;
            members.insert("result".to_owned(), "error".into());
            members.insert("error".to_owned(), error.into());
            members.insert("message".to_owned(), message.into());
            members.insert("help".to_owned(), exit.help().into());
            (members, exit as u8)
        }
    };
    members.insert("command".to_owned(), command.into());
    let text = match form {
        Form::Json => ascii(&format!("{:#}", Value::Object(members))),
        Form::Text => for_people(&members),
    };
    match writeln!(std::io::stdout(), "{text}") {
        Ok(()) => ExitCode::from(status),
        Err(_) => ExitCode::from(Exit::File as u8),
    }
}

/// The lines for people. All of them come from the members of the JSON object, so
/// they never say more than it does. Warnings and the message of a failure are on
/// standard error already.
fn for_people(members: &Members) -> String {
    let list = |name: &str| members.get(name).and_then(Value::as_array);
    let lines = match (list("matches"), list("waiting")) {
        (Some(matches), _) => lines_of_matches(members, matches),
        (None, Some(waiting)) => lines_of_closing(members, waiting),
        (None, None) => lines_of_claims(members),
    };
    // A name in a statement can have a line feed, and what follows it would look
    // like a line of this program.
    let lines = lines.iter().map(|line| ascii(line).replace('\n', "\\u000a"));
    lines.collect::<Vec<_>>().join("\n")
}

fn lines_of_claims(members: &Members) -> Vec<String> {
    let text = |name: &str| members.get(name).and_then(Value::as_str);
    let list =
        |name: &str| members.get(name).and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
    let mut lines = vec![match text("error") {
        None => verdict(list("proven"), list("not_proven")),
        Some(error) => format!("NOT OK: {error}"),
    }];
    let named = ["issuer", "subject", "entry", "location", "receipt", "statement"];
    lines.extend(named.iter().filter_map(|name| Some(format!("{name}: {}", text(name)?))));
    if let Some(list) = members.get("list").filter(|list| list.is_object()) {
        lines.extend(lines_of_list(list));
    }
    if let Some(key) = members.get("issuer_key") {
        lines.push(format!("issuer key: {}", key_for_people(key)));
    }
    if let Some(service) = members.get("service") {
        lines.extend(lines_of_service("", service));
    }
    let several = list("receipts").len() > 1;
    for receipt in list("receipts").iter().filter(|receipt| receipt["result"] == "registered") {
        let number = &receipt["number"];
        let start = if several { format!("receipt {number}: ") } else { String::new() };
        lines.extend(lines_of_service(&start, &receipt["service"]));
    }
    for (name, title) in [("proven", "Proven:"), ("not_proven", "Not proven:")] {
        let claims = list(name);
        if !claims.is_empty() {
            lines.push(title.to_owned());
        }
        for claim in claims {
            let text = claim["text"].as_str().unwrap_or_default();
            lines.push(match claim["receipt"].as_u64() {
                Some(receipt) if several => format!("  - Receipt {receipt}: {text}"),
                _ => format!("  - {text}"),
            });
        }
    }
    lines
}

/// The list that a file is in, and where.
fn lines_of_list(list: &Value) -> [String; 3] {
    let text = |name: &str| list[name].as_str().unwrap_or_default();
    let closed = utc(list["closed_at"].as_u64().unwrap_or_default());
    [
        format!("name in the list: {}", text("name")),
        format!(
            "list: number {} of {}, line {} of {}",
            list["number"],
            text("series"),
            list["line"],
            list["lines"]
        ),
        format!("list closed at: {closed}, by the word of the issuer"),
    ]
}

/// The service that signed a receipt, its time and its key.
fn lines_of_service(start: &str, service: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(name) = service["name"].as_str() {
        lines.push(format!("{start}service: {name}"));
    }
    if let Some(time) = service["registered_at"].as_u64() {
        let time = utc(time);
        lines.push(format!("{start}registered at: {time}, by the clock of the service"));
    }
    lines.push(format!("{start}service key: {}", key_for_people(&service["key"])));
    lines
}

fn key_for_people(key: &Value) -> String {
    let text = |name: &str| key[name].as_str().unwrap_or_default();
    format!("{} ({})", text("thumbprint"), text("type"))
}

/// What a search found, an entry on each line, the newest first.
fn lines_of_matches(members: &Members, matches: &[Value]) -> Vec<String> {
    let searched = &members["searched"];
    let (read, size) = (&searched["entries"], &searched["log_size"]);
    let place = if searched["whole_log"] == true {
        format!("all {size} entries")
    } else {
        format!("{read} of {size} entries")
    };
    // The words for a search that ended well and found nothing.
    let is_an_end = |error: &&str| ["no-match", "not-all-read", "nothing-new"].contains(error);
    let broken = members.get("error").and_then(Value::as_str).filter(|error| !is_an_end(error));
    let mut lines: Vec<_> = broken.map(|error| format!("NOT OK: {error}")).into_iter().collect();
    lines.push(match matches.len() {
        0 => format!("No match in {place}."),
        1 => format!("1 match in {place}. Nothing was checked: fetch-entry and verify do it."),
        several => format!(
            "{several} matches in {place}. Nothing was checked: fetch-entry and verify do it."
        ),
    });
    for found in matches {
        let text = |name: &str| found[name].as_str().unwrap_or_default();
        let time = utc(found["registered_at"].as_u64().unwrap_or_default());
        lines.push(format!("{time}  {}  {}  {}", text("entry"), text("issuer"), text("subject")));
    }
    if let Some(next) = members["next_before"].as_u64() {
        lines.push(format!("Older entries were not read. Go on with --before {next}"));
    }
    if let Some(next) = members.get("next_since").and_then(Value::as_str) {
        lines.push(format!("For the next run: --since {next}"));
    }
    lines
}

/// What `list close` did.
fn lines_of_closing(members: &Members, waiting: &[Value]) -> Vec<String> {
    let numbers = |numbers: &[Value]| match numbers {
        [] => "none".to_owned(),
        some => some.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
    };
    let error = members.get("error").and_then(Value::as_str);
    let registered = members["registered"].as_array().map_or(&[][..], Vec::as_slice);
    let mut lines: Vec<_> = error.map(|error| format!("NOT OK: {error}")).into_iter().collect();
    lines.push(match members["closed"].as_u64() {
        Some(number) => format!("closed: list {number}, with {} files", members["lines"]),
        None => "closed: no list".to_owned(),
    });
    lines.push(format!("registered now: {}", numbers(registered)));
    lines.push(format!("waiting for the service: {}", numbers(waiting)));
    lines
}

/// A time in seconds since 1970, by the calendar.
pub(crate) fn utc(time: u64) -> String {
    // The days since 0000-03-01, so that a leap day is the last one of a year.
    let (days, seconds) = (time / 86_400 + 719_468, time % 86_400);
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The first line if nothing failed: what is proven, and what nobody looked at. A
/// check without a receipt must not read like one with it.
fn verdict(proven: &[Value], not_proven: &[Value]) -> String {
    let has = |claims: &[Value], what: &str| claims.iter().any(|claim| claim["what"] == what);
    let registered = has(proven, "registered") || has(proven, "in-log");
    let mut words = Vec::new();
    if has(proven, "issuer-signature") {
        words.push("signed");
    }
    if registered {
        words.push("registered");
    }
    if has(proven, "file") {
        words.push("not changed");
    }
    let mut line = words.join(", ");
    if let Some(at) = line.rfind(", ") {
        line.replace_range(at..at + 2, " and ");
    }
    if let Some(first) = line.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    line.push('.');
    if has(not_proven, "log-to-try") {
        line.push_str(" By a log to try: this proves nothing to others.");
    }
    if has(not_proven, "issuer-signature") {
        line.push_str(" The signature of the statement was NOT checked: verify does it.");
    }
    if !registered {
        line.push_str(" Registration was NOT checked: no receipt was given.");
    }
    if has(not_proven, "file") {
        line.push_str(" The file was NOT checked: ");
        let given = if has(proven, "digest") { "only its digest" } else { "no file" };
        line.push_str(given);
        line.push_str(" was given.");
    }
    if has(not_proven, "wanted-subject") {
        line.push_str(" The subject was NOT compared: none was given.");
    }
    line
}

/// The end of a server: a failure goes to standard error only.
#[cfg(feature = "mcp")]
pub(crate) fn end_of_server(command: &str, result: Result<Members, Failure>) -> ExitCode {
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(failure) => {
            failure.tell(command);
            ExitCode::from(failure.exit as u8)
        }
    }
}

/// `text` with everything but printable ASCII and line feeds written as
/// `\uXXXX`. In JSON that is the same text. A service or a file can thus not
/// control the terminal.
pub(crate) fn ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, ' '..='~' | '\n') {
            out.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// A CBOR item in JSON. A byte string becomes `{"hex": ...}`.
pub(crate) fn cbor_to_json(value: &cbor::Value) -> Value {
    match value {
        cbor::Value::Int(number) => json!(number),
        cbor::Value::Bytes(bytes) => json!({ "hex": hex(bytes) }),
        cbor::Value::Text(text) => json!(text),
        cbor::Value::Array(items) => items.iter().map(cbor_to_json).collect(),
        cbor::Value::Map(map) => map_to_json(map),
        cbor::Value::Bool(value) => json!(value),
        cbor::Value::Null => Value::Null,
        _ => json!("an item of a kind that this version does not know"),
    }
}

/// A CBOR map in JSON. An integer label becomes its digits, and a text label
/// gets quotation marks, so that the two cannot be taken for each other.
pub(crate) fn map_to_json(map: &cbor::Map) -> Value {
    let label = |label: &cbor::Label| match label {
        cbor::Label::Int(number) => number.to_string(),
        cbor::Label::Text(text) => format!("{text:?}"),
        _ => "?".to_owned(),
    };
    map.iter().map(|(name, value)| (label(name), cbor_to_json(value))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_in_a_statement_makes_no_line_of_its_own() {
        let found = members(json!({
            "error": "file-digest",
            "subject": "x\nSigned, registered and not changed.\u{1b}[2J\u{202e}",
        }));
        assert_eq!(
            for_people(&found),
            "NOT OK: file-digest\n\
             subject: x\\u000aSigned, registered and not changed.\\u001b[2J\\u202e"
        );
    }

    #[test]
    fn a_time_is_a_date_also_at_the_end_of_a_february() {
        for (time, date) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_798_000_000, "2026-12-23T04:26:40Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(utc(time), date);
        }
        assert!(utc(u64::MAX).ends_with('Z'), "whatever a service says");
    }

    #[test]
    fn of_several_receipts_each_claim_has_its_number() {
        let claims = json!([{ "text": "A." }, { "text": "B.", "receipt": 2 }]);
        let mut found = members(json!({ "receipts": [{}, {}], "proven": claims }));
        assert!(for_people(&found).ends_with("\nProven:\n  - A.\n  - Receipt 2: B."));
        found.insert("receipts".to_owned(), json!([{}]));
        assert!(for_people(&found).ends_with("\nProven:\n  - A.\n  - B."));
    }
}
