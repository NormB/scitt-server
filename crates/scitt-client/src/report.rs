// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the command prints and with which status it ends.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::ExitCode;

use scitt::client::Outcome;
use scitt::{Category, cbor};
use scitt_client::Error;
use serde_json::{Map, Value, json};

use crate::signer_command::SignerError;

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
    #[cfg(feature = "mcp")]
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

/// Prints one JSON object, and the message of a failure on standard error.
pub(crate) fn print(command: &str, result: Result<Members, Failure>) -> ExitCode {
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
        Err(Failure { exit, error, message, mut members }) => {
            eprintln!("scitt-client {command}: {}", ascii(&message));
            members.insert("result".to_owned(), "error".into());
            members.insert("error".to_owned(), error.into());
            members.insert("message".to_owned(), message.into());
            (members, exit as u8)
        }
    };
    members.insert("command".to_owned(), command.into());
    let text = ascii(&format!("{:#}", Value::Object(members)));
    match writeln!(std::io::stdout(), "{text}") {
        Ok(()) => ExitCode::from(status),
        Err(_) => ExitCode::from(Exit::File as u8),
    }
}

/// The end of a server: a failure goes to standard error only.
#[cfg(feature = "mcp")]
pub(crate) fn end_of_server(command: &str, result: Result<Members, Failure>) -> ExitCode {
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("scitt-client {command}: {}", ascii(&failure.message));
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
