// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The signed policy of a log, as far as it is about witnesses. CLI-113 of the
//! specification.

use std::path::Path;

use scitt::statement::Statement;
use scitt_client::MAX_KEYS_STATEMENT_LEN;
use serde::Deserialize;

use crate::files;
use crate::keys::Newness;
use crate::report::{Exit, Failure, hex};

const PERHAPS_OLD: &str = "It is not known whether this is the newest policy of the log. An old one \
    can name witnesses that the operator has taken out since. --known-policy compares it with one \
    that you have.";

const SAME: &str = "This is the policy that you have already. It is not known whether it is the \
    newest one of the log.";

/// What the user has to know about the age of a policy.
pub(crate) const fn warning(newness: Newness) -> Option<&'static str> {
    match newness {
        Newness::Unknown => Some(PERHAPS_OLD),
        Newness::Same => Some(SAME),
        Newness::Newer(_) => None,
    }
}

/// The members that matter here. A policy has others.
#[derive(Deserialize)]
struct Text {
    r#type: String,
    number: u64,
    previous: Option<String>,
    name: String,
    origin: String,
    witnesses: String,
}

/// A `policy` statement that is read. **Who signed it is not checked.**
pub(crate) struct PolicyStatement {
    bytes: Vec<u8>,
    statement: Statement,
    text: Text,
}

impl PolicyStatement {
    /// Reads a statement. The error says which rule it breaks.
    pub(crate) fn read(bytes: Vec<u8>) -> Result<Self, String> {
        let statement = Statement::read_within(&bytes, MAX_KEYS_STATEMENT_LEN)
            .map_err(|error| error.to_string())?;
        // The text of this error can have parts of the input in it.
        let text: Text = serde_json::from_slice(statement.cose().payload().unwrap_or_default())
            .map_err(|error| format!("JSON: {}", error.to_string().escape_debug()))?;
        if text.r#type != "policy" {
            return Err("it is not a policy".to_owned());
        }
        if text.number == 0 || (text.number == 1) != text.previous.is_none() {
            return Err("only the policy with number 1 has none before it".to_owned());
        }
        if statement.issuer() != text.name || statement.subject() != text.origin {
            return Err("its issuer and subject are not the log that it names".to_owned());
        }
        Ok(Self { bytes, statement, text })
    }

    pub(crate) fn from_file(path: &Path) -> Result<Self, Failure> {
        let bytes = files::read(path, MAX_KEYS_STATEMENT_LEN)?;
        Self::read(bytes).map_err(|rule| {
            let message = format!("{} is not a signed policy: {rule}", path.display());
            Failure::new(Exit::Input, "policy", message)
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
        self.text.number
    }

    pub(crate) fn origin(&self) -> &str {
        &self.text.origin
    }

    /// Its lines about witnesses, groups and the quorum. A `log` line would make
    /// the user trust another log, so no line of another kind is taken.
    pub(crate) fn witness_lines(&self) -> Result<String, &'static str> {
        let mut out = String::with_capacity(self.text.witnesses.len() + 1);
        for line in self.text.witnesses.split('\n') {
            match line.split([' ', '\t']).find(|word| !word.is_empty()) {
                None => {}
                Some(word) if word.starts_with('#') => {}
                Some("witness" | "group" | "quorum") => {
                    out.push_str(line);
                    out.push('\n');
                }
                Some(_) => {
                    return Err("its text about witnesses has a line that is not about them");
                }
            }
        }
        Ok(out)
    }

    /// Refuses this policy if `known`, which the user has already, shows that it
    /// is an old one, or if not both can be true.
    pub(crate) fn compare(&self, known: Option<&Self>) -> Result<Newness, Failure> {
        let Some(known) = known else { return Ok(Newness::Unknown) };
        let (new, old) = (&self.text, &known.text);
        if (&new.name, &new.origin) != (&old.name, &old.origin) {
            let message = format!(
                "the policy is of the log {:?} ({:?}), and the one that you have is of {:?} ({:?})",
                new.name, new.origin, old.name, old.origin
            );
            return Err(Failure::new(Exit::Check, "other-log", message));
        }
        let (number, known_number) = (new.number, old.number);
        if number < known_number {
            let message = format!(
                "the policy has number {number}, and you have number {known_number}. An old one \
                 can name witnesses that were taken out since, so it is refused"
            );
            return Err(Failure::new(Exit::Check, "old-policy", message));
        }
        if self.bytes == known.bytes {
            return Ok(Newness::Same);
        }
        // The policies in between, if there are any, are not here.
        let entry = || hex(&known.statement.cose().entry());
        if number - known_number > 1
            || (number > known_number && new.previous.as_deref() == Some(entry().as_str()))
        {
            return Ok(Newness::Newer(known_number));
        }
        let message = format!(
            "the policy with number {number} and the one that you have, with number \
             {known_number}, contradict each other. Keep yours, and ask the operator"
        );
        Err(Failure::new(Exit::Check, "policy-contradiction", message))
    }
}
