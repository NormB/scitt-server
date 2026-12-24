// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The arguments of a command.

use clap::Parser;
use clap::error::{ContextKind, ContextValue, Error, ErrorKind};

const PEM: &[u8] = b"-----BEGIN ";

/// Reads them, or ends the process as `Parser::parse` does. A message names the option
/// and the rule.
pub(crate) fn read<T: Parser>() -> T {
    let is_pem = |text: &[u8]| text.windows(PEM.len()).any(|part| part == PEM);
    if std::env::args_os().any(|argument| is_pem(argument.as_encoded_bytes())) {
        let text = "an argument is not the name of a file";
        T::command().error(ErrorKind::ValueValidation, text).exit();
    }
    T::try_parse().unwrap_or_else(|error| short(error).exit())
}

fn short(mut error: Error) -> Error {
    let (context, is_name): (_, fn(&str) -> bool) = match error.kind() {
        ErrorKind::UnknownArgument => {
            (ContextKind::InvalidArg, |text| text.starts_with("--") || text.len() == 2)
        }
        ErrorKind::InvalidSubcommand => (ContextKind::InvalidSubcommand, |_| false),
        // An empty one says that there is none.
        _ => (ContextKind::InvalidValue, str::is_empty),
    };
    if matches!(error.get(context), Some(ContextValue::String(text)) if !is_name(text)) {
        error.insert(context, ContextValue::String("...".to_owned()));
        error.remove(ContextKind::Suggested);
    }
    error
}
