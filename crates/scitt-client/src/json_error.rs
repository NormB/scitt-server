// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Faults in a JSON text.

use serde_json::Error;
use serde_json::error::Category;

/// The kind of the fault, with its line and column if they are known.
pub(crate) fn problem(error: &Error) -> String {
    let text = error.to_string();
    if error.classify() != Category::Data {
        return text;
    }
    let what = if let Some((name, _)) =
        text.strip_prefix("missing field `").and_then(|rest| rest.split_once('`'))
    {
        format!("the member `{name}` is missing")
    } else if text.starts_with("unknown field") {
        "a member has a name that is not known here".to_owned()
    } else if text.starts_with("duplicate field") {
        "a member is there twice".to_owned()
    } else {
        "a value has the wrong type or form".to_owned()
    };
    match (error.line(), error.column()) {
        (0, _) => what,
        (line, column) => format!("{what} at line {line} column {column}"),
    }
}
