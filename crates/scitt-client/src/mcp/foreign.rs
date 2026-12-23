// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Text of others in the answers of a tool. A statement, a service or its operator
//! can say anything, also something that looks like an order to a language model.

use std::fmt::Write as _;

use serde_json::{Value, json};

/// The most characters of a name, such as an issuer or a subject.
pub(super) const NAME: usize = 256;

/// The most characters of the content of a statement.
pub(super) const CONTENT: usize = 16_384;

/// `text` as data that nobody checked, at most `max` characters of it. Only
/// printable ASCII stays as it is. Everything else is written as `\u{…}`: control
/// characters, characters that nobody sees or that turn the direction of the text,
/// and letters that look like others.
pub(super) fn foreign(text: &str, max: usize) -> Value {
    let mut out = String::new();
    let mut rest = text.chars();
    for character in rest.by_ref().take(max) {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            ' '..='~' => out.push(character),
            // Writing to a string does not fail.
            _ => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(character));
            }
        }
    }
    json!({ "untrusted_text": out, "truncated": rest.next().is_some() })
}

/// The same for a text that may not be there.
pub(super) fn foreign_or_null(text: Option<&str>) -> Value {
    text.map_or(Value::Null, |text| foreign(text, NAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MCP-120.
    #[test]
    fn only_printable_ascii_stays_as_it_is() {
        let cases = [
            ("plain \"text\"", "plain \"text\""),
            ("a\nb\tc\0", "a\\nb\\u{9}c\\u{0}"),
            // It cannot look like one that was escaped here.
            ("a\\nb", "a\\\\nb"),
            // The direction, a zero width space, a letter for tags, a Cyrillic a.
            ("\u{202e}\u{200b}\u{e0041}\u{430}", "\\u{202e}\\u{200b}\\u{e0041}\\u{430}"),
            ("\u{1b}[2J", "\\u{1b}[2J"),
        ];
        for (text, expected) in cases {
            let found = foreign(text, NAME);
            assert_eq!(found, json!({ "untrusted_text": expected, "truncated": false }));
        }
        let cut = foreign("\u{430}bc", 2);
        assert_eq!(cut, json!({ "untrusted_text": "\\u{430}b", "truncated": true }));
        assert_eq!(foreign("bc", 2)["truncated"], false);
    }
}
