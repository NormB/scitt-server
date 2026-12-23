// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Steps through DER whose form somebody else checks: `webpki` for
//! certificates, a second encoding for keys.

pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;
pub(crate) const SEQUENCE: u8 = 0x30;

/// The tag and the content of the first item in `der`, and what follows it.
/// Its length is below 65,536.
pub(crate) fn first(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, len, rest) = match der {
        [tag, len @ 0..=0x7f, rest @ ..] | [tag, 0x81, len, rest @ ..] => {
            (*tag, usize::from(*len), rest)
        }
        [tag, 0x82, high, low, rest @ ..] => {
            (*tag, usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// The content of the first item in `der`, which has this tag, and what
/// follows it.
pub(crate) fn item(tag: u8, der: &[u8]) -> Option<(&[u8], &[u8])> {
    first(der).filter(|(found, ..)| *found == tag).map(|(_, content, rest)| (content, rest))
}

/// The content of `der`, if it is one item with this tag.
pub(crate) fn whole(tag: u8, der: &[u8]) -> Option<&[u8]> {
    item(tag, der).and_then(|(content, rest)| rest.is_empty().then_some(content))
}

/// The items in `der`, each with its tag, up to the first that is none.
pub(crate) fn items(mut der: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, content, rest) = first(der)?;
        der = rest;
        Some((tag, content))
    })
}
