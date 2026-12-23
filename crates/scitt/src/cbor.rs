// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The one strict form of CBOR that this crate reads and writes.
//!
//! Integers from -2^63 to 2^63 - 1, byte strings, text strings, arrays, maps
//! with integers or text as keys, `true`, `false` and `null`. Every length is
//! definite and every number in its shortest form. Floats, `undefined` and
//! tags inside a message are refused, and so are repeated keys and items
//! nested deeper than 16 levels.
//!
//! The types here show headers and claims that this crate does not interpret
//! itself. The order of the keys of a map is kept as it was read.

use crate::{Category, Error};

/// The deepest level at which an item is read. The outer item is at level 1.
const MAX_LEVEL: usize = 16;

/// The nesting at which the parser gives up. It counts levels in its own way,
/// so it gets more than enough, and `convert` has the exact limit.
const PARSER_LEVELS: usize = 32;

/// The header with the CWT claims, and the claim `iat` in it.
pub(crate) const CWT_CLAIMS: i64 = 15;
pub(crate) const IAT: i64 = 6;

/// The tag of a time in seconds since 1970.
const EPOCH_TIME: u64 = 1;

/// The key of a map: a header label or a claim name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Label {
    /// An integer, as registered labels are.
    Int(i64),
    /// A text.
    Text(String),
}

impl Label {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(number) => write_int(out, *number),
            Self::Text(text) => write_text(out, text),
        }
    }
}

/// A CBOR data item.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// An integer.
    Int(i64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// An array.
    Array(Vec<Value>),
    /// A map.
    Map(Map),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
}

/// A CBOR map with unique keys.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Map(Vec<(Label, Value)>);

impl Map {
    pub(crate) const fn empty() -> Self {
        Self(Vec::new())
    }

    /// The value under the integer `label`.
    #[must_use]
    pub fn get(&self, label: i64) -> Option<&Value> {
        self.iter().find_map(|(key, value)| (*key == Label::Int(label)).then_some(value))
    }

    /// The value under the text `label`.
    #[must_use]
    pub fn get_text(&self, label: &str) -> Option<&Value> {
        self.iter().find_map(|(key, value)| match key {
            Label::Text(text) if text == label => Some(value),
            _ => None,
        })
    }

    /// The keys and values, in the order in which they were read.
    pub fn iter(&self) -> impl Iterator<Item = (&Label, &Value)> {
        self.0.iter().map(|(key, value)| (key, value))
    }

    /// The number of keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if there is no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A map to be written, its keys in the bytewise order of their encodings
    /// ([RFC 8949 section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1)).
    /// The labels are different ones.
    pub(crate) fn sorted(pairs: Vec<(i64, Value)>) -> Self {
        let mut map =
            Self(pairs.into_iter().map(|(label, value)| (Label::Int(label), value)).collect());
        map.sort();
        map
    }

    /// This map with `value` under `label`, to be written.
    pub(crate) fn with(mut self, label: i64, value: Value) -> Self {
        let label = Label::Int(label);
        self.0.retain(|(key, _)| *key != label);
        self.0.push((label, value));
        self.sort();
        self
    }

    fn sort(&mut self) {
        self.0.sort_by_cached_key(|(label, _)| {
            let mut encoding = Vec::new();
            label.write(&mut encoding);
            encoding
        });
    }

    /// This header as [`read_header`] got it, with the tag around `iat`.
    fn encode_with_tagged_time(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_head(&mut out, 5, self.len() as u64);
        for (label, value) in self.iter() {
            label.write(&mut out);
            match value {
                Value::Map(claims) if *label == Label::Int(CWT_CLAIMS) => {
                    write_head(&mut out, 5, claims.len() as u64);
                    for (claim, value) in claims.iter() {
                        claim.write(&mut out);
                        if *claim == Label::Int(IAT) {
                            write_head(&mut out, 6, EPOCH_TIME);
                        }
                        value.write(&mut out);
                    }
                }
                _ => value.write(&mut out),
            }
        }
        out
    }

    /// Refuses a key that is there twice.
    fn check_unique(&self) -> Result<(), Error> {
        if repeats(self.0.iter()) {
            return Err(encoding("a map has the same key twice"));
        }
        Ok(())
    }

    /// True if a label is in both maps.
    pub(crate) fn shares_label_with(&self, other: &Self) -> bool {
        repeats(self.0.iter().chain(&other.0))
    }
}

/// True if two of the pairs have the same label.
fn repeats<'a>(pairs: impl Iterator<Item = &'a (Label, Value)>) -> bool {
    let mut labels: Vec<&Label> = pairs.map(|(label, _)| label).collect();
    labels.sort_unstable();
    labels.windows(2).any(|pair| pair[0] == pair[1])
}

const fn encoding(rule: &'static str) -> Error {
    Error::new(Category::Encoding, rule)
}

/// Reads `bytes` as one item without a tag around it.
pub(crate) fn read(bytes: &[u8]) -> Result<Value, Error> {
    let value = convert(parse(bytes)?, 1)?;
    check_form(bytes, &value.encode())?;
    Ok(value)
}

/// Reads `bytes` as one item with `tag` around it. The tag is not a level.
pub(crate) fn read_tagged(bytes: &[u8], tag: u64) -> Result<Value, Error> {
    let ciborium::Value::Tag(found, item) = parse(bytes)? else {
        return Err(encoding("the tag around the item is missing"));
    };
    if found != tag {
        return Err(encoding("the item has another tag"));
    }
    let value = convert(*item, 1)?;
    let mut form = Vec::with_capacity(bytes.len());
    write_head(&mut form, 6, tag);
    value.write(&mut form);
    check_form(bytes, &form)?;
    Ok(value)
}

/// Reads a protected header. If the claim `iat` in it is a time in CBOR's own
/// form, the tag 1 around an integer, the integer takes its place, and the
/// second part of the answer is true. Some issuers write that, though
/// [RFC 8392 section 2](https://www.rfc-editor.org/rfc/rfc8392.html#section-2)
/// says that the tag is left out.
pub(crate) fn read_header(bytes: &[u8]) -> Result<(Value, bool), Error> {
    let mut item = parse(bytes)?;
    let tagged = untag_time(&mut item).is_some();
    let value = convert(item, 1)?;
    let form = match &value {
        Value::Map(header) if tagged => header.encode_with_tagged_time(),
        _ => value.encode(),
    };
    check_form(bytes, &form)?;
    Ok((value, tagged))
}

/// Takes the tag from a tagged `iat` in `header`, if there is one.
fn untag_time(header: &mut ciborium::Value) -> Option<()> {
    let claims = member(header, CWT_CLAIMS)?;
    let time = member(claims, IAT)?;
    match time {
        ciborium::Value::Tag(EPOCH_TIME, seconds) if seconds.is_integer() => {
            *time = std::mem::replace(seconds, ciborium::Value::Null);
            Some(())
        }
        _ => None,
    }
}

fn member(map: &mut ciborium::Value, label: i64) -> Option<&mut ciborium::Value> {
    let label = ciborium::Value::from(label);
    map.as_map_mut()?.iter_mut().find(|(key, _)| *key == label).map(|(_, value)| value)
}

/// Compares the input with its one accepted encoding. Lengths and numbers
/// that are longer than needed, indefinite lengths, and the few items that
/// the parser takes for others (`undefined` for `null`) differ from it.
fn check_form(bytes: &[u8], form: &[u8]) -> Result<(), Error> {
    if bytes == form { Ok(()) } else { Err(encoding("the item is not in its shortest form")) }
}

fn parse(mut bytes: &[u8]) -> Result<ciborium::Value, Error> {
    let value = ciborium::de::from_reader_with_recursion_limit(&mut bytes, PARSER_LEVELS)
        .map_err(|_| encoding("the input is not CBOR"))?;
    if !bytes.is_empty() {
        return Err(encoding("there are bytes after the item"));
    }
    Ok(value)
}

/// The title (-1) and the detail (-2) of Concise Problem Details, RFC 9290:
/// `None` if `bytes` is not a map.
///
/// This is the one place that is not strict. A problem is only shown to
/// somebody, and it comes from services that write CBOR in their own ways.
pub(crate) fn read_problem(bytes: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let Ok(ciborium::Value::Map(members)) = parse(bytes) else {
        return None;
    };
    let text = |label: i64| {
        let (_, value) = members.iter().find(|(key, _)| *key == ciborium::Value::from(label))?;
        match value {
            ciborium::Value::Text(text) => Some(text.clone()),
            // A text with its language, and perhaps its direction.
            ciborium::Value::Tag(38, tagged) => match tagged.as_array()?.as_slice() {
                [_, ciborium::Value::Text(text), ..] => Some(text.clone()),
                _ => None,
            },
            _ => None,
        }
    };
    Some((text(-1), text(-2)))
}

/// `item`, at `level`, in this crate's type, if every item in it has one.
fn convert(item: ciborium::Value, level: usize) -> Result<Value, Error> {
    use ciborium::Value as Item;
    if level > MAX_LEVEL {
        return Err(encoding("items are nested too deep"));
    }
    Ok(match item {
        Item::Integer(number) => Value::Int(integer(number)?),
        Item::Bytes(bytes) => Value::Bytes(bytes),
        Item::Text(text) => Value::Text(text),
        Item::Bool(bool) => Value::Bool(bool),
        Item::Null => Value::Null,
        Item::Array(items) => Value::Array(
            items.into_iter().map(|item| convert(item, level + 1)).collect::<Result<_, _>>()?,
        ),
        Item::Map(pairs) => {
            let pair = |(key, value)| {
                let key = match key {
                    Item::Integer(number) => Label::Int(integer(number)?),
                    Item::Text(text) => Label::Text(text),
                    _ => return Err(encoding("a map key is not an integer or a text")),
                };
                Ok((key, convert(value, level + 1)?))
            };
            let map = Map(pairs.into_iter().map(pair).collect::<Result<_, _>>()?);
            map.check_unique()?;
            Value::Map(map)
        }
        _ => return Err(encoding("a float, a tag or a simple value is not allowed here")),
    })
}

fn integer(number: ciborium::value::Integer) -> Result<i64, Error> {
    number.try_into().map_err(|_| encoding("an integer is outside -2^63 to 2^63 - 1"))
}

impl Value {
    /// The item in the form this crate reads, map keys in the order they have.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(number) => write_int(out, *number),
            Self::Bytes(bytes) => write_bytes(out, bytes),
            Self::Text(text) => write_text(out, text),
            Self::Array(items) => {
                write_head(out, 4, items.len() as u64);
                for item in items {
                    item.write(out);
                }
            }
            Self::Map(map) => {
                write_head(out, 5, map.len() as u64);
                for (key, value) in map.iter() {
                    key.write(out);
                    value.write(out);
                }
            }
            Self::Bool(bool) => out.push(if *bool { 0xf5 } else { 0xf4 }),
            Self::Null => out.push(0xf6),
        }
    }
}

fn write_int(out: &mut Vec<u8>, number: i64) {
    if number < 0 {
        write_head(out, 1, (!number).unsigned_abs());
    } else {
        write_head(out, 0, number.unsigned_abs());
    }
}

pub(crate) fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_head(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn write_text(out: &mut Vec<u8>, text: &str) {
    write_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

/// The first byte and the argument of an item, in the shortest form.
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    let bytes = argument.to_be_bytes();
    match argument {
        0..=23 => out.push(major | bytes[7]),
        24..=0xff => out.extend_from_slice(&[major | 0x18, bytes[7]]),
        0x100..=0xffff => {
            out.push(major | 0x19);
            out.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 0x1a);
            out.extend_from_slice(&bytes[4..]);
        }
        _ => {
            out.push(major | 0x1b);
            out.extend_from_slice(&bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Items of RFC 8949 appendix A that are in the form read here.
    #[test]
    fn published_items_are_read_and_written() {
        let text = |text: &str| Value::Text(text.to_owned());
        for (bytes, value) in [
            (&b"\x00"[..], Value::Int(0)),
            (b"\x17", Value::Int(23)),
            (b"\x18\x18", Value::Int(24)),
            (b"\x19\x03\xe8", Value::Int(1000)),
            (b"\x1a\x00\x0f\x42\x40", Value::Int(1_000_000)),
            (b"\x1b\x00\x00\x00\xe8\xd4\xa5\x10\x00", Value::Int(1_000_000_000_000)),
            (b"\x20", Value::Int(-1)),
            (b"\x38\x63", Value::Int(-100)),
            (b"\x39\x03\xe7", Value::Int(-1000)),
            (b"\xf4", Value::Bool(false)),
            (b"\xf5", Value::Bool(true)),
            (b"\xf6", Value::Null),
            (b"\x40", Value::Bytes(vec![])),
            (b"\x44\x01\x02\x03\x04", Value::Bytes(vec![1, 2, 3, 4])),
            (b"\x64IETF", text("IETF")),
            (b"\x62\xc3\xbc", text("\u{fc}")),
            (b"\x83\x01\x02\x03", Value::Array([1, 2, 3].map(Value::Int).into())),
            (b"\xa1\x61a\x01", Value::Map(Map(vec![(Label::Text("a".to_owned()), Value::Int(1))]))),
        ] {
            assert_eq!(read(bytes).as_ref(), Ok(&value), "read {bytes:02x?}");
            assert_eq!(value.encode(), bytes, "write {value:?}");
        }
    }

    #[test]
    fn the_limits_of_integers() {
        let least = b"\x3b\x7f\xff\xff\xff\xff\xff\xff\xff";
        assert_eq!(read(least), Ok(Value::Int(i64::MIN)), "-2^63");
        assert_eq!(Value::Int(i64::MIN).encode(), least, "-2^63 is written");
        let most = b"\x1b\x7f\xff\xff\xff\xff\xff\xff\xff";
        assert_eq!(read(most), Ok(Value::Int(i64::MAX)), "2^63 - 1");
    }

    #[test]
    fn other_forms_are_refused() {
        for (what, bytes) in [
            ("nothing", &b""[..]),
            ("an end without a start", b"\xff"),
            ("two items", b"\x00\x00"),
            ("2^63", b"\x1b\x80\x00\x00\x00\x00\x00\x00\x00"),
            ("-2^63 - 1", b"\x3b\x80\x00\x00\x00\x00\x00\x00\x00"),
            ("a long 0", b"\x18\x00"),
            ("a long length", b"\x58\x01a"),
            ("a cut byte string", b"\x42a"),
            ("a claim of 2^32 elements", b"\x9b\x00\x00\x00\x01\x00\x00\x00\x00"),
            ("a claim of 2^63 bytes", b"\x5b\x80\x00\x00\x00\x00\x00\x00\x00"),
            ("an array without a stated length", b"\x9f\xff"),
            ("a map without a stated length", b"\xbf\xff"),
            ("a byte string in chunks", b"\x5f\x41a\xff"),
            ("a text string in chunks", b"\x7f\x61a\xff"),
            ("a text that is not UTF-8", b"\x61\xff"),
            ("a half float", b"\xf9\x00\x00"),
            ("a float", b"\xfa\x00\x00\x00\x00"),
            ("a double", b"\xfb\x3f\xf1\x99\x99\x99\x99\x99\x9a"),
            ("undefined", b"\xf7"),
            ("undefined in an array", b"\x81\xf7"),
            ("simple value 16", b"\xf0"),
            ("simple value 32", b"\xf8\x20"),
            ("a tag", b"\xc1\x00"),
            ("a small integer as a bignum", b"\xc2\x41\x01"),
            ("a key twice", b"\xa2\x01\x00\x01\x00"),
            ("a key twice, not side by side", b"\xa3\x01\x00\x02\x00\x01\x00"),
            ("a byte string as a key", b"\xa1\x41a\x00"),
            ("null as a key", b"\xa1\xf6\x00"),
        ] {
            let got = read(bytes).map_err(|error| error.category());
            assert_eq!(got, Err(Category::Encoding), "{what}");
        }
    }

    #[test]
    fn sixteen_levels_are_read_and_seventeen_are_not() {
        let nested = |levels: usize| {
            let mut bytes = vec![0x81; levels - 1];
            bytes.push(0x00);
            bytes
        };
        assert!(read(&nested(16)).is_ok(), "16 levels");
        assert!(read(&nested(17)).is_err(), "17 levels");
        assert!(read(&nested(100_000)).is_err(), "100,000 levels");
        let maps = |levels: usize| [b"\xa1\x00".repeat(levels - 1), vec![0x00]].concat();
        assert!(read(&maps(16)).is_ok(), "16 levels of maps");
        assert!(read(&maps(17)).is_err(), "17 levels of maps");
        let tagged = |levels| [&[0xd2][..], &nested(levels)].concat();
        assert!(read_tagged(&tagged(16), 18).is_ok(), "the tag is not a level");
        assert!(read_tagged(&tagged(17), 18).is_err(), "17 levels in a tag");
    }

    #[test]
    fn a_tag_is_there_once_and_the_right_one() {
        assert_eq!(read_tagged(b"\xd2\x00", 18), Ok(Value::Int(0)), "tag 18");
        for (what, bytes) in [
            ("none", &b"\x00"[..]),
            ("tag 17", b"\xd1\x00"),
            ("twice", b"\xd2\xd2\x00"),
            ("a long tag 18", b"\xd8\x12\x00"),
        ] {
            assert!(read_tagged(bytes, 18).is_err(), "{what}");
        }
    }

    #[test]
    fn a_map_finds_its_values() {
        let Ok(Value::Map(map)) = read(b"\xa3\x01\x0a\x61a\x0b\x61b\x0c") else {
            panic!("a map");
        };
        assert_eq!(map.get(1), Some(&Value::Int(10)), "a number");
        assert_eq!(map.get(2), None, "another number");
        assert_eq!(map.get_text("a"), Some(&Value::Int(11)), "a text");
        assert_eq!(map.get_text("b"), Some(&Value::Int(12)), "the second text");
        assert_eq!(map.get_text("c"), None, "another text");
        assert_eq!((map.len(), map.is_empty()), (3, false), "three keys");
        assert_eq!((Map::empty().len(), Map::empty().is_empty()), (0, true), "none");
    }

    #[test]
    fn keys_are_written_in_the_order_of_their_encodings() {
        let labels = [395, -2, 24, 1, 256, -1, 23, -25];
        let map = Map::sorted(labels.iter().map(|label| (*label, Value::Null)).collect());
        let mut encoded: Vec<Vec<u8>> =
            labels.iter().map(|label| Value::Int(*label).encode()).collect();
        encoded.sort();
        let written: Vec<Vec<u8>> = map
            .iter()
            .map(|(label, _)| match label {
                Label::Int(number) => Value::Int(*number).encode(),
                Label::Text(_) => vec![],
            })
            .collect();
        assert_eq!(written, encoded, "bytewise order");
    }
}
