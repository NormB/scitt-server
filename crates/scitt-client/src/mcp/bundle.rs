// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The files with 256 statements of a scitt-server (docs/spec.md, SRV-432): a CBOR
//! array with a pair of time and statement for each entry, or `null` for a statement
//! that was removed. Nothing in it is checked.

/// One entry: its time in seconds since 1970, and the statement if it is still
/// there.
pub(crate) type Entry<'a> = (u64, Option<&'a [u8]>);

/// The most entries of one file.
pub(crate) const LEN: usize = 256;

/// Reads the whole file. `None` if it has another form.
pub(crate) fn read(bytes: &[u8]) -> Option<Vec<Entry<'_>>> {
    let mut rest = bytes;
    let (4, count) = head(&mut rest)? else { return None };
    let count = usize::try_from(count).ok().filter(|count| *count <= LEN)?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let ((4, 2), (0, time)) = (head(&mut rest)?, head(&mut rest)?) else { return None };
        let statement = match head(&mut rest)? {
            (2, len) => {
                let (statement, after) = rest.split_at_checked(usize::try_from(len).ok()?)?;
                rest = after;
                Some(statement)
            }
            (7, 22) => None,
            _ => return None,
        };
        entries.push((time, statement));
    }
    rest.is_empty().then_some(entries)
}

/// The type of the next item and its number (RFC 8949 section 3).
fn head(bytes: &mut &[u8]) -> Option<(u8, u64)> {
    let (&first, after) = bytes.split_first()?;
    let (kind, short) = (first >> 5, first & 31);
    let len = match short {
        0..=23 => {
            *bytes = after;
            return Some((kind, short.into()));
        }
        24..=27 => 1 << (short - 24),
        _ => return None,
    };
    let (number, after) = after.split_at_checked(len)?;
    *bytes = after;
    Some((kind, number.iter().fold(0, |number, byte| number << 8 | u64::from(*byte))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_with_statements_has_one_form() {
        let good = b"\x83\x82\x01\x42ab\x82\x19\x01\x00\x58\x01c\x82\x02\xf6";
        let expected: Vec<Entry<'_>> = vec![(1, Some(b"ab")), (256, Some(b"c")), (2, None)];
        assert_eq!(read(good), Some(expected));
        assert_eq!(read(b"\x80"), Some(Vec::new()));
        for len in 0..good.len() {
            assert_eq!(read(&good[..len]), None, "cut after {len} bytes");
        }
        let wrong: [&[u8]; 7] = [
            b"\x80\x00",
            // 257 entries, and a length that no memory has.
            b"\x99\x01\x01",
            b"\x81\x82\x01\x5b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x81\x82\x01\x61a",
            b"\x81\x83\x01\x41a\x00",
            b"\x81\x82\x20\x41a",
            b"\x9f\xff",
        ];
        for bytes in wrong {
            assert_eq!(read(bytes), None, "{bytes:x?}");
        }
    }
}
