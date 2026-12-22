// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The two numbers of an RSA public key, and their DER encoding
//! ([RFC 8017 appendix A.1.1](https://www.rfc-editor.org/rfc/rfc8017.html#appendix-A.1.1)).

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const SEQUENCE: u8 = 0x30;

/// The algorithm identifier `rsaEncryption` with its parameters.
const RSA_ENCRYPTION: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

/// The lengths of a modulus in bytes: 2048 to 8192 bits.
pub(crate) const MODULUS_LEN: std::ops::RangeInclusive<usize> = 256..=1024;

/// An RSA public key: two numbers, the highest byte first, without zeros
/// before them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Numbers {
    pub(crate) modulus: Vec<u8>,
    pub(crate) exponent: Vec<u8>,
}

impl Numbers {
    /// The numbers if they can be a key: an odd modulus of 2048 to 8192 bits,
    /// and an odd exponent above 2^16 (FIPS 186-5 section 5.4) and below 2^33.
    /// AWS-LC takes no longer exponent; the rule makes `OpenSSL` agree.
    pub(crate) fn new(modulus: &[u8], exponent: &[u8]) -> Option<Self> {
        let odd = |number: &[u8]| number.last().is_some_and(|byte| byte & 1 == 1);
        // With 256 bytes the first bit makes it 2048 bits.
        let modulus_ok = MODULUS_LEN.contains(&modulus.len())
            && if modulus.len() == 256 { modulus[0] >= 0x80 } else { modulus[0] != 0 };
        // An odd number above 2^16 has three bytes or more.
        let exponent_ok = match exponent {
            [first, _, _] | [first, _, _, _] => *first != 0,
            [first, _, _, _, _] => *first == 1,
            _ => false,
        };
        (modulus_ok && odd(modulus) && exponent_ok && odd(exponent))
            .then(|| Self { modulus: modulus.to_vec(), exponent: exponent.to_vec() })
    }

    /// Reads an `RSAPublicKey`.
    pub(crate) fn from_der(der: &[u8]) -> Option<Self> {
        let content = whole(SEQUENCE, der)?;
        let (modulus, rest) = item(INTEGER, content)?;
        let exponent = whole(INTEGER, rest)?;
        let unsigned = |number: &'_ [u8]| match number {
            [0, rest @ ..] => rest.to_vec(),
            _ => number.to_vec(),
        };
        let found = Self::new(&unsigned(modulus), &unsigned(exponent))?;
        // Longer forms of lengths and numbers, and negative numbers, end here.
        (found.to_der() == der).then_some(found)
    }

    /// Reads a `SubjectPublicKeyInfo` with the algorithm `rsaEncryption`.
    pub(crate) fn from_spki(der: &[u8]) -> Option<Self> {
        let content = whole(SEQUENCE, der)?.strip_prefix(RSA_ENCRYPTION)?;
        let found = Self::from_der(whole(BIT_STRING, content)?.strip_prefix(&[0])?)?;
        (found.to_spki() == der).then_some(found)
    }

    /// The numbers as an `RSAPublicKey`.
    pub(crate) fn to_der(&self) -> Vec<u8> {
        let integer = |number: &[u8]| {
            // A number whose first bit is set would be negative.
            let zero: &[u8] = if number[0] >= 0x80 { &[0] } else { &[] };
            write(INTEGER, &[zero, number])
        };
        write(SEQUENCE, &[&integer(&self.modulus), &integer(&self.exponent)])
    }

    /// The numbers as a `SubjectPublicKeyInfo`.
    pub(crate) fn to_spki(&self) -> Vec<u8> {
        write(SEQUENCE, &[RSA_ENCRYPTION, &write(BIT_STRING, &[&[0], &self.to_der()])])
    }
}

/// The content of the first item in `der`, which has this tag, and what
/// follows it. In a key that is accepted no item has 128 to 255 bytes: the
/// exponent is shorter, and all that holds the modulus is longer.
fn item(tag: u8, der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = match der {
        [found, len @ 0..=0x7f, rest @ ..] if *found == tag => (usize::from(*len), rest),
        [found, 0x82, high, low, rest @ ..] if *found == tag => {
            (usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}

/// The content of `der`, if it is one item with this tag.
fn whole(tag: u8, der: &[u8]) -> Option<&[u8]> {
    item(tag, der).and_then(|(content, rest)| rest.is_empty().then_some(content))
}

/// An item with the content `parts`: less than 128 bytes, or 256 to 65,535.
fn write(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let len = content.len().to_be_bytes();
    let mut out = vec![tag];
    if content.len() > 0x7f {
        out.extend_from_slice(&[0x82, len[len.len() - 2]]);
    }
    out.push(len[len.len() - 1]);
    out.extend_from_slice(&content);
    out
}
