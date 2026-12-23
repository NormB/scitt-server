// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A digest on the command line, in place of the file that it is of.

use std::fmt;
use std::str::FromStr;

use scitt::statement::HashAlgorithm;

use crate::report::hex;

/// What `verify` says about such a digest.
pub(crate) const TO_COMPARE: &str = "The digest was given, not computed: no file was read. Take it \
    from the thing itself, such as the image reference that you run or your own sha256sum, and not \
    from whoever gave you the statement.";

/// What `sign` says about it.
pub(crate) const TO_SIGN: &str = "The digest was given, not computed: no file was read. A wrong one \
    gives a statement about something else, or about nothing.";

const EMPTY: &str = "This is the digest of no bytes at all. A command that failed before this one \
    gives that, too.";

/// The name of a hash algorithm in the output and in the options.
pub(crate) const fn hash_name(hash: HashAlgorithm) -> &'static str {
    match hash {
        HashAlgorithm::Sha256 => "sha-256",
        HashAlgorithm::Sha384 => "sha-384",
        HashAlgorithm::Sha512 => "sha-512",
        _ => "other",
    }
}

/// A digest that somebody typed or that another program printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GivenDigest {
    pub(crate) hash: HashAlgorithm,
    pub(crate) bytes: Vec<u8>,
}

impl GivenDigest {
    pub(crate) fn warnings(&self, given: &'static str) -> Vec<&'static str> {
        let empty = self.bytes == self.hash.digest(b"");
        [Some(given), empty.then_some(EMPTY)].into_iter().flatten().collect()
    }
}

/// Reads `sha-256:HEX`, and `sha256:HEX` as container registries write it.
impl FromStr for GivenDigest {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let hashes = [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];
        let (name, digits) = text.split_once(':').ok_or("it has no colon, as in sha-256:HEX")?;
        let hash = hashes
            .into_iter()
            .find(|hash| hash_name(*hash) == name || hash_name(*hash).replace('-', "") == name)
            .ok_or("the hash is not sha-256, sha-384 or sha-512")?;
        let wrong = || format!("a {name} digest has {} hexadecimal digits", hash.digest_len() * 2);
        if digits.len() != hash.digest_len() * 2 || !digits.is_ascii() {
            return Err(wrong());
        }
        let byte = |at: usize| u8::from_str_radix(&digits[at..at + 2], 16).ok();
        let digit = |digit: u8| digit.is_ascii_hexdigit();
        let bytes = (0..digits.len()).step_by(2).map(byte).collect::<Option<Vec<u8>>>();
        match bytes {
            // A number can also start with a plus.
            Some(bytes) if digits.bytes().all(digit) => Ok(Self { hash, bytes }),
            _ => Err(wrong()),
        }
    }
}

impl fmt::Display for GivenDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", hash_name(self.hash), hex(&self.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CLI-156.
    #[test]
    fn a_digest_has_the_length_and_the_digits_of_its_hash() {
        let digits = "0a".repeat(32);
        for name in ["sha-256", "sha256"] {
            let digest: GivenDigest = format!("{name}:{digits}").parse().expect("a digest");
            assert_eq!((digest.hash, &digest.bytes), (HashAlgorithm::Sha256, &vec![10; 32]));
            assert_eq!(digest.to_string(), format!("sha-256:{digits}"));
        }
        let upper: GivenDigest = format!("sha-256:{}", digits.to_uppercase()).parse().expect("one");
        assert_eq!(upper.bytes, [10; 32], "the same number");
        for (name, len) in [("sha-384", 48), ("sha512", 64)] {
            let digest: Result<GivenDigest, _> = format!("{name}:{}", "00".repeat(len)).parse();
            assert_eq!(digest.map(|digest| digest.bytes.len()), Ok(len), "{name}");
        }
        for wrong in [
            digits.clone(),
            format!("sha-1:{}", "00".repeat(20)),
            format!("sha-512:{digits}"),
            format!("sha-256:{}", &digits[1..]),
            format!("sha-256:{digits}0a"),
            format!("sha-256: {}", &digits[1..]),
            format!("sha-256:+{}", &digits[1..]),
            format!("sha-256:g{}", &digits[1..]),
            format!("sha-256:\u{fc}{}", &digits[2..]),
            format!("image@sha256:{digits}"),
            String::new(),
        ] {
            assert!(wrong.parse::<GivenDigest>().is_err(), "{wrong:?}");
        }
    }
}
