// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::fmt;

use crate::tree::TreeError;

/// What kind of rule an input breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Category {
    /// Not one CBOR item in the strict form that this crate reads.
    Encoding,
    /// A part or a header of a COSE message is missing, misplaced or of the
    /// wrong type.
    Header,
    /// The `crit` header cannot be satisfied.
    Critical,
    /// CWT claims are missing or wrong.
    Claims,
    /// Well formed, with an algorithm or a tree type this crate does not have.
    Unsupported,
    /// No trusted key fits, or a key is not one for the algorithm.
    Key,
    /// A proof is malformed, cannot belong to the tree it names, or is for
    /// another entry.
    Proof,
    /// A signature does not verify.
    Signature,
    /// The log is another one than the caller trusts.
    Issuer,
    /// A checkpoint, a policy or a proof file has not the form of its text
    /// format.
    Note,
    /// Too few witnesses signed a checkpoint.
    Quorum,
    /// The address of a service has a wrong form, or is not on its host.
    Url,
    /// The certificates of an issuer do not lead to a trusted one, or a rule for
    /// one of them is broken.
    Chain,
    /// A certificate had expired, or was not valid yet.
    CertificateTime,
    /// The issuer's certificate does not have the name of the issuer.
    CertificateName,
    /// A size limit is exceeded.
    Limit,
}

impl Category {
    /// The category in one lower case word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Header => "header",
            Self::Critical => "critical",
            Self::Claims => "claims",
            Self::Unsupported => "unsupported",
            Self::Key => "key",
            Self::Proof => "proof",
            Self::Signature => "signature",
            Self::Issuer => "issuer",
            Self::Note => "note",
            Self::Quorum => "quorum",
            Self::Url => "url",
            Self::Chain => "chain",
            Self::CertificateTime => "certificate-time",
            Self::CertificateName => "certificate-name",
            Self::Limit => "limit",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why an input is refused: a [`Category`] to act on, and a fixed text that
/// names the rule. It never holds a part of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Error {
    category: Category,
    rule: &'static str,
}

impl Error {
    pub(crate) const fn new(category: Category, rule: &'static str) -> Self {
        Self { category, rule }
    }

    /// The kind of rule that is broken.
    #[must_use]
    pub const fn category(&self) -> Category {
        self.category
    }
}

/// For example `encoding: a map has the same label twice`.
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.category, self.rule)
    }
}

impl std::error::Error for Error {}

impl From<TreeError> for Error {
    fn from(error: TreeError) -> Self {
        Self::new(Category::Proof, error.rule())
    }
}
