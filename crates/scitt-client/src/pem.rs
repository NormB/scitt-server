// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! PEM files.

/// Why a file cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    Unreadable,
    NoCertificate,
    #[allow(dead_code, reason = "not every program reads one with this")]
    NoPrivateKey,
}

impl Problem {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "no PEM that can be read",
            Self::NoCertificate => "no certificate in it",
            Self::NoPrivateKey => "no private key in it",
        }
    }
}
