// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::fmt;

use scitt::client::{Outcome, StatementError, Unavailable};

use crate::Registered;

/// Why there is no checked receipt, or no key.
///
/// Texts in it can come from the service or from the network.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The URL of the service, or a location, has a wrong form or is on
    /// another host.
    Url(scitt::Error),
    /// The URL is `http` and not for a loopback address in numbers.
    PlainHttp,
    /// There is no certificate authority to trust.
    Roots(String),
    /// The statement was not sent, because it is not one or because a service
    /// that logs hashes only would refuse it.
    Statement(StatementError),
    /// There was no connection, so the statement was not sent.
    NoConnection {
        /// What went wrong.
        cause: String,
    },
    /// TLS 1.3 with a key exchange that has ML-KEM
    /// ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) could not be
    /// agreed on, probably because the service has none. Nothing was sent.
    /// After [`resume`](crate::Client::resume) this **says nothing about
    /// whether the statement is registered**.
    /// [`Settings::allow_classical_tls`](crate::Settings) allows others.
    NoPostQuantumTls {
        /// What the two sides said.
        cause: String,
        /// Where to ask again, after [`resume`](crate::Client::resume).
        location: Option<String>,
    },
    /// After [`resume`](crate::Client::resume): the service gave no answer that
    /// says anything about the entry. **Whether the statement is registered is
    /// unknown.**
    Unanswered {
        /// Where to ask again.
        location: String,
        /// What went wrong with the last request.
        cause: String,
    },
    /// The trusted log has no key for ML-DSA-65 or ML-DSA-87
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), or a classical
    /// receipt was asked for. Nothing was sent, because an entry cannot be
    /// taken back. [`Settings::allow_classical_receipts`](crate::Settings)
    /// allows it.
    NoPostQuantumKey,
    /// **The statement is registered**, and the service gave a classical
    /// receipt only.
    ClassicalReceipt {
        /// The receipt that came. It is checked.
        registered: Registered,
        /// Why there is no post-quantum one.
        cause: String,
    },
    /// The registration ended without a receipt.
    Ended {
        /// How. Never [`Outcome::Registered`].
        outcome: Outcome,
        /// What went wrong with the last request, if it had no answer.
        cause: Option<String>,
    },
    /// The service sent a receipt that does not show what it should: that the
    /// trusted log registered this statement.
    Receipt {
        /// The rule that it breaks.
        error: scitt::Error,
        /// Where the service says that a receipt is.
        location: Option<String>,
    },
    /// The request for the keys had no complete answer.
    NoAnswer {
        /// What went wrong.
        cause: String,
    },
    /// The service answered the request for its keys with this status.
    KeysStatus(u16),
    /// The answer is not a set of public keys.
    Keys(scitt::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url(error) => error.fmt(f),
            Self::PlainHttp => f.write_str(
                "the URL must be https; http is only for this machine, as http://127.0.0.1 or \
                 http://[::1]",
            ),
            Self::Roots(cause) => write!(f, "no certificate authority to trust: {cause}"),
            Self::Statement(error) => write!(f, "the statement was not sent: {error}"),
            Self::NoConnection { cause } => {
                write!(f, "no connection, so the statement was not sent: {cause}")
            }
            Self::NoPostQuantumTls { cause, location } => {
                let state =
                    if location.is_some() { ", and the state of the entry is unknown" } else { "" };
                write!(
                    f,
                    "TLS 1.3 with ML-KEM (FIPS 203) could not be agreed on, so nothing was sent on \
                     this connection{state}: {cause}. Probably the service has no ML-KEM, but TLS \
                     does not say so"
                )
            }
            Self::Unanswered { cause, .. } => write!(
                f,
                "this run got no answer about the entry from the service, so the state of the \
                 entry is unknown: {cause}"
            ),
            Self::NoPostQuantumKey => f.write_str(
                "a post-quantum receipt needs an ML-DSA-65 or ML-DSA-87 key (FIPS 204) of the \
                 service, and such an algorithm if one is named, so nothing was sent",
            ),
            Self::ClassicalReceipt { cause, .. } => write!(
                f,
                "the statement is registered, but the service gave no post-quantum receipt \
                 (ML-DSA, FIPS 204): {cause}"
            ),
            Self::Ended { outcome, cause } => {
                write_outcome(f, outcome)?;
                cause.as_ref().map_or(Ok(()), |cause| write!(f, " ({cause})"))
            }
            Self::Receipt { error, .. } => {
                write!(
                    f,
                    "the service sent a receipt that is not valid here, so nothing is proven, but \
                     there may be an entry: {error}"
                )
            }
            Self::NoAnswer { cause } => write!(f, "the service did not send its keys: {cause}"),
            Self::KeysStatus(status) => {
                write!(f, "the service answered the request for its keys with the status {status}")
            }
            Self::Keys(error) => write!(f, "the service did not send a set of keys: {error}"),
        }
    }
}

impl std::error::Error for Error {}

fn write_outcome(f: &mut fmt::Formatter<'_>, outcome: &Outcome) -> fmt::Result {
    let last = |f: &mut fmt::Formatter<'_>, problem: &Option<scitt::client::Problem>| {
        problem.as_ref().map_or(Ok(()), |problem| write!(f, "; it last said: {problem}"))
    };
    match outcome {
        Outcome::Pending { last_problem, .. } => {
            f.write_str("the service accepted the statement, and no receipt came in time")?;
            last(f, last_problem)
        }
        Outcome::Refused { problem } => write!(f, "the service refused the statement: {problem}"),
        Outcome::Failed { problem, .. } => {
            write!(f, "the service refused to give a receipt: {problem}")
        }
        Outcome::NotRegistered { last_problem } => {
            f.write_str("the service was too busy to register the statement")?;
            last(f, last_problem)
        }
        Outcome::Unknown { last_problem } => {
            f.write_str("the statement may be registered or not: the service did not say")?;
            last(f, last_problem)
        }
        Outcome::Protocol { reason, .. } => {
            write!(f, "the service does not keep to the protocol: {reason}")
        }
        Outcome::NotAvailable { reason, .. } => {
            f.write_str(
                "the service gave no receipt under this algorithm, which says nothing about \
                 whether the statement is registered",
            )?;
            match reason {
                Unavailable::OtherAlgorithm { algorithm, .. } => {
                    write!(f, "; it sent one under the algorithm {algorithm}")
                }
                Unavailable::Problem(problem) => write!(f, "; it said: {problem}"),
                _ => Ok(()),
            }
        }
        _ => f.write_str("the registration ended without a receipt"),
    }
}
