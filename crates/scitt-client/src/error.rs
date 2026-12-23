// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::fmt;

use scitt::client::{Outcome, StatementError, Unavailable};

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
            Self::Ended { outcome, cause } => {
                write_outcome(f, outcome)?;
                cause.as_ref().map_or(Ok(()), |cause| write!(f, " ({cause})"))
            }
            Self::Receipt { error, .. } => {
                write!(f, "the service sent a receipt that is not valid here: {error}")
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
            write!(f, "the service accepted the statement and then failed: {problem}")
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
