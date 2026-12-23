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
    /// The URL is `http`, and that is not allowed or not for this machine. See
    /// [`Settings::allow_http`](crate::Settings::allow_http).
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
    /// [`Settings::require_post_quantum_certificate`](crate::Settings) is set, and
    /// there was no TLS with ML-KEM and a certificate with ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). Nothing was sent.
    /// After [`resume`](crate::Client::resume) this **says nothing about whether the
    /// statement is registered**.
    NoPostQuantumCertificate {
        /// What went wrong.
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
    /// Every key of the trusted log that could sign a receipt that is good
    /// enough is one of [`Settings::withdrawn_keys`](crate::Settings), so no
    /// receipt could prove anything. Nothing was sent, because an entry cannot
    /// be taken back.
    OnlyWithdrawnKeys,
    /// The receipt that came verifies, but under one of
    /// [`Settings::withdrawn_keys`](crate::Settings) alone, and no better one
    /// came. Somebody else can have that key. **Nothing shows that the statement
    /// is registered, but there may be an entry.**
    WithdrawnKey {
        /// The thumbprint of the withdrawn key.
        key: [u8; 32],
        /// Where the service says that a receipt is.
        location: Option<String>,
        /// Why there is no receipt under another key.
        cause: String,
    },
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
    /// A request outside a registration had no complete answer: one for the
    /// keys, the policy, a proof or something else that is public.
    NoAnswer {
        /// What went wrong.
        cause: String,
    },
    /// The service answered the request for its keys with this status.
    KeysStatus(u16),
    /// The answer is not a set of public keys.
    Keys(scitt::Error),
    /// The service answered the request for its `keys` statement with this
    /// status. It does not say whether it has one.
    KeysStatementStatus(u16),
    /// The service answered a request for something public with this status. 204
    /// says that the registration is still in progress.
    Status(u16),
    /// The answer to a request for something public is longer than it can be.
    TooLong,
    /// The name of an entry cannot be a part of a URL.
    EntryId,
    /// The answer to the request for the `keys` statement is not a signed
    /// statement, or is too long.
    KeysStatement(scitt::Error),
    /// The service answered the request for its signed policy with this
    /// status. It does not say whether it has one.
    PolicyStatementStatus(u16),
    /// The answer to the request for the signed policy is not a signed
    /// statement, or is too long.
    PolicyStatement(scitt::Error),
    /// The service answered the request for a proof file with this status. It
    /// does not say whether it has one.
    LogProofStatus(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url(error) => error.fmt(f),
            Self::PlainHttp => f.write_str(
                "the URL must be https; http is only for this machine, as http://localhost or \
                 http://127.0.0.1, and only if allow_http is set and \
                 require_post_quantum_certificate is not",
            ),
            Self::Roots(cause) => write!(f, "no certificate authority to trust: {cause}"),
            Self::Statement(error) => write!(f, "the statement was not sent: {error}"),
            Self::NoConnection { cause } => {
                write!(f, "no connection, so the statement was not sent: {cause}")
            }
            Self::NoPostQuantumCertificate { cause, location } => {
                let state =
                    if location.is_some() { ", and the state of the entry is unknown" } else { "" };
                write!(
                    f,
                    "TLS with ML-KEM (FIPS 203) and a certificate with ML-DSA (FIPS 204) could not \
                     be agreed on, so nothing was sent on this connection{state}: {cause}. Probably \
                     the service has no such certificate, but TLS does not say what is missing"
                )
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
            Self::OnlyWithdrawnKeys => f.write_str(
                "every key of the service that could sign the receipt is withdrawn, so no receipt \
                 could prove anything, and nothing was sent",
            ),
            Self::WithdrawnKey { cause, .. } => write!(
                f,
                "the receipt verifies, but rests on a withdrawn key alone, so nothing is proven, \
                 but there may be an entry; another receipt did not come: {cause}"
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
            Self::NoAnswer { cause } => write!(f, "the service gave no complete answer: {cause}"),
            Self::KeysStatus(status) => {
                write!(f, "the service answered the request for its keys with the status {status}")
            }
            Self::Keys(error) => write!(f, "the service did not send a set of keys: {error}"),
            Self::KeysStatementStatus(status) => write!(
                f,
                "the service answered the request for its signed statement about its keys with the \
                 status {status}"
            ),
            Self::Status(204) => f.write_str("the registration is still in progress"),
            Self::Status(status) => write!(f, "the service answered with the status {status}"),
            Self::TooLong => f.write_str("the answer of the service is too long"),
            Self::EntryId => f.write_str("this is not the name of an entry"),
            Self::KeysStatement(error) => {
                write!(f, "the service did not send a signed statement about its keys: {error}")
            }
            Self::PolicyStatementStatus(status) => write!(
                f,
                "the service answered the request for its signed policy with the status {status}"
            ),
            Self::PolicyStatement(error) => {
                write!(f, "the service did not send a signed policy: {error}")
            }
            Self::LogProofStatus(status) => {
                write!(f, "the service answered the request for a proof with the status {status}")
            }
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
