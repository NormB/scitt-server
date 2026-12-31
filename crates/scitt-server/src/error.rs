// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use rusqlite::ErrorCode;
use scitt::Category;
use scitt::statement::ProfileError;

/// Why the service cannot do its work. The text is for its operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    text: String,
    kind: ErrorKind,
}

/// What an [`Error`] says about the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Something is wrong, and the text says what.
    Other,
    /// The log signed another tree of the same size: it has two versions.
    Fork,
    /// The log signed a checkpoint with more entries than it has.
    EntriesLost,
    /// A file cannot be read or written now. This says nothing about what is in it.
    Unreadable,
    /// An earlier error ended all use of the log until it is opened again. This says
    /// nothing about what is in it.
    Stopped,
}

impl Error {
    pub(crate) fn new(text: impl Into<String>) -> Self {
        Self::of(ErrorKind::Other, text)
    }

    pub(crate) fn of(kind: ErrorKind, text: impl Into<String>) -> Self {
        Self { text: text.into(), kind }
    }

    /// What the error says about the log.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// An error of the file system at `path`. If the file may not be used, the text also
    /// says whose it is, and which user this process has.
    pub fn file(path: &Path) -> impl FnOnce(io::Error) -> Self {
        move |error| {
            let mut text = format!("{}: {error}", path.display());
            if error.kind() == io::ErrorKind::PermissionDenied
                && let Some(why) = who_may(path)
            {
                text = format!("{text}: {why}");
            }
            Self::of(ErrorKind::Unreadable, text)
        }
    }

    /// Says where the error was.
    pub(crate) fn within(self, place: &str) -> Self {
        Self { text: format!("{place}: {}", self.text), kind: self.kind }
    }
}

/// Whose the file is, or the last directory on the way to it that can be looked at: that
/// one lets nobody further, or no new file in.
fn who_may(path: &Path) -> Option<String> {
    let (place, found) = path.ancestors().find_map(|place| {
        let place = if place == Path::new("") { Path::new(".") } else { place };
        Some((place, place.metadata().ok()?))
    })?;
    let what = if place == path { "it".to_owned() } else { place.display().to_string() };
    let (owner, mode) = (user(found.uid()), found.mode() & 0o7777);
    let own = user(rustix::process::geteuid().as_raw());
    Some(format!("{what} belongs to {owner} with the mode {mode:04o}, and this runs as {own}"))
}

/// The name of a user, if this machine has one for the number, and the number.
fn user(id: u32) -> String {
    let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let name = users.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        (parts.nth(1)?.parse() == Ok(id)).then_some(name)
    });
    name.map_or_else(|| format!("user {id}"), |name| format!("{name} (user {id})"))
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        let kind = match error.sqlite_error_code() {
            Some(
                ErrorCode::CannotOpen
                | ErrorCode::DatabaseBusy
                | ErrorCode::DatabaseLocked
                | ErrorCode::DiskFull
                | ErrorCode::FileLockingProtocolFailed
                | ErrorCode::OperationInterrupted
                | ErrorCode::OutOfMemory
                | ErrorCode::PermissionDenied
                | ErrorCode::ReadOnly
                | ErrorCode::SystemIoFailure,
            ) => ErrorKind::Unreadable,
            _ => ErrorKind::Other,
        };
        Self::of(kind, format!("database: {error}"))
    }
}

impl From<scitt::Error> for Error {
    fn from(error: scitt::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<scitt::tree::TreeError> for Error {
    fn from(error: scitt::tree::TreeError) -> Self {
        Self::new(error.to_string())
    }
}

/// The answer to a request that is refused: an HTTP status, and the title and
/// the detail of [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html).
///
/// The detail starts with a fixed word and a colon. It never holds a part of
/// the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    status: u16,
    title: &'static str,
    detail: Cow<'static, str>,
    retry_after: Option<u64>,
}

impl Refusal {
    pub(crate) fn new(
        status: u16,
        title: &'static str,
        detail: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self { status, title, detail: detail.into(), retry_after: None }
    }

    /// Over a limit, for the time `wait`.
    pub(crate) fn too_many(detail: String, wait: Duration) -> Self {
        let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
        Self { retry_after: Some(seconds), ..Self::new(429, "Too Many Requests", detail) }
    }

    /// The log takes nothing, until somebody does something about it. A minute is soon
    /// enough to ask again.
    pub(crate) fn read_only(detail: &'static str) -> Self {
        Self { retry_after: Some(60), ..Self::new(503, "Service Unavailable", detail) }
    }

    /// The policy says no.
    pub(crate) fn rejected(detail: &'static str) -> Self {
        Self::new(400, "Rejected", detail)
    }

    /// The HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The seconds after which the same request can be taken, for a request over
    /// a rate limit, or for a log that is read-only.
    #[must_use]
    pub const fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }

    /// The kind of refusal, for people.
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// The word for the rule that is broken.
    #[must_use]
    pub fn word(&self) -> &str {
        self.detail.split(':').next().unwrap_or_default()
    }

    /// The word for the rule that is broken, a colon, and a sentence.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.title, self.detail)
    }
}

impl std::error::Error for Refusal {}

/// A statement that cannot be read.
impl From<scitt::Error> for Refusal {
    fn from(error: scitt::Error) -> Self {
        match error.category() {
            Category::Limit => {
                Self::new(413, "Statement Too Large", "length: the statement is too long")
            }
            _ => Self::new(400, "Malformed request", error.to_string()),
        }
    }
}

impl From<ProfileError> for Refusal {
    fn from(error: ProfileError) -> Self {
        let title = match error {
            ProfileError::PayloadMissing => "Payload Missing",
            _ => "Rejected",
        };
        let rule = match error {
            ProfileError::ContentPayload => "only the hash of content is registered, not content",
            ProfileError::HashAlgorithm => "the hash algorithm is not one that this log takes",
            ProfileError::PayloadMissing => "the payload must be in the statement",
            ProfileError::DigestLength => "the payload has not the length of its hash algorithm",
            ProfileError::HeaderNotAllowed => "a protected header is not one that this log takes",
            ProfileError::ClaimNotAllowed => "a claim is not iss, sub or iat",
            ProfileError::UnprotectedNotAllowed => "an unprotected header is not receipts",
            ProfileError::ClaimLength => "iss or sub is too long",
            ProfileError::ClaimCharacter => "iss or sub has a control character",
            ProfileError::HeaderLength => "a content type, typ or kid is too long",
            ProfileError::Certificates => "there are too many certificates",
            ProfileError::StatementLength => "the statement is too long for this log",
            _ => "the statement breaks a rule of this log",
        };
        Self::new(400, title, format!("{error}: {rule}"))
    }
}

/// Why a statement is not registered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegisterError {
    /// The statement is refused. The log is unchanged.
    Refused(Refusal),
    /// The log cannot be written or read. The statement may or may not be in
    /// it. The [`Service`](crate::Service) does nothing more: open it again.
    Failed(Error),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RegisterError {}

impl From<Refusal> for RegisterError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<Error> for RegisterError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
