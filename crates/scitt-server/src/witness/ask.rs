// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Fetches the checkpoint that a log serves.

use hyper::StatusCode;
use hyper::body::Bytes;

use crate::outgoing::{Address, Caller};

/// What a log shows.
#[derive(Debug, Default)]
pub(super) struct Shown {
    /// What it serves as checkpoints.
    pub(super) checkpoints: Vec<Bytes>,
    /// Why that is not all: the log has to be asked again.
    pub(super) missing: Option<String>,
}

/// Asks for the checkpoint, and for the one that has no quorum yet if the log
/// has that address.
pub(super) async fn ask(log: &Address, caller: &Caller) -> Shown {
    let mut shown = Shown::default();
    for (path, is_optional) in [("/checkpoint", false), ("/checkpoint/newest", true)] {
        let why = match caller.get(log, path).await {
            Ok((StatusCode::OK, body)) => {
                shown.checkpoints.push(body);
                continue;
            }
            // The log has none, or none with a quorum.
            Ok((StatusCode::NOT_FOUND, _)) => continue,
            Ok((status, _)) if is_optional && lacks_address(status) => continue,
            Ok((status, _)) => format!("the status is {}", status.as_u16()),
            Err(why) => why,
        };
        shown.missing = Some(format!("{path}: {why}"));
    }
    shown
}

/// Whether the status says that there is nothing at an address that only some
/// logs have.
fn lacks_address(status: StatusCode) -> bool {
    status.is_client_error()
        && !matches!(status, StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS)
}
