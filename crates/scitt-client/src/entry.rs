// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `fetch-entry`: an entry of a log with a new receipt, in one file.

use std::path::PathBuf;

use clap::Args;
use scitt::statement::Statement;
use scitt_client::Resource;
use serde_json::json;

use crate::attach;
use crate::commands::{Asked, Asking, ReceiptAlgorithm};
use crate::files::NewFile;
use crate::receipts::{check_count, receipts_in};
use crate::report::{Exit, Failure, Members, hex, members};

const AFTER_HELP: &str = "\
Exit status: 0 the receipt verifies and the file is written, 4 a check failed, 6 not yet,
7 no connection, 10 there is no such entry, 12 only a classical receipt came, 13 the key of the
service is withdrawn. All of them: scitt-client --help and https://scitt-server.com/docs/errors/";

#[derive(Args)]
#[command(after_help = AFTER_HELP)]
pub(crate) struct FetchEntry {
    #[command(flatten)]
    pub(crate) asking: Asking,
    /// Ask for a receipt under this algorithm, of a service that has several
    /// keys. The key for it has to be in the file of --service-key
    #[arg(long)]
    algorithm: Option<ReceiptAlgorithm>,
    /// A statement that you have, in place of the name of its entry. The receipts
    /// in it stay in the new file
    #[arg(long, value_name = "FILE", conflicts_with = "entry")]
    statement: Option<PathBuf>,
    /// The file for the statement with its receipt
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// The name of the entry. For a scitt-server that is the hash which the other
    /// commands print as `entry`, 64 hexadecimal digits
    #[arg(required_unless_present = "statement")]
    entry: Option<String>,
}

/// A name that is a SHA-256: scitt-server names an entry by its hash.
fn is_hash(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// True if a service was asked for the entry `name`, and sent a statement with
/// another hash. Of a name that is no hash nobody can say it.
pub(crate) fn is_another(name: &str, entry: &str) -> bool {
    is_hash(name) && !entry.eq_ignore_ascii_case(name)
}

pub(crate) fn fetch(options: &FetchEntry) -> Result<Members, Failure> {
    let given = options.statement.as_deref().map(attach::read_any).transpose()?;
    let given = given.map(|(_, cose)| cose);
    let name = match (&given, &options.entry) {
        (Some(cose), _) => hex(&cose.entry()),
        (None, Some(name)) if is_hash(name) => name.to_ascii_lowercase(),
        (None, name) => name.clone().unwrap_or_default(),
    };
    if let Some(cose) = &given {
        check_count(receipts_in(cose)?.len() + 1)?;
    }
    let asked = options.asking.open()?;
    let mut file = NewFile::create(&options.out)?;

    let failed = |failure: Failure| asked.warned(failure).with("entry", name.as_str());
    let bytes =
        asked.client.get(Resource::Statement(&name)).map_err(|error| failed(error.into()))?;
    let bytes = bytes.ok_or_else(|| {
        let message = format!(
            "the service gives no statement for the entry {name}: there is no such entry, or this \
             service gives none out"
        );
        failed(Failure::new(Exit::NotAvailable, "no-entry", message))
    })?;
    let statement = Statement::read(&bytes).map_err(|rule| {
        let message = format!("what the service sent is not a statement: {rule}");
        failed(Failure::new(Exit::Protocol, "not-a-statement", message))
    })?;
    if is_another(&name, &hex(&statement.cose().entry())) {
        let message = "the service sent another statement than the one that was asked for";
        return Err(failed(Failure::new(Exit::Check, "other-entry", message)).with("saved", false));
    }

    let location = format!("/entries/{name}");
    let Asked { client, log, limits, .. } = &asked;
    let ended = match options.algorithm {
        None => client.resume(&bytes, &location, log, limits),
        Some(algorithm) => {
            client.resume_with_algorithm(&bytes, &location, algorithm.into(), log, limits)
        }
    };
    let own = members(json!({
        "statement": options.out.display().to_string(),
        "issuer": statement.issuer(),
        "subject": statement.subject(),
    }));
    let cose = given.as_ref().unwrap_or(statement.cose());
    asked.settle(ended, &statement, own, |receipt| {
        let is_there = receipts_in(cose)?.contains(&receipt);
        let new: &[&[u8]] = if is_there { &[] } else { &[receipt] };
        let whole = cose.with_receipts(new);
        file.write(&whole.map_err(|error| Failure::input("the statement", error))?)?;
        file.keep()
    })
}
