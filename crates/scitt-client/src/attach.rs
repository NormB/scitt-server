// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `attach`: a statement and its receipts in one file.

use std::path::{Path, PathBuf};

use clap::Args;
use scitt::statement::{self, CoseStatement, Statement};
use serde_json::{Value, json};

use crate::files::{self, NewFile};
use crate::receipts::{Source, check_count, receipts_in};
use crate::report::{Exit, Failure, Members, hex, members};

const NOT_CHECKED: &str = "Nothing was checked, neither the statement nor that a receipt is for \
    it. verify does that.";

#[derive(Args)]
pub(crate) struct Attach {
    /// The statement. The receipts that it has already stay in it
    #[arg(long, value_name = "FILE")]
    statement: PathBuf,
    /// A receipt. The option can be there several times, for receipts of
    /// several services
    #[arg(long = "receipt", value_name = "FILE", required = true)]
    receipts: Vec<PathBuf>,
    /// The file for the statement with its receipts
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

/// The bytes of a statement, and what is read of them. It can be one that breaks
/// a rule of RFC 9943.
pub(crate) fn read_any(path: &Path) -> Result<(Vec<u8>, CoseStatement), Failure> {
    let name = path.display().to_string();
    let bytes = files::read(path, statement::MAX_LEN)?;
    // Neither level reads all that the other does: only the second understands
    // more critical headers than alg.
    let cose = match Statement::read(&bytes) {
        Ok(statement) => statement.cose().clone(),
        Err(_) => CoseStatement::read(&bytes).map_err(|error| Failure::input(&name, error))?,
    };
    if Source::is_receipt(&cose) {
        let message = format!("{name} is a receipt, not a statement");
        return Err(Failure::new(Exit::Input, "header", message));
    }
    Ok((bytes, cose))
}

pub(crate) fn attach(options: &Attach) -> Result<Members, Failure> {
    let name = options.statement.display().to_string();
    let wrong = |error| Failure::input(&name, error);
    let (_, cose) = read_any(&options.statement)?;
    let mut all: Vec<Vec<u8>> = receipts_in(&cose)?.into_iter().map(Vec::from).collect();
    let before = all.len();
    for path in &options.receipts {
        let receipt = Source::from_file(path)?;
        // The same receipt twice says no more than once.
        if !all.iter().any(|there| there == receipt.bytes()) {
            all.push(receipt.bytes().to_vec());
        }
    }
    check_count(all.len())?;
    let new: Vec<&[u8]> = all[before..].iter().map(Vec::as_slice).collect();
    let transparent = cose.with_receipts(&new).map_err(wrong)?;
    let mut file = NewFile::create(&options.out)?;
    file.write(&transparent)?;
    file.keep()?;
    let stated = all.iter().map(|receipt| Source::stated_by(receipt)).collect::<Value>();
    Ok(members(json!({
        "statement": options.out.display().to_string(),
        "entry": hex(&cose.entry()),
        "receipts": stated,
        "added": new.len(),
        "checked": false,
        "warnings": [NOT_CHECKED],
    })))
}
