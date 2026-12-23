// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `scitt-client`. The crate's README describes it.

#[cfg(not(unix))]
compile_error!(
    "the command scitt-client is for Unix, where a file can be made for its owner only; \
     the library builds with --no-default-features"
);

mod attach;
mod commands;
mod digest;
mod files;
mod issuer;
mod keys;
mod log_policy;
mod proof;
mod receipts;
mod report;
mod signer_command;

use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    let command = commands::Cli::parse().command;
    let name = command.name();
    report::print(name, command.run())
}
