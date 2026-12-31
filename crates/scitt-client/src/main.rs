// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `scitt-client`. The crate's README describes it.

#[cfg(not(unix))]
compile_error!(
    "the command scitt-client is for Unix, where a file can be made for its owner only; \
     the library builds with --no-default-features"
);

mod arguments;
mod attach;
mod bundle;
mod close;
mod commands;
mod digest;
mod entry;
mod files;
mod find;
mod issuer;
mod json_error;
mod keys;
mod list;
mod log_policy;
#[cfg(feature = "mcp")]
mod mcp;
mod proof;
mod receipts;
mod report;
mod signer_command;
mod subject;

use std::process::ExitCode;

fn main() -> ExitCode {
    let command = arguments::read::<commands::Cli>().command;
    let (name, form) = (command.name(), command.form());
    let ended = command.run();
    // Its standard output has the messages of the protocol, and nothing else.
    #[cfg(feature = "mcp")]
    if matches!(command, commands::Command::Mcp(_)) {
        return report::end_of_server(name, ended);
    }
    report::print(name, form, ended)
}
