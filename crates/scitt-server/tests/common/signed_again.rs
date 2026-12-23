// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! An export with other entries, signed with the key of its log. Whoever has that
//! key can sign everything, and a test needs no clock.

use std::path::Path;

use ciborium::Value;
use scitt::statement::Statement;
use scitt::tree::leaf_hash;

use super::Log;
use super::witness::TestLog;

/// The time and the statement of each entry in an export of at most 256.
pub fn entries(files: &Path) -> Vec<(u64, Vec<u8>)> {
    let bytes = std::fs::read(files.join("tlog/1/statements/0")).expect("a bundle");
    ciborium::from_reader::<Vec<(u64, Value)>, _>(bytes.as_slice())
        .expect("a list")
        .into_iter()
        .map(|(time, statement)| (time, statement.into_bytes().expect("a statement")))
        .collect()
}

/// Gives the export these entries, and a checkpoint of `time`.
pub fn sign_again(log: &Log, files: &Path, entries: &[(u64, Vec<u8>)], time: u64) {
    let files = files.join("tlog/1");
    let (mut list, mut ids) = (Vec::new(), Vec::new());
    for (time, statement) in entries {
        let read = Statement::read(statement).expect("a statement");
        ids.push(read.cose().entry());
        list.push((*time, Value::Bytes(read.cose().registered_form())));
    }
    let mut bytes = Vec::new();
    ciborium::into_writer(&list, &mut bytes).expect("CBOR");
    std::fs::write(files.join("statements/0"), bytes).expect("a bundle");

    let leaves: Vec<_> = ids.iter().map(|id| leaf_hash(id)).collect();
    let names = scitt::tile::encode_entries(ids.iter().map(<[u8; 32]>::as_slice));
    let size = entries.len();
    for (kind, tile) in [("0", leaves.as_flattened().to_vec()), ("entries", names.expect("ids"))] {
        std::fs::write(files.join(format!("tile/{kind}/000.p/{size}")), tile).expect("a tile");
    }

    let lines = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let line = lines.expect("the keys").trim_end().parse().expect("a key line");
    let key = scitt_server::read_private_key(&log.path().join("checkpoint-key.pem"));
    let signer = TestLog::of(key.expect("the key"), line, leaves);
    let note = signer.note_at(size as u64, time).to_string();
    std::fs::write(files.join("checkpoint"), note).expect("the checkpoint");
}
