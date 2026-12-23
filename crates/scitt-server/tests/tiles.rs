// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A reader who has only the public keys, and what the service serves to
//! everybody.

mod common;

use ciborium::Value;
use common::{Log, Server};
use scitt::checkpoint::{KeyLine, SignedCheckpoint, VerifiedCheckpoint};
use scitt::key::Algorithm;
use scitt::receipt::{Receipt, TrustedLog};
use scitt::statement::Statement;
use scitt::tile::{Content, Tile, encode_entries};
use scitt::tree::{self, Hash, leaf_hash};
use scitt_server::{Service, Setup};

fn get(server: &Server, path: &str) -> Vec<u8> {
    let reply = server.get(path);
    assert_eq!(reply.status, 200, "{path}: {}", reply.head);
    reply.body
}

fn checkpoint(server: &Server, path: &str, keys: &[KeyLine]) -> VerifiedCheckpoint {
    let note = SignedCheckpoint::read(&get(server, path)).expect("a checkpoint");
    let verified = note.verify(keys, &[]).expect("signed by the log");
    assert_eq!(verified.log_keys(), keys, "by every key");
    verified
}

/// All tiles of one kind in a tree of `size`, one after the other.
fn tiles(server: &Server, content: Content, size: u64) -> Vec<u8> {
    let all = (0..).map_while(|index| Tile::new(content, index, size));
    all.flat_map(|tile| get(server, &format!("/tlog/1/{}", tile.path()))).collect()
}

fn read_log(log: &Log, keys: usize) {
    let service = Service::open(log.path()).expect("the log");
    // Over the end of a tile, with one more entry that comes over HTTP.
    let mut statements: Vec<Vec<u8>> = Vec::new();
    for number in 0..600 {
        let statement = log.statement(&format!("urn:example:{number}"));
        service.register(&statement).expect("a registration");
        statements.push(statement);
    }
    let receipt_key = service.receipt_key().clone();
    drop(service);
    let server = log.start();
    statements.push(log.statement("urn:example:600"));
    let receipt = server.post(&statements[600]).body;

    let lines = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let lines: Vec<KeyLine> =
        lines.expect("the keys").lines().map(|line| line.parse().expect("a key line")).collect();
    assert_eq!(lines.len(), keys, "the number of keys");
    let newest = checkpoint(&server, "/tlog/1/checkpoint", &lines);
    let newest_size = newest.checkpoint().size();
    assert_eq!(newest_size, 603, "two of the service and 601");
    assert_eq!(newest.checkpoint().origin(), "log.example/tlog/1", "the origin");

    // SRV-502: the checkpoint proves the size and the place in the receipt.
    let entry = Statement::read(&statements[600]).expect("a statement").cose().entry();
    let receipt = Receipt::read(&receipt).expect("a receipt");
    let receipt = receipt.verify(&entry, &TrustedLog::with_key(receipt_key)).expect("valid");
    let position = receipt.position(&newest).expect("the same size").expect("the same root");
    assert_eq!((position.leaf_index, position.tree_size), (Some(602), 603), "proven");

    // SRV-430, SRV-432: the statements.
    let mut ids: Vec<Hash> = Vec::new();
    for number in 0..3 {
        let body = get(&server, &format!("/tlog/1/statements/{number}"));
        let list: Value = ciborium::from_reader(body.as_slice()).expect("CBOR");
        for pair in list.as_array().expect("a list") {
            let [time, statement] = pair.as_array().expect("a pair").as_slice() else {
                panic!("a time and a statement")
            };
            assert!(time.is_integer(), "a time");
            let statement = statement.as_bytes().expect("a statement");
            ids.push(Statement::read(statement).expect("a statement").cose().entry());
            if let Some(at) = ids.len().checked_sub(3) {
                assert_eq!(*statement, statements[at], "statement {at}");
            }
        }
    }
    assert_eq!(server.get("/tlog/1/statements/3").status, 404, "no more");
    let one = get(&server, &format!("/entries/{}/statement", hex::encode(ids[2])));
    assert_eq!(one, statements[0], "one statement");

    // SRV-420, SRV-421, SRV-423: sizes of the past, and the newest.
    for size in [2_u64, 3, 255, 256, 257, 512, 513, 603] {
        let known = checkpoint(&server, &format!("/tlog/1/checkpoint/{size}"), &lines);
        assert_eq!(known.checkpoint().size(), size, "the size");
        let count = usize::try_from(size).expect("a size");
        let entries = encode_entries(ids[..count].iter().map(Hash::as_slice)).expect("entries");
        assert!(tiles(&server, Content::Entries, size) == entries, "entries of {size}");
        let hashes = tiles(&server, Content::Hashes { level: 0 }, size);
        let leaves: Vec<Hash> = ids[..count].iter().map(|id| leaf_hash(id)).collect();
        assert!(hashes == leaves.as_flattened(), "leaves of {size}");
        let root = tree::root(size, tree::from_leaves(&leaves));
        assert_eq!(root.as_ref(), Ok(known.checkpoint().root()), "the root of {size}");
        let above = tiles(&server, Content::Hashes { level: 1 }, size);
        let full = leaves.as_chunks::<256>().0.iter();
        let roots: Vec<Hash> = full
            .map(|tile| tree::root(256, tree::from_leaves(tile)).expect("the root of a tile"))
            .collect();
        assert!(above == roots.as_flattened(), "level 1 of {size}");
    }
    drop(server);
    assert_eq!(scitt_server::verify(log.path(), &[]).expect("a good log").checkpoints(), 602);
}

#[test]
fn everybody_can_read_and_check_the_log() {
    read_log(&Log::new(Algorithm::MlDsa65), 1);
}

#[test]
fn a_log_can_sign_checkpoints_with_a_classical_key_too() {
    read_log(&Log::with(Setup::classical_checkpoint_key), 2);
}
