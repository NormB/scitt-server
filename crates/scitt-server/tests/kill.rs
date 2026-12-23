// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! SRV-309: a process that is killed at any moment loses nothing that it
//! acknowledged, and starts again without help.
//!
//! A kill does not lose what the system has not written to the disk yet, as a
//! power cut does. That part rests on the settings of SQLite.
//!
//! `SCITT_SERVER_KILL_ROUNDS` sets the number of kills.

mod common;

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher as _, RandomState};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{Log, Server, program, send};
use scitt::key::Algorithm;
use scitt::receipt::{Receipt, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::Statement;
use scitt::tree::{Frontier, leaf_hash};

/// Enough to have several statements in one commit.
const THREADS: u64 = 16;

/// A random number below `limit`.
fn random(limit: u64) -> u64 {
    RandomState::new().hash_one(0) % limit
}

#[test]
fn nothing_acknowledged_is_lost_when_the_process_is_killed() {
    let rounds: u64 = std::env::var("SCITT_SERVER_KILL_ROUNDS")
        .map_or(300, |rounds| rounds.parse().expect("a number of rounds"));
    // Several logs, because each start reads the whole log.
    for first in (0..rounds).step_by(50) {
        kill_again_and_again(50.min(rounds - first));
    }
}

fn kill_again_and_again(rounds: u64) {
    let log = Log::new(Algorithm::MlDsa65);
    let number = AtomicU64::new(0);
    let acknowledged = Mutex::new(Vec::new());
    for round in 0..rounds {
        if round % 4 == 0 {
            // Killed while it starts.
            let mut command = program();
            command
                .args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"])
                .arg(log.path());
            command.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            let mut child = command.spawn().expect("it starts");
            std::thread::sleep(Duration::from_micros(random(20_000)));
            child.kill().expect("a kill");
            child.wait().expect("an end");
        }
        let mut server = log.start();
        let address = server.address;
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    loop {
                        let number = number.fetch_add(1, Ordering::Relaxed);
                        let statement = log.statement(&format!("urn:example:{number}"));
                        let headers = [("Content-Type", "application/cose")];
                        let reply = send(address, "POST", "/entries", &headers, &statement);
                        let Ok(reply) = reply else { return };
                        assert_eq!(reply.status, 201, "{}", reply.head);
                        acknowledged.lock().expect("a list").push((statement, reply.body));
                    }
                });
            }
            // After some answers, however fast the disk is, and then at any
            // moment of the work on the next ones.
            let answers = || acknowledged.lock().expect("a list").len() as u64;
            let (goal, start) = (answers() + random(6), Instant::now());
            while answers() < goal && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_micros(100));
            }
            std::thread::sleep(Duration::from_micros(random(20_000)));
            server.child.kill().expect("a kill");
        });
    }
    check(&log, &acknowledged.into_inner().expect("a list"), rounds);
}

/// Checks every receipt that was kept against the log of the end.
fn check(log: &Log, acknowledged: &[(Vec<u8>, Vec<u8>)], rounds: u64) {
    assert!(acknowledged.len() as u64 > rounds, "too few answers: {}", acknowledged.len());
    let server: Server = log.start();
    let verified = scitt_server::verify(log.path(), &[]).expect("a good log");

    let db = rusqlite::Connection::open(log.database()).expect("the database");
    let mut query = db.prepare("SELECT id FROM entry ORDER BY number").expect("a query");
    let ids = query.query_map([], |row| row.get::<_, [u8; 32]>(0)).expect("the entries");
    let mut tree = Frontier::new();
    let mut roots = vec![tree.root()];
    let mut index_of = HashMap::new();
    for id in ids {
        let id = id.expect("an identifier");
        index_of.insert(id, tree.size());
        tree.push(&leaf_hash(&id)).expect("a tree");
        roots.push(tree.root());
    }
    assert_eq!(verified.root(), &tree.root(), "the root");
    assert!(verified.checkpoints() < verified.size() - 2, "some commits have several entries");

    let mut query = db.prepare("SELECT size FROM checkpoint").expect("a query");
    let sizes = query.query_map([], |row| row.get(0)).expect("the checkpoints");
    let sizes: HashSet<u64> = sizes.map(|size| size.expect("a size")).collect();

    let anchor = std::fs::read_to_string(log.anchor()).expect("the anchor file");
    let anchored: HashSet<u64> = anchor
        .lines()
        .map(|line| line.split(' ').next().and_then(|size| size.parse().ok()).expect("a size"))
        .collect();
    assert_eq!(anchored, sizes, "a line for each checkpoint");

    let pem = std::fs::read_to_string(log.path().join("receipt-key.pem")).expect("the key file");
    let key = SigningKey::from_pkcs8_pem(&pem).expect("the receipt key");
    let trusted = TrustedLog::with_key(key.public_key().clone());
    for (statement, receipt) in acknowledged {
        let statement = Statement::read(statement).expect("a statement");
        let id = statement.cose().entry();
        let receipt = Receipt::read(receipt).expect("a receipt");
        let receipt = receipt.verify(&id, &trusted).expect("a valid receipt");
        let position = receipt.unproven_position();
        assert_eq!(index_of.get(&id), Some(&position.leaf_index), "the entry is in its place");
        let size = usize::try_from(position.tree_size).expect("a size");
        assert!(sizes.contains(&position.tree_size), "a size that has a checkpoint");
        assert_eq!(roots.get(size), Some(receipt.root()), "the log of the receipt goes on");
    }
    let (last, _) = acknowledged.last().expect("an entry");
    assert_eq!(server.post(last).status, 201, "it goes on");
}
