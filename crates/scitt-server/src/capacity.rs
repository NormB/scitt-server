// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Makes logs of any size for measurements, with the code that writes every
//! other log. `docs/capacity.md` has the commands and the results.
//!
//! - `SCITT_CAPACITY_LOG`: the directory to make the log in, which must not be
//!   there. The key of the issuer is written beside it, with `.issuer` added.
//! - `SCITT_CAPACITY_ENTRIES`: the entries that the log has at the end.
//! - `SCITT_CAPACITY_COMMIT`: the entries in one commit, 1000 without it.
//! - `SCITT_CAPACITY_SIGNATURES`: `real`; or `copied`, which has one signature
//!   with other bytes in each statement. That is fast, and nothing but `verify`
//!   finds it.
//! - `SCITT_CAPACITY_KEY`: `ml-dsa-65` or `es256`, the key of the issuer.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use memchr::memmem;
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm, Statement};

use crate::checkpoint::{Role, Signer};
use crate::store::{Entry, Maker, Store};
use crate::{Setup, files, init, policy};

const ISSUER: &str = "https://issuer.example";

fn setting(name: &str, default: &str) -> String {
    std::env::var(format!("SCITT_CAPACITY_{name}")).unwrap_or_else(|_| default.to_owned())
}

fn signed(issuer: &SigningKey, algorithm: Algorithm, number: u64) -> Vec<u8> {
    let digest = HashAlgorithm::Sha256.digest(&number.to_be_bytes());
    // Of one length, so that a statement has the same size at every place.
    let subject = format!("urn:example:{number:012}");
    let draft = Draft::hash_envelope(ISSUER, &subject, HashAlgorithm::Sha256, &digest);
    let draft = draft.expect("a statement").key(issuer.public_key());
    draft.prepare(algorithm).expect("a statement").sign(issuer).expect("a signature")
}

/// The processor time of this thread, on Linux.
fn processor_time() -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").expect("Linux");
    let time = stat.split(' ').next().and_then(|time| time.parse().ok());
    Duration::from_nanos(time.expect("a time"))
}

/// Entries `first` to `first + count - 1`, made by all processors.
fn entries(
    first: u64,
    count: u64,
    classical: bool,
    make: &(impl Fn(u64) -> Vec<u8> + Sync),
) -> Vec<Entry> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from) as u64;
    let share = count.div_ceil(threads);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (first..first + count)
            .step_by(usize::try_from(share).expect("a share"))
            .map(|start| {
                let end = (start + share).min(first + count);
                scope.spawn(move || {
                    let entry = |index| {
                        let statement = make(index);
                        let id = HashAlgorithm::Sha256.digest(&statement);
                        let id = id.try_into().expect("32 bytes");
                        Entry { index, id, time: 1_800_000_000, statement, classical }
                    };
                    (start..end).map(entry).collect::<Vec<_>>()
                })
            })
            .collect();
        workers.into_iter().flat_map(|worker| worker.join().expect("no panic")).collect()
    })
}

#[test]
#[ignore = "it makes a log for measurements"]
fn make_a_log() {
    let directory = PathBuf::from(setting("LOG", ""));
    let number = |name, default: &str| -> u64 { setting(name, default).parse().expect("a number") };
    let (goal, commit) = (number("ENTRIES", "10000"), number("COMMIT", "1000"));
    let copied = match setting("SIGNATURES", "real").as_str() {
        "real" => false,
        "copied" => true,
        other => panic!("{other}"),
    };
    let classical = setting("KEY", "ml-dsa-65") == "es256";
    let (kind, algorithm) = if classical {
        (KeyType::P256, Algorithm::Es256)
    } else {
        (KeyType::MlDsa65, Algorithm::MlDsa65)
    };
    let issuer = SigningKey::generate(kind).expect("a key");
    let setup = Setup::new("https://log.example");
    let key = issuer.public_key().clone();
    let setup =
        if classical { setup.classical_issuer(ISSUER, key) } else { setup.issuer(ISSUER, key) };
    init(&directory, &setup).expect("a log");
    let pem = issuer.to_pkcs8_pem().expect("a key");
    files::write_new(&directory.with_added_extension("issuer"), pem.as_str()).expect("a file");

    let model = signed(&issuer, algorithm, 0);
    let registered = policy::registered(&Statement::read(&model).expect("a statement")).1;
    assert_eq!(model, registered, "a statement is made in its registered form");
    let subject = memmem::find(&model, b"000000000000").expect("the subject");
    let make = |number: u64| {
        if !copied {
            return signed(&issuer, algorithm, number);
        }
        let mut statement = model.clone();
        statement[subject..subject + 12].copy_from_slice(format!("{number:012}").as_bytes());
        statement
    };

    let mut store = Store::open(&directory.join(files::DATABASE)).expect("the log");
    let anchor = store.anchor_path().expect("a path");
    assert_eq!(store.confirm(&anchor, false, true), Ok(()));
    let signer = signer(&directory, &store);
    let start = Instant::now();
    let (mut writing, mut busy) = (Duration::ZERO, Duration::ZERO);
    while store.size() < goal {
        // Some commits at once, so that the threads have enough to do.
        let count = (goal - store.size()).min(commit.max(50_000));
        let new = entries(store.size(), count, classical, &make);
        let (write, before) = (Instant::now(), processor_time());
        let size = usize::try_from(commit).expect("a size");
        for commit in new.chunks(size) {
            store.append(commit, Maker::Issuer, &signer).expect("a commit");
        }
        writing += write.elapsed();
        busy += processor_time().checked_sub(before).expect("more time");
        if store.size() % 1_000_000 < count {
            println!(
                "{} entries after {:.0?}, {writing:.0?} of it writing with {busy:.0?} of processor time",
                store.size(),
                start.elapsed()
            );
        }
    }
    println!(
        "{} entries in {:.1?}, {writing:.1?} of it writing with {busy:.1?} of processor time",
        store.size(),
        start.elapsed()
    );
}

fn signer(directory: &Path, store: &Store) -> Signer {
    let rules = store.rules().expect("the rules");
    let (origin, keys) = (rules.policy.origin(), &rules.keys.checkpoint);
    Signer::read(Role::Log, directory, origin, keys, None).expect("the keys")
}
