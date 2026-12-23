// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! `follow`, `export` and `restore` are killed at any moment, and go on.
//!
//! As in kill.rs, a kill does not lose what the system has not written to the
//! disk yet, and `SCITT_SERVER_KILL_ROUNDS` sets the number of kills of each.

mod common;

use std::hash::{BuildHasher as _, RandomState};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{LOG, Log};
use rusqlite::Connection;
use scitt::key::Algorithm;
use scitt_server::{
    PublicLog, Service, Watch, export, follow, limit_parts, restore, verify, verify_public,
};

/// Five parts of work, and a rest.
const ENTRIES: u64 = 1300;
const PART: usize = 256;

/// What the process has to do that is killed: the command, the place that it reads,
/// the one that it writes, and the anchor file, on lines.
const WORK: &str = "SCITT_SERVER_TEST_WORK";

fn random(end: u64) -> u64 {
    RandomState::new().hash_one(0) % end
}

fn rounds() -> u64 {
    let rounds = std::env::var("SCITT_SERVER_KILL_ROUNDS").ok();
    rounds.and_then(|rounds| rounds.parse().ok()).unwrap_or(20)
}

/// Not a test: this program starts itself with it.
#[test]
fn work() {
    let Ok(work) = std::env::var(WORK) else { return };
    let mut work = work.lines();
    let mut next = || Path::new(work.next().expect("a line"));
    let (what, source, place, anchor) = (next(), next(), next(), next());
    limit_parts(PART);
    let log = PublicLog::new(source.to_str().expect("a text"));
    let done = match what.to_str() {
        Some("follow") => follow(&log, place, &Watch::default(), |_| Ok(())).map(|_| ()),
        Some("export") => export(source, place).map(|_| ()),
        _ => restore(place, &log, Some(LOG), Some(anchor), &[]).map(|_| ()),
    };
    done.expect("done");
}

/// Starts the work and kills it after a while. Returns whether it had ended.
fn cut_off(what: &str, source: &Path, place: &Path, anchor: &Path, after: Duration) -> bool {
    let work = [Path::new(what), source, place, anchor];
    let work = work.map(|path| path.to_str().expect("a text")).join("\n");
    let mut command = Command::new(std::env::current_exe().expect("this program"));
    command.args(["work", "--exact"]).env(WORK, work);
    let mut child =
        command.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("the program");
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("the program") {
            assert!(status.success(), "{what}: {status}");
            return true;
        }
        let Some(left) = after.checked_sub(start.elapsed()) else { break };
        std::thread::sleep(left.min(Duration::from_millis(2)));
    }
    child.kill().expect("a kill");
    child.wait().expect("the end");
    false
}

/// The entries that a database has, which can be one that nobody uses yet.
fn entries(database: &Path) -> u64 {
    let count = || {
        let db = Connection::open(database).ok()?;
        db.query_row("SELECT count(*) FROM entry", [], |row| row.get(0)).ok()
    };
    if database.exists() { count().unwrap_or(0) } else { 0 }
}

/// SRV-729, SRV-738, SRV-743.
#[test]
fn a_command_that_was_killed_goes_on() {
    let log = Log::new(Algorithm::MlDsa65);
    {
        let service = Service::open(log.path()).expect("the log");
        for number in 2..ENTRIES {
            let statement = log.statement(&format!("urn:example:{number}"));
            service.register(&statement).expect("registered");
        }
    }
    let whole = log.beside("whole");
    export(log.path(), &whole).expect("an export");
    for what in ["follow", "export", "restore"] {
        let source = if what == "export" { log.path() } else { &whole };
        let make = |name: &str| {
            let place = log.beside(&format!("{what}-{name}"));
            if what == "restore" {
                std::fs::create_dir(&place).expect("a directory");
                let key = "checkpoint-key.pem";
                std::fs::copy(log.path().join(key), place.join(key)).expect("the key");
            }
            place
        };
        let anchor = log.anchor();
        let start = Instant::now();
        assert!(cut_off(what, source, &make("whole"), &anchor, Duration::MAX), "{what}");
        let time = u64::try_from(start.elapsed().as_micros()).expect("a number");

        let mut place = make("0");
        let (mut finished, mut parts) = (0, 0);
        for round in 0..rounds() {
            let ended = cut_off(what, source, &place, &anchor, Duration::from_micros(random(time)));
            let found = if what == "restore" {
                let is_there = place.join("log.sqlite").exists();
                is_there.then(|| verify(&place, &[]).expect("a whole log").size())
            } else {
                let log = PublicLog::new(place.to_str().expect("a text"));
                verify_public(&log, &[]).map(|found| found.size()).ok()
            };
            // All of it or nothing: there is only one checkpoint to reach.
            assert!(found.is_none_or(|found| found == ENTRIES), "{what} {round}: {found:?}");
            if ended || found.is_some() {
                assert_eq!(found, Some(ENTRIES), "{what} {round}");
                finished += 1;
                place = make(&(round + 1).to_string());
                continue;
            }
            let is_part = match what {
                "follow" => entries(&place.join("copy.sqlite")) != 0,
                "restore" => entries(&place.join("restore.sqlite")) != 0,
                _ => place.join("export.progress").exists(),
            };
            parts += u32::from(is_part);
        }
        if finished == 0 {
            assert!(cut_off(what, source, &place, &anchor, Duration::MAX), "{what}: to the end");
        }
        assert!(parts != 0 || rounds() < 20, "{what}: some were killed between two parts");
    }
}
