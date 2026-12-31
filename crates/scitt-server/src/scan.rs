// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The check of the entries and the tiles, which does not need the whole log at
//! once.
//!
//! The newest checkpoint signs the root. Each tile is compared with its hash in
//! the tile above it, and so with that root, so tiles can be checked in any
//! order. A start checks the newest entries, and what is older is checked while
//! the service runs. Until then nothing rests on the older part unseen: a
//! statement is hashed again before it is given out, a proof has to lead to the
//! published root before a receipt is signed, and new entries are added to
//! hashes that gave the signed root.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use memchr::memmem::Finder;
use rusqlite::{Connection, OptionalExtension as _, Statement};
use scitt::statement::HashAlgorithm;
use scitt::tree::{Hash, leaf_hash};

use crate::metrics::LogNumbers;
use crate::reader::Published;
use crate::service::now;
use crate::state::Progress;
use crate::store::SharedStore;
use crate::tiles::{self, HASHES, root_of};
use crate::{Error, ErrorKind, anchor, files, store};

/// The entries that a start reads before anything else happens. They have about
/// 270 MB with ML-DSA-65.
pub(crate) const RECENT: u64 = 65_536;
/// The tiles, with 65,536 entries, after which the check beside the service writes
/// down how far it is.
pub(crate) const PART: u64 = if cfg!(test) { 1 } else { 256 };
/// How long that check may take before it is said that it does not end.
const LONG: u64 = 7 * 24 * 3600;
/// How often the log may be opened until then.
const MANY_STARTS: u32 = 3;
/// After an error of the disk it waits this long.
const PAUSE: Duration = Duration::from_secs(60);

/// Checks a log of one size, tile by tile. The log can grow meanwhile.
pub(crate) struct Scan<'a> {
    db: &'a Connection,
    size: u64,
    /// The name of the log, which the statements of the service have in them.
    name: Finder<'a>,
    entries: Statement<'a>,
    own: Statement<'a>,
    classical: u64,
}

impl<'a> Scan<'a> {
    pub(crate) fn new(db: &'a Connection, name: &'a str, size: u64) -> Result<Self, Error> {
        let entries = "SELECT number, id, statement, classical FROM entry
            WHERE number >= ?1 AND number < ?2 ORDER BY number";
        let own = "SELECT number FROM own WHERE number >= ?1 AND number < ?2 ORDER BY number";
        let (entries, own) = (db.prepare(entries)?, db.prepare(own)?);
        Ok(Self { db, size, name: Finder::new(name), entries, own, classical: 0 })
    }

    /// The entries with a classical signature that were read so far.
    pub(crate) const fn classical(&self) -> u64 {
        self.classical
    }

    /// Checks that the last tile of each level ends where the tree does. For a
    /// log that nobody writes to.
    pub(crate) fn ends(&self) -> Result<(), Error> {
        let sql = "SELECT number, length(hashes) FROM tile WHERE level = ?1
            ORDER BY number DESC LIMIT 1";
        let mut query = self.db.prepare(sql)?;
        let mut hashes = self.size;
        for level in 0..=7_u8 {
            let row = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?));
            let found: Option<(u64, u64)> = query.query_row([level], row).optional()?;
            let expected = hashes.checked_sub(1).map(|last| last / HASHES);
            let expected = expected.map(|last| (last, 32 * (hashes - last * HASHES)));
            if found != expected {
                return Err(Error::new(format!("the tiles of level {level} have a wrong end")));
            }
            hashes /= HASHES;
        }
        Ok(())
    }

    /// Checks the entries of tile `number` of level 0, and that tile: that each
    /// is there with its identifier and gives its hash, and that the list of the
    /// statements of the service is right.
    pub(crate) fn entries(&mut self, number: u64) -> Result<(), Error> {
        let first = number * HASHES;
        let end = (first + HASHES).min(self.size);
        let mut expected = Vec::with_capacity(32 * 256);
        let mut own = Vec::new();
        let mut rows = self.entries.query([first, end])?;
        for index in first..end {
            let row = rows.next()?;
            let row = row.filter(|row| row.get(0) == Ok(index));
            let row = row.ok_or_else(|| Error::new(format!("entry {index} is missing")))?;
            let (id, statement): (Hash, _) = (row.get(1)?, row.get_ref(2)?);
            let statement = statement.as_blob().map_err(rusqlite::Error::from)?;
            // The registered form is what is stored, so there is nothing to
            // read before it can be hashed.
            if HashAlgorithm::Sha256.digest(statement) != id {
                return Err(store::wrong_statement(index));
            }
            // Reading each statement would take long. One of the service has
            // the name of the log in it.
            if self.name.find(statement).is_some()
                && store::read_stored(statement)?.issuer().as_bytes() == self.name.needle()
            {
                own.push(index);
            }
            self.classical += u64::from(row.get::<_, bool>(3)?);
            expected.extend_from_slice(&leaf_hash(&id));
        }
        drop(rows);
        let listed = self.own.query_map([first, end], |row| row.get(0))?;
        if listed.collect::<Result<Vec<u64>, _>>()? != own {
            return Err(Error::new("the list of the statements of the service is wrong"));
        }
        let found = tiles::load(self.db, (0, number))?;
        // It can be longer by now.
        if found.is_none_or(|found| found.get(..expected.len()) != Some(&expected)) {
            return Err(Error::new(format!("tile {number} of level 0 is wrong")));
        }
        self.link(0, number, &expected)
    }

    /// Checks the tiles of all levels above 0: there is one for 65,536 entries.
    pub(crate) fn above(&self) -> Result<(), Error> {
        for level in 1..=7 {
            for number in 0..full_tiles(self.size, level) {
                let hashes = tiles::load(self.db, (level, number))?.unwrap_or_default();
                self.link(level, number, &hashes)?;
            }
        }
        Ok(())
    }

    /// Compares a tile with its hash in the tile above, if it is full.
    fn link(&self, level: u8, number: u64, hashes: &[u8]) -> Result<(), Error> {
        if number >= full_tiles(self.size, level) {
            return Ok(());
        }
        let above = tiles::load(self.db, (level + 1, number / HASHES))?.unwrap_or_default();
        let at = usize::try_from(number % HASHES).unwrap_or(usize::MAX);
        let expected = above.as_chunks::<32>().0.get(at);
        if hashes.len() != 32 * 256 || expected != Some(&root_of(hashes.as_chunks().0)?) {
            return Err(Error::new(format!("tile {number} of level {level} is wrong")));
        }
        Ok(())
    }
}

/// How many tiles of a level are full in a log of `size` entries.
const fn full_tiles(size: u64, level: u8) -> u64 {
    // 256^8 is more than a log can have.
    if level >= 7 { 0 } else { size >> (8 * (level as u32 + 1)) }
}

/// The older part of a log, which a start has not read.
#[derive(Debug)]
pub(crate) struct Rest {
    /// The entries from this tile of level 0 on are checked.
    pub(crate) tiles: u64,
    /// The size of the log at the start.
    pub(crate) size: u64,
    /// The tiles above level 0 are not checked.
    pub(crate) is_above_left: bool,
    /// It was said that this takes too long.
    pub(crate) is_late: bool,
    /// The anchor files, each with the length of the part that is not read.
    pub(crate) anchors: Vec<(PathBuf, u64)>,
}

impl Rest {
    pub(crate) const fn is_empty(&self) -> bool {
        self.tiles == 0 && !self.is_above_left && self.anchors.is_empty()
    }

    /// Checks everything that is left. `go_on` is asked after each small part.
    fn check(
        &mut self,
        log: &Checked,
        numbers: &LogNumbers,
        go_on: impl Fn() -> bool,
    ) -> Result<(), Error> {
        let db = store::open_to_read(&log.directory.join(files::DATABASE))?;
        let mut scan = Scan::new(&db, &log.name, self.size)?;
        while self.tiles > 0 {
            {
                let (mut store, now) = (log.store.lock()?, now()?);
                store.set_checked(Some(self.tiles), now)?;
                self.is_late = self.is_late || warn(store.progress(), now);
            }
            let part = self.tiles.saturating_sub(PART);
            for number in (part..self.tiles).rev() {
                let start = Instant::now();
                scan.entries(number)?;
                numbers.set_unchecked(number * HASHES);
                // Half of the time is left to the others.
                std::thread::sleep(start.elapsed());
                if !go_on() {
                    return Ok(());
                }
            }
            self.tiles = part;
        }
        log.store.lock()?.set_checked(Some(0), now()?)?;
        if self.is_above_left {
            scan.above()?;
            self.is_above_left = false;
        }
        for (path, end) in &self.anchors {
            anchor::compare_older(path, *end, store::roots(&db)?, self.size)?;
        }
        log.store.lock()?.set_checked(None, now()?)
    }
}

/// Says that the check does not come to its end, if that is so.
fn warn(progress: Progress, now: u64) -> bool {
    let is_late = progress.starts > MANY_STARTS || now.saturating_sub(progress.since) > LONG;
    if is_late {
        eprintln!(
            "CHECK UNFINISHED: the service compares old entries while it runs. After {} days and \
             {} starts it has still to compare {}. Let it run longer, or start it once with \
             --check-all.",
            now.saturating_sub(progress.since) / (24 * 3600),
            progress.starts,
            progress.left.unwrap_or(0) * HASHES
        );
    }
    is_late
}

/// The log whose older part is checked.
pub(crate) struct Checked {
    pub(crate) directory: PathBuf,
    pub(crate) name: String,
    pub(crate) store: Arc<SharedStore>,
}

/// The check of the older part while the service runs. If something is wrong the
/// log is used no more, and the next start reads all of it first.
#[derive(Debug)]
pub(crate) struct Background {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Background {
    pub(crate) fn start(
        mut rest: Rest,
        log: Checked,
        numbers: Arc<LogNumbers>,
        published: Arc<Published>,
    ) -> Result<Self, Error> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let work = move || {
            let go_on = || !stopped.load(Ordering::Relaxed) && published.failure().is_none();
            run(&mut rest, &log, &numbers, &published, go_on);
        };
        let thread = std::thread::Builder::new().name("log-check".to_owned()).spawn(work);
        let thread = thread.map_err(|error| Error::new(format!("threads: {error}")))?;
        Ok(Self { stop, thread: Some(thread) })
    }
}

/// Checks what is left, until that is done or `go_on` says no.
fn run(
    rest: &mut Rest,
    log: &Checked,
    numbers: &LogNumbers,
    published: &Published,
    go_on: impl Fn() -> bool,
) {
    while let Err(error) = rest.check(log, numbers, &go_on) {
        match error.kind() {
            ErrorKind::Unreadable => {}
            // Whoever met that error first has said so, and the service ends.
            ErrorKind::Stopped => return,
            _ => {
                note_damage(&log.directory, &error);
                return published.fail(error);
            }
        }
        eprintln!(
            "CHECK: {error}. The check of the older entries goes on in a minute; this says \
             nothing about them."
        );
        let start = Instant::now();
        while start.elapsed() < PAUSE {
            std::thread::sleep(Duration::from_millis(100));
            if !go_on() {
                return;
            }
        }
    }
}

/// Lets the next start read everything first.
fn note_damage(directory: &Path, error: &Error) {
    let path = directory.join(files::DAMAGE);
    if let Err(why) = files::replace(&path, &format!("{error}\n")) {
        // It is in the part that the check was in, and a start reads that part.
        eprintln!(
            "DAMAGE: {error}. This cannot be written down: {why}. The next start reads that part \
             of the log first."
        );
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rusqlite::params;
    use scitt::key::KeyType;
    use scitt::signer::SigningKey;

    use super::*;
    use crate::checkpoint::{Role, Signer};
    use crate::reader::States;
    use crate::state::{Known, Seal};
    use crate::store::{Entry, Maker, New, Store};
    use crate::{
        Change, KeyChanges, PolicyChanges, Service, Setup, WitnessAccess, apply_with_wrong_times,
        init, next_keys, next_policy, read_private_key, sign_change,
    };

    const SIZE: u64 = 1400;

    /// A log with entries over six tiles. The statements are no statements: a
    /// start compares their hashes only.
    struct Log(PathBuf);

    impl Log {
        fn new(name: &str) -> Self {
            let name = format!("scitt-server-scan-{}-{name}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
            let setup = Setup::new("https://log.example");
            let setup = setup.issuer("urn:x", key.public_key().clone());
            init(&path, &setup).expect("a log");
            let changes = PolicyChanges::default().issuer("urn:y", key.public_key().clone());
            let policy = next_policy(&path, &changes).expect("the next policy");
            change(&path, Change::Policy, &policy);
            let mut store = Store::open(&path.join(files::DATABASE)).expect("the log");
            let anchor = store.anchor_path().expect("a path");
            assert_eq!(store.confirm(&anchor, false, true), Ok(()));
            let rules = store.rules().expect("the rules");
            let keys = &rules.keys.checkpoint;
            let signer = Signer::read(Role::Log, &path, rules.policy.origin(), keys, None);
            let signer = signer.expect("the keys");
            let entry = |index: u64| {
                let statement = index.to_be_bytes().to_vec();
                let id = HashAlgorithm::Sha256.digest(&statement).try_into().expect("a hash");
                Entry {
                    index,
                    id,
                    time: 1_900_000_000,
                    statement,
                    classical: index.is_multiple_of(2),
                }
            };
            let entries: Vec<Entry> = (3..SIZE).map(entry).collect();
            let (first, more) = entries.split_at(299);
            for part in std::iter::once(first).chain(more.chunks(300)) {
                store.append(part, Maker::Issuer, &signer).expect("a commit");
            }
            Self(path)
        }

        fn change(&self, sql: &str) {
            let db = Connection::open(self.0.join(files::DATABASE)).expect("the database");
            db.execute(sql, params![]).expect(sql);
        }

        /// Opens it, and waits until every entry is checked.
        fn open(&self) -> Result<Service, Error> {
            let service = Service::start(&self.0, None, HASHES)?;
            assert!(service.failure().is_some() || service.size() == Ok(SIZE), "it runs");
            for _ in 0..1000 {
                if service.failure().is_some() || service.unchecked() == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(service)
        }
    }

    /// Puts a statement of the operator into the log, whose entries are of 2030.
    fn change(path: &Path, change: Change, json: &str) {
        let key = read_private_key(&path.join(files::OPERATOR_KEY)).expect("the operator key");
        let signed = sign_change(change, json.as_bytes(), &key).expect("a statement");
        let access = WitnessAccess::default();
        apply_with_wrong_times(path, None, &access, change, signed.statement())
            .expect("it is the next one");
    }

    impl Drop for Log {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
            let _ = std::fs::remove_file(self.0.with_added_extension("anchor"));
        }
    }

    /// SRV-308: what a start leaves out is found while the service runs, and
    /// then no start goes on before the log is right again.
    #[test]
    fn damage_in_an_old_entry_stops_the_service() {
        let log = Log::new("old");
        assert_eq!(log.open().expect("a log").failure(), None);
        log.change("UPDATE entry SET statement = x'00' WHERE number = 300");
        let service = log.open().expect("the start does not read that one");
        let error = service.failure().expect("it is found").to_string();
        assert!(error.contains("entry 300"), "{error}");
        assert!(service.statement(&[0; 32]).is_err(), "nothing is read");
        drop(service);
        let text = std::fs::read_to_string(log.0.join(files::DAMAGE)).expect("the file");
        assert!(text.contains("entry 300"), "it is written down: {text}");
        let error = log.open().map(|_| ()).expect_err("not before it is right");
        assert!(error.to_string().contains("entry 300"), "{error}");
        // Also if the file could not be written: the check goes on where it was.
        std::fs::remove_file(log.0.join(files::DAMAGE)).expect("the file");
        let error = log.open().map(|_| ()).expect_err("the same");
        assert!(error.to_string().contains("entry 300"), "{error}");

        log.change("UPDATE entry SET statement = x'000000000000012c' WHERE number = 300");
        let service = log.open().expect("it is right again");
        assert_eq!((service.failure(), service.unchecked()), (None, 0));
    }

    /// The entries are older than those that a start reads. Nothing but the record
    /// says that these rows are wrong.
    #[test]
    fn a_start_believes_no_table_that_somebody_changed() {
        let log = Log::new("tables");
        drop(log.open().expect("a log"));
        for (harm, why) in [
            ("DELETE FROM own WHERE number = 2", "the list of the statements"),
            ("INSERT INTO own VALUES (400)", ""),
            ("UPDATE own SET number = 400 WHERE number = 2", ""),
            ("INSERT INTO restored VALUES (302)", "list of restored"),
            ("UPDATE log SET url = 'https://other.example'", "address of the service"),
            ("UPDATE log SET anchor = '/tmp/other'", "path of the anchor file"),
            ("UPDATE entry SET time = 1900000001 WHERE number = 1399", "time of the newest"),
        ] {
            let database = log.0.join(files::DATABASE);
            let kept = std::fs::read(&database).expect("the database");
            log.change(harm);
            let error = log.open().map(|_| ()).expect_err(harm).to_string();
            assert!(error.contains(why), "{harm}: {error}");
            std::fs::write(&database, kept).expect("the database");
        }
        assert_eq!(log.open().expect("it is right again").failure(), None);
    }

    fn store_of(log: &Log) -> (Store, crate::policy::Rules, Known) {
        let mut store = Store::open(&log.0.join(files::DATABASE)).expect("the log");
        let rules = store.rules().expect("the rules");
        let mut keys = files::PrivateKeys::read(&log.0, "checkpoint-key").expect("the keys");
        let key = keys.take(rules.keys.checkpoint[0].key()).expect("the key");
        let seal = Seal::new(&key, rules.policy.name()).expect("a key").expect("a seed");
        let known = store.begin(Some(seal), rules.policy.name()).expect("the tables");
        (store, rules, known)
    }

    /// An older record, no record and one of somebody else say nothing.
    #[test]
    fn a_start_believes_the_record_of_the_newest_checkpoint_alone() {
        let log = Log::new("record");
        let reason = |log: &Log| match store_of(log).2 {
            Known::Record => String::new(),
            Known::Nothing(why) => why,
        };
        assert!(reason(&log).contains("another state"), "entries came without a record");
        drop(log.open().expect("a log"));
        assert_eq!(reason(&log), "");
        log.change("CREATE TABLE before AS SELECT * FROM state");
        let next = next_keys(&log.0, &KeyChanges::default()).expect("the next keys");
        change(&log.0, Change::Keys, next.json());
        assert_eq!(reason(&log), "", "a change of the service writes it too");
        log.change("CREATE TABLE after AS SELECT * FROM state");
        for (harm, why) in [
            ("INSERT OR REPLACE INTO state SELECT * FROM before", "another state"),
            ("UPDATE state SET tag = zeroblob(32)", "did not write"),
            ("UPDATE state SET tag = x''", "did not write"),
            ("UPDATE state SET record = CAST(replace(record, '1', '2') AS BLOB)", "did not write"),
            ("DELETE FROM state", "no record"),
        ] {
            log.change(harm);
            assert!(reason(&log).contains(why), "{harm}: {}", reason(&log));
            // A list of restored checkpoints can be missing too, so an anchor file
            // that is behind confirms nothing.
            let anchor = log.0.with_added_extension("anchor");
            let whole = std::fs::read_to_string(&anchor).expect("the anchor file");
            let (before, _) = whole.trim_end().rsplit_once('\n').expect("two lines");
            std::fs::write(&anchor, format!("{before}\n")).expect("the anchor file");
            let service = Service::start(&log.0, None, HASHES).expect("it reads every entry");
            assert!(service.read_only().is_some(), "{harm}");
            assert_eq!(service.unchecked(), 0, "{harm}: every entry was compared");
            drop(service);
            std::fs::write(&anchor, whole).expect("the anchor file");
            log.change("INSERT OR REPLACE INTO state SELECT * FROM after");
        }
        assert_eq!(reason(&log), "", "it is right again");
    }

    /// SRV-705: a backup does not say what was compared in the log that it is of.
    #[test]
    fn the_first_start_of_a_backup_compares_every_entry() {
        let log = Log::new("backup");
        drop(log.open().expect("a log"));
        let copy = Log(log.0.with_added_extension("copy"));
        crate::backup(&log.0, &copy.0).expect("a backup");
        for file in log.0.read_dir().expect("the files") {
            let file = file.expect("a file").path();
            if file.extension() == Some("pem".as_ref()) {
                let name = file.file_name().expect("a name");
                std::fs::copy(&file, copy.0.join(name)).expect("a key");
            }
        }
        let start = || Service::start(&copy.0, None, HASHES);
        copy.change("UPDATE entry SET statement = x'00' WHERE number = 300");
        let error = start().map(|_| ()).expect_err("an old entry is wrong").to_string();
        assert!(error.contains("entry 300"), "{error}");
        copy.change("UPDATE entry SET statement = x'000000000000012c' WHERE number = 300");
        let service = start().expect("it is right");
        assert_eq!((service.failure(), service.unchecked()), (None, 0));
        drop(service);
        assert_eq!(store_of(&copy).2, Known::Record, "from now on it has its own");
        assert_eq!(store_of(&log).2, Known::Record, "and the log kept its own");
    }

    /// Old files with their record and their checkpoint are a rollback. The anchor
    /// file finds that, and not the record.
    #[test]
    fn the_record_does_not_confirm_an_old_log() {
        let log = Log::new("rollback");
        drop(log.open().expect("a log"));
        let old = std::fs::read(log.0.join(files::DATABASE)).expect("the database");
        for _ in 0..2 {
            let next = next_keys(&log.0, &KeyChanges::default()).expect("the next keys");
            change(&log.0, Change::Keys, next.json());
        }
        std::fs::write(log.0.join(files::DATABASE), old).expect("the database");
        assert_eq!(store_of(&log).2, Known::Record);
        let service = Service::start(&log.0, None, HASHES).expect("it can be read");
        assert!(service.read_only().is_some());
    }

    #[test]
    fn the_check_goes_on_after_a_restart() {
        let log = Log::new("resume");
        drop(log.open().expect("a log"));
        let anchor = log.0.with_added_extension("anchor");
        let start = |now| {
            let (mut store, rules, known) = store_of(&log);
            assert_eq!(known, Known::Record);
            let rest = store.check(&rules, HASHES, now).expect("a log that is right");
            assert_eq!(store.confirm(&anchor, false, true), Ok(()));
            store.convert().expect("the record is written");
            (rest.tiles, store)
        };
        let (left, store) = start(100);
        assert_eq!((left, store.progress().starts), (5, 1), "all but the newest tile");
        assert!(store.progress().complete > 0, "from the first start");
        drop(store);
        // Each start does one part, so they come to an end by themselves.
        let (left, mut store) = start(200);
        assert_eq!((left, store.progress().starts, store.progress().since), (4, 2, 100));
        store.set_checked(Some(2), 300).expect("the check beside the service");
        drop(store);
        let (left, mut store) = start(400);
        assert_eq!((left, store.progress().starts), (1, 3));
        store.set_checked(None, 500).expect("it is at the end");
        assert_eq!((store.progress().left, store.progress().complete), (None, 500));
        drop(store);
        let (left, store) = start(600);
        assert_eq!((left, store.progress().starts, store.progress().since), (5, 1, 600));
        let progress =
            Progress { left: Some(5), since: 600, starts: 1, complete: 500, knows_clock: true };
        assert!(!warn(progress, 600 + LONG));
        assert!(warn(progress, 601 + LONG), "after a week");
        assert!(warn(Progress { starts: 4, ..progress }, 600), "after three starts");
        assert_eq!(store.size(), SIZE);
    }

    #[test]
    fn nothing_is_written_after_damage_was_found() {
        let log = Log::new("stopped");
        let (mut store, rules, _) = store_of(&log);
        let anchor = log.0.with_added_extension("anchor");
        assert_eq!(store.confirm(&anchor, false, true), Ok(()));
        store.published().fail(Error::new("entry 300 is wrong"));
        let keys = &rules.keys.checkpoint;
        let signer = Signer::read(Role::Log, &log.0, rules.policy.origin(), keys, None);
        let new = New { id: [1; 32], statement: vec![1], classical: false, certificates: None };
        let error = store.register(vec![new], 1, &signer.expect("the keys"));
        assert_eq!(error, Err(Error::new("entry 300 is wrong")));
        drop(store);
        assert_eq!(store_of(&log).0.size(), SIZE);
    }

    /// The disk is full, and a write fails while the check goes on. That is no
    /// damage, and the next start goes on where the check was.
    #[test]
    fn a_failed_write_is_no_damage() {
        let log = Log::new("full");
        drop(log.open().expect("a log"));
        let (mut store, rules, _) = store_of(&log);
        let mut rest = store.check(&rules, HASHES, 100).expect("a log that is right");
        let anchor = log.0.with_added_extension("anchor");
        assert_eq!(store.confirm(&anchor, false, true), Ok(()));
        store.convert().expect("the record is written");
        store.fill_disk();
        let keys = &rules.keys.checkpoint;
        let signer = Signer::read(Role::Log, &log.0, rules.policy.origin(), keys, None);
        let statement = vec![1; 1 << 20];
        let new = New { id: [1; 32], statement, classical: false, certificates: None };
        let full = store.register(vec![new], 1, &signer.expect("the keys")).expect_err("no room");
        assert_eq!(full.kind(), ErrorKind::Unreadable, "{full}");
        let (numbers, published) = (store.numbers(), store.published());
        let (directory, name) = (log.0.clone(), rules.policy.name().to_owned());
        let checked = Checked { directory, name, store: Arc::new(SharedStore::new(store)) };
        let error = rest.check(&checked, &numbers, || true).expect_err("the log is not used");
        assert_eq!(error.kind(), ErrorKind::Stopped, "{error}");
        run(&mut rest, &checked, &numbers, &published, || true);
        assert_eq!(published.failure(), None);
        assert!(!log.0.join(files::DAMAGE).exists(), "nothing is noted");
        drop(checked);
        let (store, _, known) = store_of(&log);
        assert_eq!((known, store.size()), (Known::Record, SIZE), "no full check");
    }

    /// Nobody registers anything, and the witnesses are asked after the start.
    #[test]
    fn a_quiet_log_with_witnesses_has_a_record() {
        let log = Log::new("quiet");
        let (mut store, rules, known) = store_of(&log);
        assert_ne!(known, Known::Record);
        let _rest = store.check(&rules, u64::MAX, 100).expect("a log that is right");
        let anchor = log.0.with_added_extension("anchor");
        assert_eq!(store.confirm(&anchor, true, true), Ok(()));
        store.convert().expect("it waits for the witnesses");
        drop(store);
        let (mut store, rules, known) = store_of(&log);
        assert_ne!(known, Known::Record, "nothing is written before they are asked");
        let _rest = store.check(&rules, u64::MAX, 100).expect("a log that is right");
        assert_eq!(store.confirm(&anchor, true, true), Ok(()));
        assert_eq!(store.settle(&anchor, Ok(())), Ok(()));
        drop(store);
        assert_eq!(store_of(&log).2, Known::Record);
    }

    #[test]
    fn a_log_of_a_development_version_is_named() {
        let log = Log::new("development");
        log.change("DROP TABLE state");
        let error = log.open().map(|_| ()).expect_err("no table").to_string();
        assert!(error.contains("a development version"), "{error}");
    }

    /// Another state of the disk is no damage.
    #[test]
    fn a_file_that_cannot_be_read_is_no_damage() {
        let missing = Path::new("/there-is-no-such-directory/log.sqlite");
        let error = store::open_to_read(missing).expect_err("no file");
        assert_eq!(error.kind(), ErrorKind::Unreadable);
        let file = std::env::temp_dir().join(format!("scitt-server-junk-{}", std::process::id()));
        std::fs::write(&file, [7; 4096]).expect("a file");
        let error = store::open_to_read(&file).expect_err("no database");
        assert_eq!(error.kind(), ErrorKind::Other);
        std::fs::remove_file(&file).expect("the file");
    }

    /// A tile that a start does not read. No receipt is signed over it, also
    /// before the check has come to it.
    #[test]
    fn no_receipt_rests_on_a_wrong_tile() {
        let log = Log::new("tile");
        drop(log.open().expect("a log"));
        let hashes: Vec<u8> = {
            let db = Connection::open(log.0.join(files::DATABASE)).expect("the database");
            tiles::load(&db, (0, 1)).expect("the database").expect("a tile")
        };
        let mut wrong = hashes.clone();
        wrong[0] ^= 1;
        let db = Connection::open(log.0.join(files::DATABASE)).expect("the database");
        let sql = "UPDATE tile SET hashes = ?1 WHERE level = 0 AND number = 1";
        assert_eq!(db.execute(sql, [&wrong]), Ok(1));
        let store = Store::open(&log.0.join(files::DATABASE)).expect("the log");
        let readers =
            crate::reader::Readers::new(&log.0.join(files::DATABASE), store.published(), false);
        let id = |index: u64| -> Hash {
            HashAlgorithm::Sha256.digest(&index.to_be_bytes()).try_into().expect("a hash")
        };
        let state = store.published().get().expect("a state");
        assert!(readers.proof(state, 700, &id(700)).is_ok(), "another tile");
        let error = readers.proof(state, 257, &id(257)).expect_err("a wrong neighbour");
        assert!(error.to_string().contains("entry 257"), "{error}");
        drop((readers, store));
        let service = log.open().expect("it opens");
        let error = service.failure().expect("it is found").to_string();
        assert!(error.contains("tile 1 of level 0"), "{error}");
    }

    /// The writer says what is out; the database can have more.
    #[test]
    fn nothing_is_read_before_it_is_published() {
        let log = Log::new("published");
        let store = Store::open(&log.0.join(files::DATABASE)).expect("the log");
        let whole = store.published().get().expect("a state");
        let roots = store::roots(store_db(&log)).expect("a query")(302);
        assert!(roots.expect("the database").is_some(), "a checkpoint of 302 entries");
        let root = tiles::Tree::new(store_db(&log), 302).root().expect("a root");
        let old = Arc::new(Published::new(crate::reader::State { size: 302, root }));
        let readers =
            crate::reader::Readers::new(&log.0.join(files::DATABASE), Arc::clone(&old), false);
        let id = |index: u64| -> Hash {
            HashAlgorithm::Sha256.digest(&index.to_be_bytes()).try_into().expect("a hash")
        };
        let request = |path| tiles::Request::read(path).expect("a tile");
        let seen = |readers: &crate::reader::Readers| {
            (
                readers.proof(old.get().expect("a state"), 301, &id(301)).is_ok(),
                readers.statements(1).expect("the database").map(|(_, full)| full),
                readers.checkpoint(Some(602)).expect("the database").is_some(),
                readers.tile(&request("0/001.p/46")).expect("the database").is_some(),
                readers.tile(&request("0/001.p/47")).expect("the database").is_some(),
                readers.tile(&request("entries/001")).expect("the database").is_some(),
            )
        };
        assert_eq!(
            seen(&readers),
            (true, Some(false), false, true, false, false),
            "at 302 entries"
        );
        old.set(States { newest: whole, witnessed: Some(whole), released: Some(whole) })
            .expect("the newer state");
        assert_eq!(seen(&readers), (true, Some(true), true, true, true, true), "at the end");
        old.fail(Error::new("a failed write"));
        assert!(readers.checkpoint(None).is_err(), "and nothing after a failure");
    }

    /// A connection that lives as long as the test.
    fn store_db(log: &Log) -> &'static Connection {
        let db = store::open_to_read(&log.0.join(files::DATABASE)).expect("the database");
        Box::leak(Box::new(db))
    }
}
