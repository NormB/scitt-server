// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The log in its SQLite file: the entries in order, the tiles of the tree, and
//! a signed checkpoint for each commit.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};
use rustix::fs::{Access, access};
use scitt::certificate::CertificatePath;
use scitt::checkpoint::{Cosignature, KeyLine, SignedCheckpoint, VerifiedCheckpoint};
use scitt::log_proof::LogProof;
use scitt::policy::Policy as WitnessPolicy;
use scitt::statement::{CoseStatement, HashAlgorithm, Statement};
use scitt::tree::{Hash, MAX_SIZE, leaf_hash};

use crate::anchor::{Anchor, Finding};
use crate::batch::Place;
use crate::checkpoint::{self, Signer};
use crate::metrics::LogNumbers;
use crate::policy::{Era, Rules};
use crate::reader::{Published, State, States};
use crate::scan::{self, Rest, Scan};
use crate::state::{Kept, Known, Progress, Seal};
use crate::tiles::{self, HASHES, Tree};
use crate::{Error, ErrorKind, Refusal};

/// Marks a file as one of this program: "scit".
const APPLICATION_ID: i32 = 0x7363_6974;
/// The format of the tables. A program refuses a newer one.
const FORMAT: i32 = 7;
/// The format of 0.1.0, which can be read as it is. Before something is written,
/// [`convert`] makes the newer one of it.
const OLDEST_FORMAT: i32 = 6;

/// After about how many pages the write-ahead log is moved into the database:
/// 64 MiB. A page that many commits change is then written there once.
const MAX_JOURNAL_PAGES: u64 = 16_384;
const PAGE_LEN: usize = 4096;

/// Memory for pages of the database in the connection that writes, in KiB. Each
/// new entry changes a page of the index at a place that nobody can foresee.
const WRITER_CACHE_KIB: u32 = 65_536;

/// The longest statement in the log. Those of issuers are shorter by the
/// policy; a policy can be long, because a key for ML-DSA has 2 KB.
const MAX_STORED_LEN: usize = 4 << 20;

/// Reads a statement of the log, or one of the service that is to be added.
pub(crate) fn read_stored(statement: &[u8]) -> Result<Statement, Error> {
    Ok(Statement::read_within(statement, MAX_STORED_LEN)?)
}

/// The identifier of a statement in the form in which it is stored.
pub(crate) fn hash_of(statement: &[u8]) -> Hash {
    let mut hash = [0; 32];
    hash.copy_from_slice(&HashAlgorithm::Sha256.digest(statement));
    hash
}

pub(crate) const TABLES: &str = "
    CREATE TABLE entry (
        number INTEGER PRIMARY KEY,
        id BLOB NOT NULL UNIQUE,
        time INTEGER NOT NULL,
        statement BLOB NOT NULL,
        classical INTEGER NOT NULL CHECK (classical IN (0, 1))
    ) STRICT;
    CREATE TABLE log (
        only INTEGER PRIMARY KEY CHECK (only = 1),
        url TEXT NOT NULL,
        anchor TEXT NOT NULL
    ) STRICT;
    CREATE TABLE own (
        number INTEGER PRIMARY KEY REFERENCES entry (number)
    ) STRICT;
    CREATE TABLE checkpoint (
        size INTEGER PRIMARY KEY,
        note BLOB NOT NULL
    ) STRICT;
";

/// All tables that format 6 does not have.
///
/// `cosigned` has the size of the last checkpoint that each witness signed, by
/// its key line, and `quorum` that of the last one that enough of them signed.
/// The signatures are in the checkpoints. The tables say where they are, so that
/// a start does not search for them.
///
/// `restored` has the size of each checkpoint up to which `restore` brought the
/// entries. A crash leaves an anchor file one commit behind, and that is not so for
/// one that ends before such a checkpoint.
///
/// `state` has what the service says to itself about all this, with a MAC: see
/// [`Kept`]. Each commit writes it again.
const NEW_IN_7: &str = "
    CREATE TABLE cosigned (
        key TEXT PRIMARY KEY,
        size INTEGER NOT NULL REFERENCES checkpoint (size)
    ) STRICT;
    CREATE TABLE quorum (
        only INTEGER PRIMARY KEY CHECK (only = 1),
        size INTEGER NOT NULL REFERENCES checkpoint (size)
    ) STRICT;
    CREATE TABLE restored (
        size INTEGER PRIMARY KEY REFERENCES checkpoint (size)
    ) STRICT;
    CREATE TABLE state (
        only INTEGER PRIMARY KEY CHECK (only = 1),
        record BLOB NOT NULL,
        tag BLOB NOT NULL
    ) STRICT;
";

/// One entry of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) index: u64,
    pub(crate) id: Hash,
    /// The time of registration, in seconds since 1970.
    pub(crate) time: u64,
    /// The registered form.
    pub(crate) statement: Vec<u8>,
    /// The issuer signed with a classical algorithm.
    pub(crate) classical: bool,
}

/// What a request for registration brings.
#[derive(Debug)]
pub(crate) struct New {
    pub(crate) id: Hash,
    pub(crate) statement: Vec<u8>,
    pub(crate) classical: bool,
    /// The certificates by which its issuer is known.
    pub(crate) certificates: Option<CertificatePath>,
}

/// What the anchor file and the witnesses say about the log. It registers only
/// if it is [`Confirmed`](Self::Confirmed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    Confirmed,
    /// The witnesses have not been asked yet whether they know a newer state.
    /// This has the reason why the anchor file does not confirm the log, if it
    /// does not.
    Unasked(Option<String>),
    /// Nothing knows the newest state. An operator can go on.
    Unconfirmed(String),
    /// The anchor file or a witness knows a state that this log does not have.
    /// Nobody can go on.
    Contradicted(String),
}

impl Standing {
    /// Why nothing is registered.
    pub(crate) fn read_only(&self) -> Option<&str> {
        match self {
            Self::Confirmed => None,
            Self::Unasked(_) => Some("the witnesses have not been asked yet for what they know"),
            Self::Unconfirmed(why) | Self::Contradicted(why) => Some(why),
        }
    }

    /// Refuses a registration if the log is read-only.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        if self.read_only().is_none() {
            return Ok(());
        }
        let detail = "read-only: nothing confirms that this is the newest state of the log";
        // The witnesses answer in seconds.
        let is_soon = matches!(self, Self::Unasked(_));
        Err(if is_soon {
            Refusal::new(503, "Service Unavailable", detail)
        } else {
            Refusal::read_only(detail)
        })
    }
}

/// How far the time of a witness can be from that of the log, in seconds.
const MAX_CLOCK_DIFFERENCE: u64 = 3600;

/// The witnesses of the policy, and what they have signed.
#[derive(Debug)]
struct Quorum {
    policy: WitnessPolicy,
    /// The keys of all witnesses.
    keys: Vec<KeyLine>,
    /// The key of the log for ML-DSA, which never changes.
    log: KeyLine,
    /// False if the policy asks for nobody's signature.
    is_needed: bool,
    /// The newest checkpoint that enough of them have signed.
    newest: Option<State>,
    /// The size of the last checkpoint that each signed, by its key line.
    last: HashMap<String, u64>,
    /// If receipts wait for witnesses.
    waits: Option<Waits>,
}

/// For what receipts are given although the witnesses of now have not signed it.
#[derive(Debug, Clone, Copy)]
struct Waits {
    /// The last checkpoint from before receipts had to wait.
    before: Option<State>,
    /// The newest checkpoint that had a quorum since, whoever had to sign it then.
    signed: Option<State>,
}

/// Who makes an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Maker {
    Issuer,
    /// The service itself: a statement that changes the rules.
    Own,
}

pub(crate) fn entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        index: row.get(0)?,
        id: row.get(1)?,
        time: row.get(2)?,
        statement: row.get(3)?,
        classical: row.get(4)?,
    })
}

/// What the service has as the proof file of an entry.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EntryProof {
    /// The file.
    Found(Box<LogProof>),
    /// The entry is there, and no checkpoint that enough witnesses signed covers
    /// it yet.
    NotYet,
    /// There is no such entry.
    NoEntry,
    /// The entry is there, and the checkpoint is not, or cannot be read. The
    /// rest of the log can be good.
    Damaged(String),
}

/// A log that is open for writing.
#[derive(Debug)]
pub(crate) struct Store {
    db: Connection,
    size: u64,
    root: Hash,
    /// The time of the newest entry.
    last_time: u64,
    /// About how many pages the write-ahead log has.
    in_journal: u64,
    /// A write failed, and nobody knows what is on the disk.
    failed: bool,
    /// The anchor file, if there is one. It is kept, and so locked, also when
    /// it does not confirm the log.
    anchor: Option<Anchor>,
    /// The one that the log was made with, if that is another.
    first_anchor: Option<Anchor>,
    /// The anchor file knows the newest state and cannot get new lines. No
    /// witness can help then.
    anchor_fails: bool,
    /// Why the anchor file does not confirm the log.
    unknown: Option<String>,
    /// Changed only by whoever has the store. The service reads it without.
    standing: Arc<Mutex<Standing>>,
    quorum: Option<Quorum>,
    /// The record of the service about its log. A service has it from the start on.
    kept: Option<Kept>,
    /// The record does not say which checkpoints `restore` brought.
    is_restored_unknown: bool,
    numbers: Arc<LogNumbers>,
    /// What others may read.
    published: Arc<Published>,
}

impl Store {
    /// Makes the file of a new log with its first entries, all or nothing.
    pub(crate) fn create(
        path: &Path,
        url: &str,
        anchor: &Path,
        entries: &[Entry],
        signer: &Signer,
    ) -> Result<(), Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(path, flags)?;
        configure(&db)?;
        let transaction = db.transaction()?;
        create_tables(&transaction, url, anchor)?;
        let (size, root) = add(&transaction, 0, entries, Maker::Own, signer)?;
        transaction.commit()?;
        Anchor::create(anchor)?.add(size, &root, entries.last().map_or(0, |entry| entry.time))?;
        db.close().map_err(|(_, error)| error.into())
    }

    /// Opens a log. [`check`](Self::check) comes next. One of an older format
    /// stays as it is until something is written.
    pub(crate) fn open(path: &Path) -> Result<Self, Error> {
        let db = open_to_write(path)?;
        let page_cache = format!("PRAGMA cache_size = -{WRITER_CACHE_KIB}");
        db.execute_batch(&page_cache)?;
        // Their numbers have no gap: the check looks at each.
        let sql = "SELECT number + 1, time FROM entry ORDER BY number DESC LIMIT 1";
        let newest = db.query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
        let (size, last_time) = newest.unwrap_or_default();
        let root = Tree::new(&db, size).root()?;
        let numbers = Arc::new(LogNumbers::default());
        numbers.add_entries(size, 0);
        numbers.set_newest_time(last_time);
        Ok(Self {
            db,
            size,
            root,
            last_time,
            in_journal: 0,
            failed: false,
            anchor: None,
            first_anchor: None,
            anchor_fails: false,
            unknown: None,
            standing: Arc::new(Mutex::new(Standing::Unasked(None))),
            quorum: None,
            kept: None,
            is_restored_unknown: false,
            numbers,
            published: Arc::new(Published::new(State { size, root })),
        })
    }

    /// Reads the record of the service about the log `name`. This is before
    /// [`check`](Self::check): without a record every entry has to be compared,
    /// because nothing else says that the list of the statements of the service,
    /// and so the policy, is whole.
    pub(crate) fn begin(&mut self, seal: Option<Seal>, name: &str) -> Result<Known, Error> {
        let (mut kept, known) = Kept::read(&self.db, seal, name, self.state(), self.last_time)?;
        self.is_restored_unknown =
            known != Known::Record && kept.has_key() && has_format_7(&self.db)?;
        // Without a record nobody knows which version it was, but for the oldest format.
        if known != Known::Record && has_format_7(&self.db)? {
            kept.set_progress(Progress { knows_clock: true, ..kept.progress() });
        }
        self.kept = Some(kept);
        Ok(known)
    }

    /// Checks everything but the signatures of issuers: that each statement has
    /// its identifier, that the entries give the tiles and the newest
    /// checkpoint, and that `rules` come from all statements of the service.
    ///
    /// Of a log with more than `most` entries it reads about that many, the
    /// newest. The rest is what it returns. If an earlier service has begun with
    /// that, this goes on where it was, and reads the next part too: if that one
    /// ended because of damage, the damage is there.
    pub(crate) fn check(&mut self, rules: &Rules, most: u64, now: u64) -> Result<Rest, Error> {
        let mut scan = Scan::new(&self.db, rules.policy.name(), self.size)?;
        scan.ends()?;
        let newest = checkpoint_of(&self.db, None)?;
        let newest = newest.ok_or_else(|| Error::new("the log has no checkpoint"))?;
        let own_is_newest = || -> Result<bool, Error> {
            let sql = "SELECT max(number) FROM own";
            let last: Option<u64> = self.db.query_row(sql, [], |row| row.get(0))?;
            Ok(last.is_some_and(|last| last + 1 == self.size))
        };
        let leaving = rules.leaving.as_ref();
        let leaving = if own_is_newest()? { leaving } else { None };
        let State { size, root } = self.published.get()?;
        if checkpoint::verify_stored(&newest, &rules.keys.checkpoint, leaving)? != (size, root) {
            return Err(Error::new("the entries do not give the newest checkpoint"));
        }
        let tiles = size.div_ceil(HASHES);
        let first = if size > most { tiles.saturating_sub(most.div_ceil(HASHES)) } else { 0 };
        for number in first..tiles {
            scan.entries(number)?;
        }
        let mut progress = self.progress();
        let mut left = first;
        if first == 0 {
            scan.above()?;
        } else if let Some(before) = progress.left {
            let from = before.min(first);
            left = from.saturating_sub(scan::PART);
            for number in left..from {
                scan.entries(number)?;
            }
            progress.starts = progress.starts.saturating_add(1);
        } else {
            (progress.since, progress.starts) = (now, 1);
        }
        // An earlier service was at the end of its check.
        let is_above_left = left > 0;
        if first > 0 && !is_above_left {
            scan.above()?;
        }
        progress.left = Some(left);
        let classical = scan.classical();
        drop(scan);
        let kept = self.kept.as_mut();
        let classical = kept.map_or(classical, |kept| {
            if first == 0 {
                kept.set_classical(classical);
            }
            kept.set_progress(progress);
            kept.classical()
        });
        self.numbers.set_checked(left * HASHES, classical);
        self.numbers.set_complete_check(progress.complete);
        Ok(Rest { tiles: left, size, is_above_left, is_late: false, anchors: Vec::new() })
    }

    /// Whether a version kept this log that wrote down no good time of its clock.
    pub(crate) fn is_from_before_clock(&self) -> bool {
        self.kept.as_ref().is_some_and(|kept| !kept.progress().knows_clock)
    }

    /// From now on this log has a good time to compare with.
    pub(crate) fn knows_clock(&mut self) -> Result<(), Error> {
        self.usable()?;
        let Some(kept) = &mut self.kept else { return Ok(()) };
        kept.set_progress(Progress { knows_clock: true, ..kept.progress() });
        self.write_record()
    }

    /// The check has come to this: only the tiles before `left` wait, or nothing.
    /// It is written down with the next commit, or at once if the log can be
    /// written.
    pub(crate) fn set_checked(&mut self, left: Option<u64>, now: u64) -> Result<(), Error> {
        self.usable()?;
        let Some(kept) = &mut self.kept else { return Ok(()) };
        let mut progress = kept.progress();
        progress.left = left;
        if left.is_none() {
            progress.complete = now;
            self.numbers.set_complete_check(now);
        }
        kept.set_progress(progress);
        self.numbers.set_unchecked(left.unwrap_or(0) * HASHES);
        self.write_record()
    }

    /// From now on the disk has no room for the log to grow.
    #[cfg(test)]
    pub(crate) fn fill_disk(&self) {
        let pages: u64 = self.db.query_row("PRAGMA page_count", [], |row| row.get(0)).expect("it");
        let limit = format!("PRAGMA max_page_count = {pages}");
        let set: u64 = self.db.query_row(&limit, [], |row| row.get(0)).expect("a limit");
        assert_eq!(set, pages);
    }

    /// How far the check of every entry is.
    pub(crate) fn progress(&self) -> Progress {
        self.kept.as_ref().map(Kept::progress).unwrap_or_default()
    }

    /// Writes the record alone. A failure changes nothing about the log: the
    /// record of before is right too.
    fn write_record(&self) -> Result<(), Error> {
        let can_write = self.standing()? == Standing::Confirmed && has_format_7(&self.db)?;
        match &self.kept {
            Some(kept) if can_write => kept.write(&self.db),
            _ => Ok(()),
        }
    }

    /// The address of the service.
    pub(crate) fn url(&self) -> Result<String, Error> {
        Ok(self.db.query_row("SELECT url FROM log", [], |row| row.get(0))?)
    }

    /// The path of the anchor file that the log was made with.
    pub(crate) fn anchor_path(&self) -> Result<PathBuf, Error> {
        let path: String = self.db.query_row("SELECT anchor FROM log", [], |row| row.get(0))?;
        Ok(path.into())
    }

    /// Compares the log with the anchor file at `path`. If there are witnesses
    /// to be asked, and the file is not against the log, that comes next. Nothing
    /// can be written before the log is confirmed, or
    /// [overridden](Self::override_anchor).
    ///
    /// If the log was made with an anchor file at another path, that one has a
    /// say too: it can know a newer state.
    ///
    /// Of a long anchor file only the newest lines are compared, unless `all`
    /// says otherwise: see [`older_anchors`](Self::older_anchors).
    pub(crate) fn confirm(
        &mut self,
        path: &Path,
        has_witnesses: bool,
        all: bool,
    ) -> Result<(), Error> {
        let standing = match self.compare_anchor(path, all)? {
            Standing::Confirmed if has_witnesses => Standing::Unasked(None),
            Standing::Unconfirmed(why) if has_witnesses => Standing::Unasked(Some(why)),
            standing => standing,
        };
        if let Standing::Unasked(why) = &standing {
            self.unknown.clone_from(why);
        }
        self.set_standing(standing)
    }

    fn compare_anchor(&mut self, path: &Path, all: bool) -> Result<Standing, Error> {
        let mut anchor = Anchor::open(path)?;
        let first = self.anchor_path()?;
        if !anchor.as_ref().is_some_and(|anchor| anchor.is_at(&first)) {
            self.first_anchor = Anchor::open(&first)?;
        }
        let (size, before) = (self.size, self.size_before()?);
        for anchor in anchor.iter_mut().chain(&mut self.first_anchor) {
            let finding = anchor.compare(roots(&self.db)?, size, before, all)?;
            if let Finding::Contradicted(why) = finding {
                return Ok(Standing::Contradicted(why));
            }
        }
        let Some(mut found) = anchor else {
            let why = format!("there is no anchor file at {}", path.display());
            return Ok(Standing::Unconfirmed(why));
        };
        let finding = found.compare(roots(&self.db)?, size, before, all)?;
        let written = match &finding {
            Finding::Confirmed => self.cut_or_add(&mut found, false),
            Finding::OneBehind => self.cut_or_add(&mut found, true),
            Finding::Unknown(_) | Finding::Contradicted(_) => Ok(()),
        };
        self.anchor = Some(found);
        self.anchor_fails = written.is_err();
        Ok(match (finding, written) {
            (Finding::Unknown(why) | Finding::Contradicted(why), _) => Standing::Unconfirmed(why),
            (_, Err(error)) => Standing::Unconfirmed(error.to_string()),
            (_, Ok(())) => Standing::Confirmed,
        })
    }

    /// The size of the checkpoint before the newest one. An anchor file that ends
    /// there is behind by a crash at most.
    fn size_before(&self) -> Result<Option<u64>, Error> {
        // The checkpoint before one that `restore` brought is not the one that the
        // log signed before it.
        if self.is_restored_unknown || is_restored(&self.db, self.size)? {
            return Ok(None);
        }
        let sql = "SELECT max(size) FROM checkpoint WHERE size < ?1";
        Ok(self.db.query_row(sql, [self.size], |row| row.get(0))?)
    }

    /// What is known about the state of the log.
    pub(crate) fn standing(&self) -> Result<Standing, Error> {
        Ok(lock(&self.standing)?.clone())
    }

    /// The same for somebody who does not wait for the store.
    pub(crate) fn shared_standing(&self) -> Arc<Mutex<Standing>> {
        Arc::clone(&self.standing)
    }

    fn set_standing(&self, standing: Standing) -> Result<(), Error> {
        *lock(&self.standing)? = standing;
        Ok(())
    }

    /// Every witness was asked, and none has shown a state that the log does not
    /// have. `confirmed` says whether they are enough to take the log for the
    /// newest state, or why not.
    ///
    /// If the anchor file does not know the newest state, a new one begins then,
    /// and the old one is kept.
    pub(crate) fn settle(
        &mut self,
        path: &Path,
        confirmed: Result<(), String>,
    ) -> Result<(), Error> {
        self.take_answers(path, confirmed)?;
        // Not only with the next entry, which can be long in coming: without the
        // record of this start the next one compares every entry.
        self.convert()
    }

    fn take_answers(&mut self, path: &Path, confirmed: Result<(), String>) -> Result<(), Error> {
        if matches!(self.standing()?, Standing::Confirmed | Standing::Contradicted(_)) {
            return Ok(());
        }
        let Some(why) = self.unknown.clone() else {
            return self.set_standing(Standing::Confirmed);
        };
        if let Err(missing) = confirmed {
            return self.set_standing(Standing::Unconfirmed(format!("{why}. {missing}")));
        }
        if self.anchor_fails {
            return self.set_standing(Standing::Unconfirmed(why));
        }
        let begun = self.override_anchor(path).and_then(|()| {
            let missing = || Error::new("there is no anchor file");
            let mut anchor = self.anchor.take().ok_or_else(missing)?;
            let added = self.cut_or_add(&mut anchor, true);
            self.anchor = Some(anchor);
            added
        });
        if let Err(error) = begun {
            let why = format!("{why}, and no new one can be made: {error}");
            return self.set_standing(Standing::Unconfirmed(why));
        }
        Ok(())
    }

    /// Ends all writing, because somebody has a checkpoint of this log that does
    /// not fit: `shown` has its size and root, if it proves that for good. Then
    /// the anchor file gets a line, so that each later start finds it too, also
    /// when nobody shows it.
    ///
    /// Returns what went wrong with the anchor file, which changes nothing about
    /// the rest.
    pub(crate) fn contradict(
        &mut self,
        why: String,
        shown: Option<(u64, &Hash)>,
        anchor: &Path,
        time: u64,
    ) -> Result<Result<(), Error>, Error> {
        self.set_standing(Standing::Contradicted(why))?;
        let Some((size, root)) = shown else { return Ok(Ok(())) };
        if self.anchor.is_none() {
            match Anchor::create(anchor) {
                Ok(new) => self.anchor = Some(new),
                Err(error) => return Ok(Err(error)),
            }
        }
        let anchors = self.anchor.iter_mut().chain(&mut self.first_anchor);
        let mut written = Ok(());
        for anchor in anchors {
            written = written.and(anchor.cut().and_then(|()| anchor.add(size, root, time)));
        }
        Ok(written)
    }

    /// Makes the last line of `anchor` whole, and adds the newest checkpoint if
    /// it is `missing`.
    fn cut_or_add(&self, anchor: &mut Anchor, missing: bool) -> Result<(), Error> {
        anchor.cut()?;
        if !missing {
            return Ok(());
        }
        let State { size, root } = self.published.get()?;
        anchor.add(size, &root, self.last_time).inspect_err(|_| {
            // What was written of it is cut at the next start if not now.
            let _ = anchor.cut();
        })
    }

    /// Goes on without a confirmation, with a new anchor file at `path`. One
    /// that is there and does not know the log is kept under another name.
    pub(crate) fn override_anchor(&mut self, path: &Path) -> Result<(), Error> {
        let old = self.anchor.take();
        if let Some(old) = &old {
            if old.is_empty() {
                // From an attempt before that did not end.
                std::fs::remove_file(path).map_err(Error::file(path))?;
            } else {
                old.put_aside(self.size)?;
            }
        }
        self.anchor = Some(Anchor::create(path)?);
        self.set_standing(Standing::Confirmed)
    }

    /// The numbers for metrics, which can be read without waiting for a write.
    pub(crate) fn numbers(&self) -> Arc<LogNumbers> {
        Arc::clone(&self.numbers)
    }

    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// What others may read, and the readers wait for.
    pub(crate) fn published(&self) -> Arc<Published> {
        Arc::clone(&self.published)
    }

    /// The parts of the anchor files that were not compared, with their paths.
    pub(crate) fn older_anchors(&self) -> Vec<(PathBuf, u64)> {
        self.anchor.iter().chain(&self.first_anchor).filter_map(Anchor::not_compared).collect()
    }

    /// The number and the time of the entry with this identifier.
    pub(crate) fn locate(&self, id: &Hash) -> Result<Option<(u64, u64)>, Error> {
        self.usable()?;
        let sql = "SELECT number, time FROM entry WHERE id = ?1";
        let row = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?));
        Ok(self.db.query_row(sql, [id], row).optional()?)
    }

    /// Adds the statements that are not in the log yet, in one commit, and
    /// returns the place of each when they are on the disk. One whose
    /// certificates are not valid at the time of registration is left out, and
    /// has no place.
    ///
    /// After an error nothing more is read or written: what is on the disk is
    /// known only when the log is opened again.
    pub(crate) fn register(
        &mut self,
        statements: Vec<New>,
        time: u64,
        signer: &Signer,
    ) -> Result<Vec<Option<Place>>, Error> {
        let time = self.not_before(time);
        let mut new: Vec<Entry> = Vec::new();
        let mut places: Vec<Option<(u64, u64, bool)>> = Vec::with_capacity(statements.len());
        let mut in_batch: HashMap<Hash, u64> = HashMap::new();
        for New { id, statement, classical, certificates } in statements {
            if let Some(index) = in_batch.get(&id) {
                places.push(Some((*index, time, false)));
            } else if let Some((index, time)) = self.locate(&id)? {
                places.push(Some((index, time, false)));
            } else if certificates.is_some_and(|path| !path.is_valid_at(time)) {
                places.push(None);
            } else {
                let index = self.size + new.len() as u64;
                in_batch.insert(id, index);
                places.push(Some((index, time, true)));
                new.push(Entry { index, id, time, statement, classical });
            }
        }
        if !new.is_empty() {
            self.append(&new, Maker::Issuer, signer)?;
        }
        let place = |(index, time, is_new)| {
            // Somebody can have sent an older statement again.
            Ok(Place { index, time, is_new, state: self.published.covering(index)? })
        };
        places.into_iter().map(|found| found.map(place).transpose()).collect()
    }

    /// `time`, or that of the newest entry if the clock was set back. The time
    /// in a checkpoint must not go back while the log grows.
    pub(crate) fn not_before(&self, time: u64) -> u64 {
        time.max(self.last_time)
    }

    /// Adds entries, whose numbers go on from those of the log. Returns when
    /// they are on the disk.
    pub(crate) fn append(
        &mut self,
        new: &[Entry],
        maker: Maker,
        signer: &Signer,
    ) -> Result<(), Error> {
        self.usable()?;
        let is_confirmed = self.standing()? == Standing::Confirmed;
        let Some(anchor) = self.anchor.as_mut().filter(|_| is_confirmed) else {
            return Err(Error::new("nothing has confirmed that this is the newest log"));
        };
        self.failed = true;
        convert(&mut self.db)?;
        // Before the commit too, so that nothing is written that has no line.
        anchor.check()?;
        let start = Instant::now();
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (size, root) = add(&transaction, self.size, new, maker, signer)?;
        let time = new.last().map_or(self.last_time, |entry| entry.time);
        let classical = new.iter().filter(|entry| entry.classical).count() as u64;
        if let Some(kept) = &mut self.kept {
            for entry in new.iter().filter(|_| maker == Maker::Own) {
                kept.add_own(entry.index, &entry.id);
            }
            kept.grow(State { size, root }, time, classical);
            kept.write(&transaction)?;
        }
        transaction.commit()?;
        anchor.add(size, &root, time)?;
        self.numbers.add_commit(start.elapsed());
        self.numbers.add_entries(new.len() as u64, classical);
        self.count_writes(pages(new))?;
        (self.size, self.root, self.last_time) = (size, root, time);
        self.numbers.set_newest_time(self.last_time);
        self.publish()?;
        self.failed = false;
        Ok(())
    }

    /// Brings a log of an older format to the newest one if it is known to be
    /// the newest state, and writes the record of this start. Another copy stays as
    /// it is.
    pub(crate) fn convert(&mut self) -> Result<(), Error> {
        self.usable()?;
        if self.standing()? != Standing::Confirmed {
            return Ok(());
        }
        convert(&mut self.db)?;
        self.write_record()
    }

    /// Moves the write-ahead log into the database after enough changed pages.
    fn count_writes(&mut self, pages: u64) -> Result<(), Error> {
        self.in_journal += pages;
        if self.in_journal >= MAX_JOURNAL_PAGES {
            // The next commit begins the write-ahead log again, unless somebody
            // copies the log: a copy needs the older pages.
            move_to_database(&self.db, "PASSIVE")?;
            self.in_journal = 0;
        }
        Ok(())
    }

    /// The size and the root of the tree.
    pub(crate) const fn state(&self) -> State {
        State { size: self.size, root: self.root }
    }

    /// The newest state that enough witnesses have signed.
    fn witnessed(&self) -> Option<State> {
        match &self.quorum {
            Some(quorum) if quorum.is_needed => quorum.newest,
            _ => Some(self.state()),
        }
    }

    /// The newest state for which receipts are given. New witnesses, or the rule
    /// that receipts wait, never take back one that was given.
    fn released(&self) -> Option<State> {
        let quorum = self.quorum.as_ref()?;
        let Waits { before, signed } = quorum.waits?;
        let all = [before, signed, quorum.newest];
        all.into_iter().flatten().max_by_key(|state| state.size)
    }

    /// Lets the others read what is on the disk now.
    fn publish(&self) -> Result<(), Error> {
        let witnessed = self.witnessed();
        self.numbers.set_quorum(witnessed.map_or(0, |state| state.size), self.size);
        let released = self.released();
        self.published.set(States { newest: self.state(), witnessed, released })
    }

    /// The root of the log when it had `size` entries.
    pub(crate) fn root_at(&self, size: u64) -> Result<Hash, Error> {
        self.usable()?;
        Tree::new(&self.db, size).root()
    }

    /// The proof that the log at `size` starts with the `older` one.
    pub(crate) fn consistency(&self, older: u64, size: u64) -> Result<Vec<Hash>, Error> {
        self.usable()?;
        Tree::new(&self.db, size).consistency(older)
    }

    /// Takes the witnesses of `policy`, and reads what they have signed. `log` is
    /// the key of the log for ML-DSA. `each` gets the newest signature of each
    /// witness, with the size of the checkpoint.
    pub(crate) fn set_witnesses(
        &mut self,
        rules: &Rules,
        log: &KeyLine,
        mut each: impl FnMut(&Cosignature, u64),
    ) -> Result<(), Error> {
        let policy = &rules.policy;
        let keys = policy.witness_keys().to_vec();
        if keys.is_empty() {
            return Ok(());
        }
        let warn = |size: u64, whom: &str| {
            eprintln!(
                "WITNESS TABLE: checkpoint {size} is not signed by {whom}, as the table says. That \
                 row is ignored, and written again after the next signature."
            );
        };
        let (last, quorum) = cosigned(&self.db)?;
        let mut valid = HashMap::new();
        for key in &keys {
            let line = key.to_string();
            let Some(size) = last.get(&line).copied() else { continue };
            let found = signed_by(&self.db, size, log, std::slice::from_ref(key))?;
            let found = found.as_ref().and_then(|(_, found)| found.cosignatures().first());
            if let Some(found) = found {
                each(found, size);
                valid.insert(line, size);
            } else {
                warn(size, key.name());
            }
        }
        // The quorum can be that of another policy than the one that was in force
        // when the last one was reached.
        let sizes = valid.values().copied().chain(quorum).collect();
        let policy = policy.witnesses();
        let is_needed = !policy.is_enough(|_| false);
        let newest = if is_needed {
            witnessed(&self.db, sizes, policy, &keys, log)?.map(|(_, found)| state_of(&found))
        } else {
            None
        };
        if let Some(kept) = &mut self.kept {
            kept.saw_quorum(newest.map(|state| state.size));
        }
        let waits = match rules.receipts_wait() {
            None => None,
            Some((first, eras)) => {
                // Of witnesses that the policy no longer names, only what the service
                // saw itself counts, and no row of a table.
                let seen = self.kept.as_ref().and_then(Kept::witnessed);
                let signed = match seen.filter(|size| *size > first) {
                    Some(size) => with_quorum(&self.db, size, eras, log)?,
                    None => None,
                };
                Some(Waits { before: last_checkpoint(&self.db, first, log)?, signed })
            }
        };
        let policy = policy.clone();
        let log = log.clone();
        self.quorum = Some(Quorum { policy, keys, log, is_needed, newest, last: valid, waits });
        self.publish()
    }

    /// Adds signatures of a witness, whose keys are `keys`, to the checkpoint of
    /// `size` entries. `lines` is what the witness gave out. Returns its signatures
    /// on this checkpoint when they are on the disk, or why they are not taken.
    /// `goes_back` says of one that its witness signed an older checkpoint later.
    pub(crate) fn cosign(
        &mut self,
        size: u64,
        lines: &[u8],
        keys: &[KeyLine],
        now: u64,
        goes_back: impl Fn(&Cosignature) -> bool,
    ) -> Result<Result<Vec<Cosignature>, String>, Error> {
        self.usable()?;
        let quorum = self.quorum.as_ref().ok_or_else(|| Error::new("the log has no witnesses"))?;
        let log = std::slice::from_ref(&quorum.log);
        let note = checkpoint_of(&self.db, Some(size))?;
        let note = note.ok_or_else(|| Error::new(format!("there is no checkpoint {size}")))?;
        let mut signed = SignedCheckpoint::read(&note)?;
        let added = match signed.add_witness_answer(lines, keys) {
            Ok(added) => added,
            Err(error) => return Ok(Err(format!("its signature cannot be used: {error}"))),
        };
        // An answer that cannot be used is no error of the log, whatever is in it.
        let (found, all) = match (signed.verify(log, keys), signed.verify(log, &quorum.keys)) {
            (Ok(found), Ok(all)) => (found.cosignatures().to_vec(), all),
            (Err(error), _) | (_, Err(error)) => {
                return Ok(Err(format!("its signature cannot be used: {error}")));
            }
        };
        if found.is_empty() {
            return Ok(Err("none of its signatures is by a key in the policy".to_owned()));
        }
        let has_quorum = quorum.is_needed && quorum.policy.witnessed(&all).is_some();
        let newest = match quorum.newest {
            Some(known) if known.size >= size || !has_quorum => Some(known),
            _ => has_quorum.then(|| state_of(&all)),
        };
        // A signature on an older checkpoint can come after that on a newer one.
        let mut last = quorum.last.clone();
        for one in &found {
            let known = last.entry(one.witness.to_string()).or_default();
            *known = size.max(*known);
        }
        if added == 0 && last == quorum.last && newest == quorum.newest {
            return Ok(Ok(found));
        }
        let sql = "SELECT time FROM entry WHERE number = ?1";
        let made: u64 = self.db.query_row(sql, [size - 1], |row| row.get(0))?;
        // The clock can have been wrong when the entry was made.
        let earliest = made.min(now).saturating_sub(MAX_CLOCK_DIFFERENCE);
        let latest = now.saturating_add(MAX_CLOCK_DIFFERENCE);
        if found.iter().any(|one| !(earliest..=latest).contains(&one.time)) {
            let why = "the time in its signature is more than an hour before the checkpoint, or \
                more than an hour ahead of the clock of the log";
            return Ok(Err(why.to_owned()));
        }
        if found.iter().any(goes_back) {
            return Ok(Err("the time in its signatures goes back".to_owned()));
        }
        // As for a new entry: after a failed write nobody knows what is on the
        // disk.
        self.failed = true;
        convert(&mut self.db)?;
        let transaction = self.db.transaction()?;
        let sql = "UPDATE checkpoint SET note = ?2 WHERE size = ?1";
        transaction.execute(sql, params![size, signed.to_string().into_bytes()])?;
        for (key, size) in &last {
            set_cosigned(&transaction, key, *size)?;
        }
        // That of earlier witnesses stays if it is newer: receipts are given for it.
        let earlier = quorum.waits.and_then(|waits| waits.signed);
        let with_quorum = [newest, earlier].into_iter().flatten().map(|state| state.size).max();
        if let Some(size) = with_quorum {
            set_quorum(&transaction, size)?;
        }
        if let Some(kept) = &mut self.kept {
            kept.cosign(&last, with_quorum);
            kept.write(&transaction)?;
        }
        transaction.commit()?;
        // The checkpoint and the tables.
        self.count_writes(4)?;
        self.failed = false;
        if let Some(quorum) = &mut self.quorum {
            quorum.last = last;
            quorum.newest = newest;
        }
        self.publish()?;
        Ok(Ok(found))
    }

    /// The checkpoint of this size, or the newest.
    pub(crate) fn checkpoint(&self, size: Option<u64>) -> Result<Option<Vec<u8>>, Error> {
        self.usable()?;
        checkpoint_of(&self.db, size)
    }

    pub(crate) fn rules(&self) -> Result<Rules, Error> {
        rules(&self.db)
    }

    fn usable(&self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::of(ErrorKind::Stopped, "an earlier write to the log failed"));
        }
        // The check beside the service found something.
        self.published.failure().map_or(Ok(()), |error| Err(error.clone()))
    }
}

pub(crate) fn poisoned() -> Error {
    Error::of(ErrorKind::Stopped, "an earlier use of the log panicked")
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, Error> {
    mutex.lock().map_err(|_| poisoned())
}

/// A log that is open for writing, for the thread that registers and for those
/// that store what a witness has signed.
#[derive(Debug)]
pub(crate) struct SharedStore {
    /// Whoever wants the store takes this first, and so is the next to get it.
    /// Without it the thread that registers would take the store again and again.
    turn: Mutex<()>,
    store: Mutex<Store>,
}

impl SharedStore {
    pub(crate) const fn new(store: Store) -> Self {
        Self { turn: Mutex::new(()), store: Mutex::new(store) }
    }

    /// Waits for the store.
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, Store>, Error> {
        let turn = lock(&self.turn)?;
        let store = lock(&self.store)?;
        drop(turn);
        Ok(store)
    }
}

/// The state that a checkpoint is for.
fn state_of(checkpoint: &VerifiedCheckpoint) -> State {
    let checkpoint = checkpoint.checkpoint();
    State { size: checkpoint.size(), root: *checkpoint.root() }
}

/// About how many pages a commit changes: for each entry its statement and a
/// page of the index, and then the tiles and the checkpoint.
fn pages(entries: &[Entry]) -> u64 {
    let of = |entry: &Entry| 2 + entry.statement.len() / PAGE_LEN;
    entries.iter().map(of).sum::<usize>() as u64 + 12
}

pub(crate) fn wrong_statement(index: u64) -> Error {
    let text = "the stored statement is not the one that was registered";
    Error::new(text).within(&format!("entry {index}"))
}

/// The entry with this identifier.
///
/// Only the identifier is in the tree, so the statement is compared with it
/// before anybody relies on it.
pub(crate) fn find(db: &Connection, id: &Hash) -> Result<Option<Entry>, Error> {
    let sql = "SELECT number, id, time, statement, classical FROM entry WHERE id = ?1";
    let Some(entry) = db.query_row(sql, [id], entry).optional()? else {
        return Ok(None);
    };
    let stored = CoseStatement::read_within(&entry.statement, MAX_STORED_LEN);
    if !stored.is_ok_and(|statement| statement.entry() == *id) {
        return Err(wrong_statement(entry.index));
    }
    Ok(Some(entry))
}

/// The root of the checkpoint of a size in base64, if the log has one. The third
/// line is the root, as the anchor file has it. The rest, with the signatures of
/// old checkpoints, is for `verify` to check.
pub(crate) fn roots(
    db: &Connection,
) -> Result<impl FnMut(u64) -> Result<Option<Vec<u8>>, Error>, Error> {
    let mut query = db.prepare("SELECT note FROM checkpoint WHERE size = ?1")?;
    Ok(move |size| {
        if size > MAX_SIZE {
            return Ok(None);
        }
        let note: Option<Vec<u8>> = query.query_row([size], |row| row.get(0)).optional()?;
        let line = |note: Vec<u8>| note.split(|byte| *byte == b'\n').nth(2).map(<[u8]>::to_vec);
        if let Some(root) = note.and_then(line) {
            return Ok(Some(root));
        }
        // `restore` cannot get back every checkpoint, but the tree says the same.
        Ok(Some(STANDARD.encode(Tree::new(db, size).root()?).into_bytes()))
    })
}

/// Whether `restore` brought the entries up to this size.
fn is_restored(db: &Connection, size: u64) -> Result<bool, Error> {
    let sql = "SELECT EXISTS (SELECT 1 FROM restored WHERE size = ?1)";
    Ok(has_format_7(db)? && db.query_row(sql, [size], |row| row.get(0))?)
}

/// Adds the checkpoint that the log had after entries that `restore` brought, in
/// the transaction of the caller. `signed` are the witnesses that signed it, and
/// `has_quorum`: they are enough.
pub(crate) fn insert_restored(
    db: &Connection,
    size: u64,
    note: &[u8],
    signed: &[Cosignature],
    has_quorum: bool,
) -> Result<(), Error> {
    insert_checkpoint(db, size, note)?;
    db.execute("INSERT INTO restored (size) VALUES (?1)", [size])?;
    for one in signed {
        set_cosigned(db, &one.witness.to_string(), size)?;
    }
    if has_quorum { set_quorum(db, size) } else { Ok(()) }
}

/// The checkpoint of `size` entries is the last one that this key line signed.
fn set_cosigned(db: &Connection, key: &str, size: u64) -> Result<(), Error> {
    let sql = "INSERT OR REPLACE INTO cosigned (key, size) VALUES (?1, ?2)";
    db.execute(sql, params![key, size])?;
    Ok(())
}

/// The checkpoint of `size` entries is the last one with a quorum.
fn set_quorum(db: &Connection, size: u64) -> Result<(), Error> {
    db.execute("INSERT OR REPLACE INTO quorum (only, size) VALUES (1, ?1)", [size])?;
    Ok(())
}

/// Makes the tables of a log, with the address of the service and the path of
/// the anchor file. This and what else is done in the transaction is one step.
pub(crate) fn create_tables(db: &Connection, url: &str, anchor: &Path) -> Result<(), Error> {
    db.execute_batch(TABLES)?;
    db.execute_batch(NEW_IN_7)?;
    db.execute_batch(tiles::TABLE)?;
    let anchor = anchor.to_str().ok_or_else(|| Error::new("the anchor path is no text"))?;
    let sql = "INSERT INTO log (only, url, anchor) VALUES (1, ?1, ?2)";
    db.execute(sql, [url, anchor])?;
    db.pragma_update(None, "application_id", APPLICATION_ID)?;
    db.pragma_update(None, "user_version", FORMAT)?;
    Ok(())
}

/// Adds a checkpoint that is signed already.
pub(crate) fn insert_checkpoint(db: &Connection, size: u64, note: &[u8]) -> Result<(), Error> {
    let sql = "INSERT INTO checkpoint (size, note) VALUES (?1, ?2)";
    db.execute(sql, params![size, note])?;
    Ok(())
}

/// The checkpoint of this size, or the newest.
pub(crate) fn checkpoint_of(db: &Connection, size: Option<u64>) -> Result<Option<Vec<u8>>, Error> {
    if size.is_some_and(|size| size > MAX_SIZE) {
        // SQLite has no such number, and no log such a size.
        return Ok(None);
    }
    let note = |row: &rusqlite::Row<'_>| row.get(0);
    let found = match size {
        Some(size) => db.query_row("SELECT note FROM checkpoint WHERE size = ?1", [size], note),
        None => db.query_row("SELECT note FROM checkpoint ORDER BY size DESC LIMIT 1", [], note),
    };
    Ok(found.optional()?)
}

/// Opens a log to write to it. [`convert`] comes before the first write.
pub(crate) fn open_to_write(path: &Path) -> Result<Connection, Error> {
    let db = open_file(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    check_format(&db)?;
    configure(&db)?;
    // A process that was killed may have left entries that it had not synced yet.
    // They are visible now, so they must be on the disk before anybody hears of
    // them.
    move_to_database(&db, "TRUNCATE")?;
    Ok(db)
}

/// Makes the newest format of an older one, in one transaction and without
/// reading an entry. The program that wrote the older one refuses the log then.
pub(crate) fn convert(db: &mut Connection) -> Result<(), Error> {
    if format(db)? == FORMAT {
        return Ok(());
    }
    let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let from = convert_in(&transaction)?;
    transaction.commit()?;
    say_converted(from);
    Ok(())
}

/// The step of [`convert`] in the transaction of the caller. Returns the format
/// that was there.
pub(crate) fn convert_in(db: &Connection) -> Result<i32, Error> {
    let from = format(db)?;
    if from != FORMAT {
        db.execute_batch(NEW_IN_7)?;
        db.pragma_update(None, "user_version", FORMAT)?;
    }
    Ok(from)
}

/// Says that a log has another format now, if it has, after the commit.
pub(crate) fn say_converted(from: i32) {
    if from == FORMAT {
        return;
    }
    eprintln!(
        "CONVERTED: the log had format {from} of its database and has {FORMAT} now. scitt-server \
         0.1.0 cannot open it any more."
    );
}

/// Opens a database that is there. SQLite only says that it cannot, whatever the cause,
/// and opens a file that it may not write to for reading. So the system is asked first.
/// The file itself is not opened for that: to close it would end the locks of SQLite.
pub(crate) fn open_file(path: &Path, flags: OpenFlags) -> Result<Connection, Error> {
    let writes = flags.contains(OpenFlags::SQLITE_OPEN_READ_WRITE);
    let needed = if writes { Access::READ_OK | Access::WRITE_OK } else { Access::READ_OK };
    access(path, needed).map_err(|error| Error::file(path)(error.into()))?;
    Ok(Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?)
}

/// Opens a log to read it only. A service can run meanwhile.
pub(crate) fn open_to_read(path: &Path) -> Result<Connection, Error> {
    let db = open_file(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    check_format(&db)?;
    Ok(db)
}

/// Writes a copy of the whole database, as it is at one moment, to a new file. Without
/// the record of the service: that says which entries were compared here, on this
/// disk. So the first start of the copy compares all of them.
pub(crate) fn copy(db: &Connection, to: &Path) -> Result<(), Error> {
    let name = to.to_str().ok_or_else(|| Error::new("the path of the copy is no text"))?;
    db.execute("VACUUM INTO ?1", [name])?;
    if has_format_7(db)? {
        Connection::open(to)?.execute("DELETE FROM state", [])?;
    }
    File::open(to).and_then(|file| file.sync_all()).map_err(Error::file(to))
}

/// What the tables say of the witnesses: the size of the last checkpoint that
/// each key line signed, and of the last one with a quorum.
pub(crate) fn cosigned(db: &Connection) -> Result<(BTreeMap<String, u64>, Option<u64>), Error> {
    if !has_format_7(db)? {
        return Ok((BTreeMap::new(), None));
    }
    let mut query = db.prepare("SELECT key, size FROM cosigned")?;
    let last = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let last = last.collect::<Result<_, _>>()?;
    let quorum = db.query_row("SELECT size FROM quorum", [], |row| row.get(0)).optional()?;
    Ok((last, quorum))
}

/// The checkpoint that a row of these tables names, if one of `keys` signed it. The
/// rows only say where to look: a wrong one counts as absent, and the next signature
/// writes it again.
fn signed_by(
    db: &Connection,
    size: u64,
    log: &KeyLine,
    keys: &[KeyLine],
) -> Result<Option<(Vec<u8>, VerifiedCheckpoint)>, Error> {
    let Some(note) = checkpoint_of(db, Some(size))? else { return Ok(None) };
    let signed =
        SignedCheckpoint::read(&note).and_then(|note| note.verify(std::slice::from_ref(log), keys));
    let signed = signed.ok().filter(|signed| !signed.cosignatures().is_empty());
    Ok(signed.map(|signed| (note, signed)))
}

/// The newest checkpoint of these `sizes` that enough witnesses have signed.
fn witnessed(
    db: &Connection,
    mut sizes: Vec<u64>,
    policy: &WitnessPolicy,
    keys: &[KeyLine],
    log: &KeyLine,
) -> Result<Option<(Vec<u8>, VerifiedCheckpoint)>, Error> {
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes.dedup();
    for size in sizes {
        let found = signed_by(db, size, log, keys)?;
        if let Some(found) = found.filter(|(_, found)| policy.witnessed(found).is_some()) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// The checkpoint that the service gives at `/tlog/1/checkpoint`: the newest that
/// enough witnesses have signed, or the newest of all if `rules` ask for none.
pub(crate) fn shown_checkpoint(db: &Connection, rules: &Rules) -> Result<Option<Vec<u8>>, Error> {
    let policy = rules.policy.witnesses();
    if policy.is_enough(|_| false) {
        return checkpoint_of(db, None);
    }
    let (last, quorum) = cosigned(db)?;
    let sizes = last.into_values().chain(quorum).collect();
    let log = &rules.keys.checkpoint[0];
    let found = witnessed(db, sizes, policy, rules.policy.witness_keys(), log)?;
    Ok(found.map(|(note, _)| note))
}

/// Checks that each checkpoint that these tables name is there, and has a
/// signature by the key of its row. `rules` are those in force.
pub(crate) fn check_cosigned(db: &Connection, rules: &Rules) -> Result<(), Error> {
    let log = &rules.keys.checkpoint[0];
    let (last, quorum) = cosigned(db)?;
    let wrong =
        |size| Error::new(format!("the tables of the witnesses are wrong about checkpoint {size}"));
    let note = |size| checkpoint_of(db, Some(size))?.ok_or_else(|| wrong(size));
    for (key, size) in last {
        let key: KeyLine = key.parse().map_err(|_| wrong(size))?;
        let signed = SignedCheckpoint::read(&note(size)?)
            .and_then(|note| note.verify(std::slice::from_ref(log), &[key]));
        if !signed.is_ok_and(|signed| !signed.cosignatures().is_empty()) {
            return Err(wrong(size));
        }
    }
    let Some(size) = quorum else { return Ok(()) };
    let note = SignedCheckpoint::read(&note(size)?).map_err(|_| wrong(size))?;
    if rules.eras().iter().any(|era| era.has_quorum(&note, log)) {
        Ok(())
    } else {
        Err(wrong(size))
    }
}

/// The newest checkpoint of at most `size` entries, if it can be read.
fn last_checkpoint(db: &Connection, size: u64, log: &KeyLine) -> Result<Option<State>, Error> {
    let sql = "SELECT max(size) FROM checkpoint WHERE size <= ?1";
    let size: Option<u64> = db.query_row(sql, [size], |row| row.get(0))?;
    let Some(size) = size else { return Ok(None) };
    let found = usable_note(db, size, log)?.map(|(_, state)| state);
    if found.is_none() {
        warn_about_note(size, "cannot be read");
    }
    Ok(found)
}

/// The checkpoint of `size` entries, if it has the quorum of one of the `eras`.
fn with_quorum(
    db: &Connection,
    size: u64,
    eras: &[Era],
    log: &KeyLine,
) -> Result<Option<State>, Error> {
    let found = usable_note(db, size, log)?
        .filter(|(note, _)| eras.iter().any(|era| era.has_quorum(note, log)));
    if found.is_none() {
        warn_about_note(size, "has no longer the signatures of enough witnesses");
    }
    Ok(found.map(|(_, state)| state))
}

/// The checkpoint of this size, if it is there and signed by the log.
fn usable_note(
    db: &Connection,
    size: u64,
    log: &KeyLine,
) -> Result<Option<(SignedCheckpoint, State)>, Error> {
    let Some(note) = checkpoint_of(db, Some(size))? else { return Ok(None) };
    let Ok(note) = SignedCheckpoint::read(&note) else { return Ok(None) };
    let state = note.verify(std::slice::from_ref(log), &[]).ok().map(|signed| state_of(&signed));
    // The note of another size can be in the row.
    Ok(state.filter(|state| state.size == size).map(|state| (note, state)))
}

/// An older checkpoint is no reason to stop: the entries and the newest checkpoint
/// are compared by themselves.
fn warn_about_note(size: u64, what: &str) {
    eprintln!(
        "WITNESS TABLE: the stored checkpoint {size} {what}. Receipts that rest on it wait until \
         enough witnesses have signed a newer one."
    );
}

/// The rules in force: what the statements of the service itself say, one after
/// the other.
pub(crate) fn rules(db: &Connection) -> Result<Rules, Error> {
    let sql = "SELECT number, id, time, statement, classical FROM entry
        WHERE number IN (SELECT number FROM own) ORDER BY number";
    let mut query = db.prepare(sql)?;
    let own: Vec<Entry> = query.query_map([], entry)?.collect::<Result<_, _>>()?;
    let [first, second, later @ ..] = own.as_slice() else {
        return Err(Error::new("the log has no policy and keys"));
    };
    let mut rules = Rules::first(&first.statement, &second.statement)?;
    for entry in later {
        let place = format!("entry {}", entry.index);
        let next = read_stored(&entry.statement);
        let state = || {
            let size = entry.index;
            Ok((size, Tree::new(db, size).root()?))
        };
        next.and_then(|statement| rules.next(entry.index, &statement, state))
            .map_err(|e| e.within(&place))?;
    }
    Ok(rules)
}

/// The numbers of the entries that the service made itself, in order.
pub(crate) fn own_numbers(db: &Connection) -> Result<Vec<u64>, Error> {
    let mut query = db.prepare("SELECT number FROM own ORDER BY number")?;
    let numbers = query.query_map([], |row| row.get(0))?;
    Ok(numbers.collect::<Result<_, _>>()?)
}

/// Adds entries to a log of `size` entries, with the tiles and the checkpoint
/// of the new size. Returns the size and the root.
fn add(
    db: &Connection,
    size: u64,
    entries: &[Entry],
    maker: Maker,
    signer: &Signer,
) -> Result<(u64, Hash), Error> {
    let mut tree = Tree::new(db, size);
    let mut time = 0;
    for entry in entries {
        insert(db, entry)?;
        if maker == Maker::Own {
            insert_own(db, entry.index)?;
        }
        tree.push(leaf_hash(&entry.id))?;
        time = entry.time;
    }
    tree.save()?;
    let root = tree.root()?;
    let note = signer.sign(tree.size(), root, time)?;
    insert_checkpoint(db, tree.size(), note.as_bytes())?;
    Ok((tree.size(), root))
}

/// Says that the service made this entry itself.
pub(crate) fn insert_own(db: &Connection, number: u64) -> Result<(), Error> {
    db.execute("INSERT INTO own (number) VALUES (?1)", [number])?;
    Ok(())
}

pub(crate) fn insert(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let sql = "INSERT INTO entry (number, id, time, statement, classical)
        VALUES (?1, ?2, ?3, ?4, ?5)";
    let values = params![entry.index, entry.id, entry.time, entry.statement, entry.classical];
    db.execute(sql, values)?;
    Ok(())
}

/// The format of 0.1.0-alpha.2. Logs of a later one open, or are converted
/// (SRV-906).
const LAST_FORMAT_WITHOUT_PROMISE: i32 = 5;

fn format(db: &Connection) -> Result<i32, Error> {
    Ok(db.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

/// Whether the log has the tables that are new in format 7.
pub(crate) fn has_format_7(db: &Connection) -> Result<bool, Error> {
    Ok(format(db)? >= 7)
}

fn check_format(db: &Connection) -> Result<(), Error> {
    let id: i32 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    if id != APPLICATION_ID {
        return Err(Error::new("the file is not a log of scitt-server"));
    }
    let format = format(db)?;
    if !(OLDEST_FORMAT..=FORMAT).contains(&format) {
        let why = if format <= LAST_FORMAT_WITHOUT_PROMISE {
            "scitt-server 0.1.0-alpha.2 or before made it, whose logs cannot be converted: make a \
             new log"
        } else {
            "It was made by a newer version"
        };
        return Err(Error::new(format!(
            "the log has format {format}, and this version of scitt-server has {FORMAT}. {why}"
        )));
    }
    let sql = "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'state'";
    if format == FORMAT && db.query_row(sql, [], |row| row.get::<_, u64>(0))? == 0 {
        return Err(Error::new(
            "a development version of scitt-server made this log, and no released version opens it",
        ));
    }
    Ok(())
}

/// The settings that make a commit return only when the entry is on the disk.
/// Each is read back, because SQLite ignores one that it cannot have.
pub(crate) fn configure(db: &Connection) -> Result<(), Error> {
    let settings = [
        ("journal_mode", "WAL", "wal"),
        ("synchronous", "FULL", "2"),
        // For macOS, where a plain sync does not reach the disk.
        ("fullfsync", "ON", "1"),
        ("checkpoint_fullfsync", "ON", "1"),
        ("secure_delete", "ON", "1"),
        // SQLite would hide an error here; see `move_to_database`.
        ("wal_autocheckpoint", "0", "0"),
    ];
    for (name, value, expected) in settings {
        db.execute_batch(&format!("PRAGMA {name} = {value}"))?;
        let found: rusqlite::types::Value = db.pragma_query_value(None, name, |row| row.get(0))?;
        let found = match found {
            rusqlite::types::Value::Integer(number) => number.to_string(),
            rusqlite::types::Value::Text(text) => text,
            _ => String::new(),
        };
        if found != expected {
            return Err(Error::new(format!("SQLite does not take the setting {name} = {value}")));
        }
    }
    Ok(())
}

/// Moves the write-ahead log into the database file, with a sync of both.
pub(crate) fn move_to_database(db: &Connection, mode: &str) -> Result<(), Error> {
    let busy: i64 =
        db.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |row| row.get(0))?;
    if busy != 0 && mode == "TRUNCATE" {
        return Err(Error::new("another process has the database open: try again when it is done"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::Role;

    /// SRV-301. And after a failed write nothing more happens (SRV-306).
    #[test]
    fn a_log_has_its_settings_and_stops_after_a_failed_write() {
        let name = format!("scitt-server-store-{}.sqlite", std::process::id());
        let path = std::env::temp_dir().join(name);
        let entry = |index: u8| Entry {
            index: index.into(),
            id: [index; 32],
            time: 1,
            statement: vec![index],
            classical: false,
        };
        let signer = Signer::generate(Role::Log, "log.example/tlog/1", true).expect("keys");
        let anchor = path.with_extension("anchor");
        Store::create(&path, "https://log.example", &anchor, &[entry(0), entry(1)], &signer)
            .expect("a log");
        let mut store = Store::open(&path).expect("the log");
        let setting = |name| store.db.pragma_query_value(None, name, |row| row.get(0));
        let mode: String =
            store.db.pragma_query_value(None, "journal_mode", |row| row.get(0)).expect("a mode");
        assert_eq!(mode, "wal", "journal_mode");
        for (name, expected) in [("synchronous", 2_i64), ("secure_delete", 1)] {
            assert_eq!(setting(name), Ok(expected), "{name}");
        }
        assert!(store.append(&[entry(2)], Maker::Issuer, &signer).is_err(), "not confirmed");
        assert_eq!(store.confirm(&anchor, true, true), Ok(()), "witnesses are to be asked");
        assert!(store.append(&[entry(2)], Maker::Issuer, &signer).is_err(), "not yet");
        assert_eq!(store.settle(&anchor, Err(String::new())), Ok(()), "they know nothing else");
        assert_eq!(store.standing(), Ok(Standing::Confirmed));
        store.append(&[entry(2), entry(3)], Maker::Issuer, &signer).expect("two entries");
        assert!(store.append(&[entry(4), entry(2)], Maker::Issuer, &signer).is_err(), "one twice");
        assert!(store.append(&[entry(4)], Maker::Issuer, &signer).is_err(), "after a failed write");
        assert!(store.locate(&[2; 32]).is_err(), "nothing is read either");
        drop(store);
        let store = Store::open(&path).expect("the log");
        assert_eq!(store.size(), 4, "what was committed");
        assert_eq!(store.locate(&[4; 32]), Ok(None), "what was not");
        drop(store);
        std::fs::remove_file(&path).expect("the file");
        std::fs::remove_file(&anchor).expect("the anchor file");
    }
}
