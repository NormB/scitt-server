// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The log in its SQLite file: the entries in order, the tiles of the tree, and
//! a signed checkpoint for each commit.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use memchr::memmem;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};
use scitt::receipt::InclusionProof;
use scitt::statement::{CoseStatement, HashAlgorithm, Statement};
use scitt::tree::{Hash, MAX_SIZE, leaf_hash};

use crate::Error;
use crate::anchor::{Anchor, Finding};
use crate::batch::Place;
use crate::checkpoint::{self, Signer};
use crate::metrics::LogNumbers;
use crate::policy::Rules;
use crate::tiles::{self, Check, Request, Tree};

/// Marks a file as one of this program: "scit".
const APPLICATION_ID: i32 = 0x7363_6974;
/// The format of the tables. A program refuses every other one.
const FORMAT: i32 = 6;

/// After how many entries the write-ahead log is moved into the database.
const ENTRIES_PER_CHECKPOINT: u64 = 256;

/// The longest statement in the log. Those of issuers are shorter by the
/// policy; a policy can be long, because a key for ML-DSA has 2 KB.
const MAX_STORED_LEN: usize = 4 << 20;

/// Reads a statement of the log, or one of the service that is to be added.
pub(crate) fn read_stored(statement: &[u8]) -> Result<Statement, Error> {
    Ok(Statement::read_within(statement, MAX_STORED_LEN)?)
}

const TABLES: &str = "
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
}

/// What the anchor file says about the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    Confirmed,
    /// It does not know the newest state. An operator can go on.
    Unconfirmed(String),
    /// It knows a state that this log does not have. Nobody can go on.
    Contradicted(String),
}

/// Who makes an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Maker {
    Issuer,
    /// The service itself: a statement that changes the rules.
    Own,
}

fn entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        index: row.get(0)?,
        id: row.get(1)?,
        time: row.get(2)?,
        statement: row.get(3)?,
        classical: row.get(4)?,
    })
}

/// A log that is open for writing.
#[derive(Debug)]
pub(crate) struct Store {
    db: Connection,
    size: u64,
    /// The time of the newest entry.
    last_time: u64,
    /// The entries that may be in the write-ahead log only.
    in_journal: u64,
    /// A write failed, and nobody knows what is on the disk.
    failed: bool,
    /// The anchor file, if there is one. It is kept, and so locked, also when
    /// it does not confirm the log.
    anchor: Option<Anchor>,
    /// The one that the log was made with, if that is another.
    first_anchor: Option<Anchor>,
    /// Nothing is written before the anchor file has confirmed the log.
    confirmed: bool,
    numbers: Arc<LogNumbers>,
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
        transaction.execute_batch(TABLES)?;
        transaction.execute_batch(tiles::TABLE)?;
        let anchor_text =
            anchor.to_str().ok_or_else(|| Error::new("the anchor path is no text"))?;
        let sql = "INSERT INTO log (only, url, anchor) VALUES (1, ?1, ?2)";
        transaction.execute(sql, [url, anchor_text])?;
        let (size, root) = add(&transaction, 0, entries, Maker::Own, signer)?;
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", FORMAT)?;
        transaction.commit()?;
        Anchor::create(anchor)?.add(size, &root, entries.last().map_or(0, |entry| entry.time))?;
        db.close().map_err(|(_, error)| error.into())
    }

    /// Opens a log. [`check`](Self::check) comes next.
    pub(crate) fn open(path: &Path) -> Result<Self, Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        check_format(&db)?;
        configure(&db)?;
        // A process that was killed may have left entries that it had not
        // synced yet. They are visible now, so they must be on the disk before
        // anybody hears of them.
        move_to_database(&db, "TRUNCATE")?;

        let size = db.query_row("SELECT count(*) FROM entry", [], |row| row.get(0))?;
        let sql = "SELECT coalesce(max(time), 0) FROM entry";
        let last_time = db.query_row(sql, [], |row| row.get(0))?;
        let numbers = Arc::new(LogNumbers::default());
        let sql = "SELECT count(*) FROM entry WHERE classical";
        numbers.add_entries(size, db.query_row(sql, [], |row| row.get(0))?);
        numbers.set_newest_time(last_time);
        Ok(Self {
            db,
            size,
            last_time,
            in_journal: 0,
            failed: false,
            anchor: None,
            first_anchor: None,
            confirmed: false,
            numbers,
        })
    }

    /// Checks everything but the signatures of issuers: that each statement has
    /// its identifier, that the entries give the tiles and the newest
    /// checkpoint, and that `rules` come from all statements of the service.
    pub(crate) fn check(&self, rules: &Rules) -> Result<(), Error> {
        let mut check = Check::new(&self.db);
        let mut own = Vec::new();
        let name = memmem::Finder::new(rules.policy.name());
        read_all(&self.db, |entry| {
            let index = check.size();
            if entry.index != index {
                return Err(Error::new(format!("entry {index} is missing")));
            }
            // The registered form is what is stored, so there is nothing to
            // read before it can be hashed.
            if HashAlgorithm::Sha256.digest(&entry.statement) != entry.id {
                return Err(wrong_statement(index));
            }
            // Reading each statement would take long. One of the service has
            // the name of the log in it.
            if name.find(&entry.statement).is_some()
                && rules.policy.is_own(&read_stored(&entry.statement)?)
            {
                own.push(index);
            }
            check.push(&leaf_hash(&entry.id))
        })?;
        check.finish()?;
        let newest = self.checkpoint(None)?;
        let newest = newest.ok_or_else(|| Error::new("the log has no checkpoint"))?;
        let leaving = rules.leaving.as_ref();
        let leaving = leaving.filter(|_| own.last().is_some_and(|last| last + 1 == check.size()));
        let stated = checkpoint::verify_stored(&newest, &rules.keys.checkpoint, leaving)?;
        if stated != (check.size(), check.root()) {
            return Err(Error::new("the entries do not give the newest checkpoint"));
        }
        if own_numbers(&self.db)? != own {
            return Err(Error::new("the list of the statements of the service is wrong"));
        }
        Ok(())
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

    /// Compares the log with the anchor file at `path`. Nothing can be written
    /// before that has succeeded, or [`override_anchor`](Self::override_anchor).
    ///
    /// If the log was made with an anchor file at another path, that one has a
    /// say too: it can know a newer state.
    pub(crate) fn confirm(&mut self, path: &Path) -> Result<Standing, Error> {
        let mut anchor = Anchor::open(path)?;
        let first = self.anchor_path()?;
        if !anchor.as_ref().is_some_and(|anchor| anchor.is_at(&first)) {
            self.first_anchor = Anchor::open(&first)?;
        }
        for anchor in anchor.iter_mut().chain(&mut self.first_anchor) {
            if let Finding::Contradicted(why) = compare(&self.db, self.size, anchor)? {
                return Ok(Standing::Contradicted(why));
            }
        }
        let Some(mut found) = anchor else {
            let why = format!("there is no anchor file at {}", path.display());
            return Ok(Standing::Unconfirmed(why));
        };
        let standing = match compare(&self.db, self.size, &mut found)? {
            Finding::Confirmed => self.cut_or_add(&mut found, false),
            Finding::OneBehind => self.cut_or_add(&mut found, true),
            Finding::Unknown(why) | Finding::Contradicted(why) => Err(Error::new(why)),
        };
        self.anchor = Some(found);
        self.confirmed = standing.is_ok();
        Ok(standing.map_or_else(
            |error| Standing::Unconfirmed(error.to_string()),
            |()| Standing::Confirmed,
        ))
    }

    /// Makes the last line of `anchor` whole, and adds the newest checkpoint if
    /// it is `missing`.
    fn cut_or_add(&self, anchor: &mut Anchor, missing: bool) -> Result<(), Error> {
        anchor.cut()?;
        if !missing {
            return Ok(());
        }
        let root = Tree::new(&self.db, self.size).root()?;
        let sql = "SELECT time FROM entry ORDER BY number DESC LIMIT 1";
        let time = self.db.query_row(sql, [], |row| row.get(0))?;
        anchor.add(self.size, &root, time).inspect_err(|_| {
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
        self.confirmed = true;
        Ok(())
    }

    /// The size and the root of the tree.
    pub(crate) fn state(&self) -> Result<(u64, Hash), Error> {
        self.usable()?;
        Ok((self.size, Tree::new(&self.db, self.size).root()?))
    }

    /// The numbers for metrics, which can be read without waiting for a write.
    pub(crate) fn numbers(&self) -> Arc<LogNumbers> {
        Arc::clone(&self.numbers)
    }

    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// The entry with this identifier.
    ///
    /// Only the identifier is in the tree, so the statement is compared with
    /// it before anybody relies on it.
    pub(crate) fn find(&self, id: &Hash) -> Result<Option<Entry>, Error> {
        self.usable()?;
        let sql = "SELECT number, id, time, statement, classical FROM entry WHERE id = ?1";
        let Some(entry) = self.db.query_row(sql, [id], entry).optional()? else {
            return Ok(None);
        };
        let stored = CoseStatement::read_within(&entry.statement, MAX_STORED_LEN);
        if !stored.is_ok_and(|statement| statement.entry() == *id) {
            return Err(wrong_statement(entry.index));
        }
        Ok(Some(entry))
    }

    /// Adds the statements that are not in the log yet, in one commit, and
    /// returns the place of each when they are on the disk.
    ///
    /// After an error nothing more is read or written: what is on the disk is
    /// known only when the log is opened again.
    pub(crate) fn register(
        &mut self,
        statements: Vec<New>,
        time: u64,
        signer: &Signer,
    ) -> Result<Vec<Place>, Error> {
        let time = self.not_before(time);
        let mut new: Vec<Entry> = Vec::new();
        let mut places: Vec<(u64, u64, bool)> = Vec::with_capacity(statements.len());
        let mut in_batch: HashMap<Hash, u64> = HashMap::new();
        for New { id, statement, classical } in statements {
            if let Some(index) = in_batch.get(&id) {
                places.push((*index, time, false));
            } else if let Some(found) = self.find(&id)? {
                places.push((found.index, found.time, false));
            } else {
                let index = self.size + new.len() as u64;
                in_batch.insert(id, index);
                places.push((index, time, true));
                new.push(Entry { index, id, time, statement, classical });
            }
        }
        if !new.is_empty() {
            self.append(&new, Maker::Issuer, signer)?;
        }
        let mut tree = Tree::new(&self.db, self.size);
        let place = |(index, time, is_new)| Ok(Place { time, proof: tree.proof(index)?, is_new });
        places.into_iter().map(place).collect()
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
        let Some(anchor) = self.anchor.as_mut().filter(|_| self.confirmed) else {
            return Err(Error::new("nothing has confirmed that this is the newest log"));
        };
        self.failed = true;
        // Before the commit too, so that nothing is written that has no line.
        anchor.check()?;
        let start = Instant::now();
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (size, root) = add(&transaction, self.size, new, maker, signer)?;
        transaction.commit()?;
        anchor.add(size, &root, new.last().map_or(0, |entry| entry.time))?;
        self.numbers.add_commit(start.elapsed());
        let classical = new.iter().filter(|entry| entry.classical).count();
        self.numbers.add_entries(new.len() as u64, classical as u64);
        self.in_journal += new.len() as u64;
        if self.in_journal >= ENTRIES_PER_CHECKPOINT {
            move_to_database(&self.db, "PASSIVE")?;
            self.in_journal = 0;
        }
        self.size = size;
        self.last_time = new.last().map_or(self.last_time, |entry| entry.time);
        self.numbers.set_newest_time(self.last_time);
        self.failed = false;
        Ok(())
    }

    /// The inclusion proof of the entry at `index` in the tree of the newest
    /// checkpoint.
    pub(crate) fn proof(&self, index: u64) -> Result<InclusionProof, Error> {
        self.usable()?;
        Tree::new(&self.db, self.size).proof(index)
    }

    /// The checkpoint of this size, or the newest.
    pub(crate) fn checkpoint(&self, size: Option<u64>) -> Result<Option<Vec<u8>>, Error> {
        self.usable()?;
        checkpoint_of(&self.db, size)
    }

    pub(crate) fn rules(&self) -> Result<Rules, Error> {
        rules(&self.db)
    }

    pub(crate) fn tile(&self, request: &Request) -> Result<Option<Vec<u8>>, Error> {
        self.usable()?;
        request.load(&self.db)
    }

    /// At most `count` entries from `first` on.
    pub(crate) fn range(&self, first: u64, count: u64) -> Result<Vec<Entry>, Error> {
        self.usable()?;
        if first > MAX_SIZE {
            return Ok(Vec::new());
        }
        let sql = "SELECT number, id, time, statement, classical FROM entry
            WHERE number >= ?1 ORDER BY number LIMIT ?2";
        let mut query = self.db.prepare(sql)?;
        let entries = query.query_map([first, count], entry)?;
        Ok(entries.collect::<Result<_, _>>()?)
    }

    fn usable(&self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::new("an earlier write to the log failed"));
        }
        Ok(())
    }
}

fn wrong_statement(index: u64) -> Error {
    let text = "the stored statement is not the one that was registered";
    Error::new(text).within(&format!("entry {index}"))
}

/// What `anchor` says about a log of `size` entries.
fn compare(db: &Connection, size: u64, anchor: &mut Anchor) -> Result<Finding, Error> {
    // The third line is the root, as the anchor file has it. The rest, with the
    // signatures of old checkpoints, is for `verify` to check.
    let root_of = |size| {
        let note = checkpoint_of(db, Some(size))?;
        let line = |note: Vec<u8>| note.split(|byte| *byte == b'\n').nth(2).map(<[u8]>::to_vec);
        Ok(note.and_then(line))
    };
    let sql = "SELECT max(size) FROM checkpoint WHERE size < ?1";
    let before = db.query_row(sql, [size], |row| row.get(0))?;
    anchor.compare(root_of, size, before)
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

/// Opens a log to read it only. A service can run meanwhile.
pub(crate) fn open_to_read(path: &Path) -> Result<Connection, Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(path, flags)?;
    check_format(&db)?;
    Ok(db)
}

/// Writes a copy of the whole database, as it is at one moment, to a new file.
pub(crate) fn copy(db: &Connection, to: &Path) -> Result<(), Error> {
    let name = to.to_str().ok_or_else(|| Error::new("the path of the copy is no text"))?;
    db.execute("VACUUM INTO ?1", [name])?;
    File::open(to).and_then(|file| file.sync_all()).map_err(Error::file(to))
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
        next.and_then(|statement| rules.next(&statement, state)).map_err(|e| e.within(&place))?;
    }
    Ok(rules)
}

/// The numbers of the entries that the service made itself, in order.
pub(crate) fn own_numbers(db: &Connection) -> Result<Vec<u64>, Error> {
    let mut query = db.prepare("SELECT number FROM own ORDER BY number")?;
    let numbers = query.query_map([], |row| row.get(0))?;
    Ok(numbers.collect::<Result<_, _>>()?)
}

/// Reads every entry in order.
pub(crate) fn read_all(
    db: &Connection,
    mut each: impl FnMut(Entry) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut query =
        db.prepare("SELECT number, id, time, statement, classical FROM entry ORDER BY number")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        each(entry(row)?)?;
    }
    Ok(())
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
            db.execute("INSERT INTO own (number) VALUES (?1)", [entry.index])?;
        }
        tree.push(leaf_hash(&entry.id))?;
        time = entry.time;
    }
    tree.save()?;
    let root = tree.root()?;
    let note = signer.sign(tree.size(), root, time)?;
    let sql = "INSERT INTO checkpoint (size, note) VALUES (?1, ?2)";
    db.execute(sql, params![tree.size(), note.into_bytes()])?;
    Ok((tree.size(), root))
}

fn insert(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let sql = "INSERT INTO entry (number, id, time, statement, classical)
        VALUES (?1, ?2, ?3, ?4, ?5)";
    let values = params![entry.index, entry.id, entry.time, entry.statement, entry.classical];
    db.execute(sql, values)?;
    Ok(())
}

/// The format of 0.1.0-alpha.2. Logs of a later one open, or are converted
/// (SRV-906).
const LAST_FORMAT_WITHOUT_PROMISE: i32 = 5;

fn check_format(db: &Connection) -> Result<(), Error> {
    let number = |name| db.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
    if number("application_id")? != APPLICATION_ID {
        return Err(Error::new("the file is not a log of scitt-server"));
    }
    let format = number("user_version")?;
    if format != FORMAT {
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
        assert_eq!(store.confirm(&anchor), Ok(Standing::Confirmed));
        store.append(&[entry(2), entry(3)], Maker::Issuer, &signer).expect("two entries");
        assert!(store.append(&[entry(4), entry(2)], Maker::Issuer, &signer).is_err(), "one twice");
        assert!(store.append(&[entry(4)], Maker::Issuer, &signer).is_err(), "after a failed write");
        assert!(store.find(&[2; 32]).is_err(), "nothing is read either");
        drop(store);
        let store = Store::open(&path).expect("the log");
        assert_eq!(store.size(), 4, "what was committed");
        assert_eq!(store.find(&[4; 32]), Ok(None), "what was not");
        drop(store);
        std::fs::remove_file(&path).expect("the file");
        std::fs::remove_file(&anchor).expect("the anchor file");
    }
}
