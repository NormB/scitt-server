// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The log in its SQLite file: the entries in order, the tiles of the tree, and
//! a signed checkpoint for each commit.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};
use scitt::checkpoint::KeyLine;
use scitt::receipt::InclusionProof;
use scitt::statement::{CoseStatement, Statement};
use scitt::tree::{Hash, leaf_hash};

use crate::Error;
use crate::batch::Place;
use crate::checkpoint::{self, Signer};
use crate::metrics::LogNumbers;
use crate::policy::Rules;
use crate::tiles::{self, Check, Request, Tree};

/// Marks a file as one of this program: "scit".
const APPLICATION_ID: i32 = 0x7363_6974;
/// The format of the tables. A program refuses every other one.
const FORMAT: i32 = 3;

/// After how many entries the write-ahead log is moved into the database.
const ENTRIES_PER_CHECKPOINT: u64 = 256;

const TABLES: &str = "
    CREATE TABLE entry (
        number INTEGER PRIMARY KEY,
        id BLOB NOT NULL UNIQUE,
        time INTEGER NOT NULL,
        statement BLOB NOT NULL
    ) STRICT;
    CREATE TABLE log (
        only INTEGER PRIMARY KEY CHECK (only = 1),
        url TEXT NOT NULL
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
}

/// Who makes an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Maker {
    Issuer,
    /// The service itself: a statement that changes the rules.
    Own,
}

fn entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry { index: row.get(0)?, id: row.get(1)?, time: row.get(2)?, statement: row.get(3)? })
}

/// A log that is open for writing.
#[derive(Debug)]
pub(crate) struct Store {
    db: Connection,
    size: u64,
    /// The entries that may be in the write-ahead log only.
    in_journal: u64,
    /// A write failed, and nobody knows what is on the disk.
    failed: bool,
    numbers: Arc<LogNumbers>,
}

impl Store {
    /// Makes the file of a new log with its first entries, all or nothing.
    pub(crate) fn create(
        path: &Path,
        url: &str,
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
        transaction.execute("INSERT INTO log (only, url) VALUES (1, ?1)", [url])?;
        add(&transaction, 0, entries, Maker::Own, signer)?;
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", FORMAT)?;
        transaction.commit()?;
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
        let numbers = Arc::new(LogNumbers::default());
        numbers.set_entries(size);
        Ok(Self { db, size, in_journal: 0, failed: false, numbers })
    }

    /// Computes the tree again from the entries, and compares it with the tiles
    /// and with the newest checkpoint, which `keys` must have signed.
    pub(crate) fn check(&self, keys: &[KeyLine]) -> Result<(), Error> {
        let mut check = Check::new(&self.db);
        let mut ids = self.db.prepare("SELECT number, id FROM entry ORDER BY number")?;
        let mut rows = ids.query([])?;
        while let Some(row) = rows.next()? {
            let (index, id): (u64, Hash) = (row.get(0)?, row.get(1)?);
            if index != check.size() {
                return Err(Error::new(format!("entry {} is missing", check.size())));
            }
            check.push(&leaf_hash(&id))?;
        }
        check.finish()?;
        let newest = self.checkpoint(None)?;
        let newest = newest.ok_or_else(|| Error::new("the log has no checkpoint"))?;
        if checkpoint::verify(&newest, keys)? != (check.size(), check.root()) {
            return Err(Error::new("the entries do not give the newest checkpoint"));
        }
        Ok(())
    }

    /// The address of the service.
    pub(crate) fn url(&self) -> Result<String, Error> {
        Ok(self.db.query_row("SELECT url FROM log", [], |row| row.get(0))?)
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
        let sql = "SELECT number, id, time, statement FROM entry WHERE id = ?1";
        let Some(entry) = self.db.query_row(sql, [id], entry).optional()? else {
            return Ok(None);
        };
        let stored = CoseStatement::read(&entry.statement);
        if !stored.is_ok_and(|statement| statement.entry() == *id) {
            let text = "the stored statement is not the one that was registered";
            return Err(Error::new(text).within(&format!("entry {}", entry.index)));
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
        statements: Vec<(Hash, Vec<u8>)>,
        time: u64,
        signer: &Signer,
    ) -> Result<Vec<Place>, Error> {
        let mut new: Vec<Entry> = Vec::new();
        let mut places: Vec<(u64, u64)> = Vec::with_capacity(statements.len());
        let mut in_batch: HashMap<Hash, u64> = HashMap::new();
        for (id, statement) in statements {
            if let Some(index) = in_batch.get(&id) {
                places.push((*index, time));
            } else if let Some(found) = self.find(&id)? {
                places.push((found.index, found.time));
            } else {
                let index = self.size + new.len() as u64;
                in_batch.insert(id, index);
                places.push((index, time));
                new.push(Entry { index, id, time, statement });
            }
        }
        if !new.is_empty() {
            self.append(&new, Maker::Issuer, signer)?;
        }
        let mut tree = Tree::new(&self.db, self.size);
        let place = |(index, time)| Ok(Place { time, proof: tree.proof(index)? });
        places.into_iter().map(place).collect()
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
        self.failed = true;
        let start = Instant::now();
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let size = add(&transaction, self.size, new, maker, signer)?;
        transaction.commit()?;
        self.numbers.add_commit(start.elapsed());
        self.numbers.set_entries(size);
        self.in_journal += new.len() as u64;
        if self.in_journal >= ENTRIES_PER_CHECKPOINT {
            move_to_database(&self.db, "PASSIVE")?;
            self.in_journal = 0;
        }
        self.size = size;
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
        let sql = "SELECT number, id, time, statement FROM entry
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

/// The checkpoint of this size, or the newest.
pub(crate) fn checkpoint_of(db: &Connection, size: Option<u64>) -> Result<Option<Vec<u8>>, Error> {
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

/// The rules in force: what the statements of the service itself say, one after
/// the other.
pub(crate) fn rules(db: &Connection) -> Result<Rules, Error> {
    let sql = "SELECT number, id, time, statement FROM entry
        WHERE number IN (SELECT number FROM own) ORDER BY number";
    let mut query = db.prepare(sql)?;
    let own: Vec<Entry> = query.query_map([], entry)?.collect::<Result<_, _>>()?;
    let [first, second, later @ ..] = own.as_slice() else {
        return Err(Error::new("the log has no policy and keys"));
    };
    let mut rules = Rules::first(&first.statement, &second.statement)?;
    for entry in later {
        let place = format!("entry {}", entry.index);
        let next = Statement::read(&entry.statement).map_err(Error::from);
        next.and_then(|statement| rules.next(&statement)).map_err(|e| e.within(&place))?;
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
    let mut query = db.prepare("SELECT number, id, time, statement FROM entry ORDER BY number")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        each(entry(row)?)?;
    }
    Ok(())
}

/// Adds entries to a log of `size` entries, with the tiles and the checkpoint
/// of the new size, which it returns.
fn add(
    db: &Connection,
    size: u64,
    entries: &[Entry],
    maker: Maker,
    signer: &Signer,
) -> Result<u64, Error> {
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
    let note = signer.sign(tree.size(), tree.root()?, time)?;
    let sql = "INSERT INTO checkpoint (size, note) VALUES (?1, ?2)";
    db.execute(sql, params![tree.size(), note.into_bytes()])?;
    Ok(tree.size())
}

fn insert(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let sql = "INSERT INTO entry (number, id, time, statement) VALUES (?1, ?2, ?3, ?4)";
    db.execute(sql, params![entry.index, entry.id, entry.time, entry.statement])?;
    Ok(())
}

fn check_format(db: &Connection) -> Result<(), Error> {
    let number = |name| db.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
    if number("application_id")? != APPLICATION_ID {
        return Err(Error::new("the file is not a log of scitt-server"));
    }
    let format = number("user_version")?;
    if format != FORMAT {
        return Err(Error::new(format!(
            "the log has format {format}, and this version of scitt-server has {FORMAT}"
        )));
    }
    Ok(())
}

/// The settings that make a commit return only when the entry is on the disk.
/// Each is read back, because SQLite ignores one that it cannot have.
fn configure(db: &Connection) -> Result<(), Error> {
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
fn move_to_database(db: &Connection, mode: &str) -> Result<(), Error> {
    let busy: i64 =
        db.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |row| row.get(0))?;
    if busy != 0 && mode == "TRUNCATE" {
        return Err(Error::new("another process has the log open: try again when it is done"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        let signer = Signer::generate("log.example/tlog/1", true).expect("keys");
        Store::create(&path, "https://log.example", &[entry(0), entry(1)], &signer).expect("a log");
        let mut store = Store::open(&path).expect("the log");
        let setting = |name| store.db.pragma_query_value(None, name, |row| row.get(0));
        let mode: String =
            store.db.pragma_query_value(None, "journal_mode", |row| row.get(0)).expect("a mode");
        assert_eq!(mode, "wal", "journal_mode");
        for (name, expected) in [("synchronous", 2_i64), ("secure_delete", 1)] {
            assert_eq!(setting(name), Ok(expected), "{name}");
        }
        store.append(&[entry(2), entry(3)], Maker::Issuer, &signer).expect("two entries");
        assert!(store.append(&[entry(4), entry(2)], Maker::Issuer, &signer).is_err(), "one twice");
        assert!(store.append(&[entry(4)], Maker::Issuer, &signer).is_err(), "after a failed write");
        assert!(store.find(&[2; 32]).is_err(), "nothing is read either");
        drop(store);
        let store = Store::open(&path).expect("the log");
        store.check(&signer.lines()).expect("a good log");
        assert_eq!(store.size(), 4, "what was committed");
        assert_eq!(store.find(&[4; 32]), Ok(None), "what was not");
        drop(store);
        std::fs::remove_file(&path).expect("the file");
    }
}
