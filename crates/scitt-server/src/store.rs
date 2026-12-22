// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The log in its SQLite file, and its tree in memory.
//!
//! The file holds the entries in order, and the size and root of the tree.
//! The hashes of the tree are computed from the entries at each start: 64
//! bytes of memory for each entry.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};
use scitt::receipt::InclusionProof;
use scitt::statement::CoseStatement;
use scitt::tree::{self, Hash, Subtree, TreeError, leaf_hash, node_hash};

use crate::Error;

/// Marks a file as one of this program: "scit".
const APPLICATION_ID: i32 = 0x7363_6974;
/// The format of the tables. A program refuses every other one.
const FORMAT: i32 = 1;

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
        url TEXT NOT NULL,
        size INTEGER NOT NULL,
        root BLOB NOT NULL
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

fn entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry { index: row.get(0)?, id: row.get(1)?, time: row.get(2)?, statement: row.get(3)? })
}

/// The hashes of all complete subtrees, by level.
#[derive(Debug, Default)]
struct Tree {
    levels: Vec<Vec<Hash>>,
}

impl Tree {
    fn size(&self) -> u64 {
        self.levels.first().map_or(0, |leaves| leaves.len() as u64)
    }

    fn push(&mut self, leaf: Hash) {
        let mut hash = leaf;
        for level in 0.. {
            if level == self.levels.len() {
                self.levels.push(Vec::new());
            }
            let row = &mut self.levels[level];
            row.push(hash);
            // An even number: the last two have a parent.
            let [.., left, right] = row.as_slice() else { return };
            if row.len() % 2 == 1 {
                return;
            }
            hash = node_hash(left, right);
        }
    }

    fn hash_of(&self, subtree: Subtree) -> Result<Hash, TreeError> {
        let row = usize::try_from(subtree.level).ok().and_then(|level| self.levels.get(level));
        let hash = usize::try_from(subtree.index).ok().and_then(|index| row?.get(index));
        hash.copied().ok_or(TreeError::MissingHash)
    }

    fn root(&self) -> Result<Hash, TreeError> {
        tree::root(self.size(), |subtree| self.hash_of(subtree))
    }
}

/// A log that is open for writing.
#[derive(Debug)]
pub(crate) struct Store {
    db: Connection,
    tree: Tree,
    url: String,
    /// A write failed, and nobody knows what is on the disk.
    failed: bool,
}

impl Store {
    /// Makes the file of a new log with its first entries, all or nothing.
    pub(crate) fn create(path: &Path, url: &str, entries: &[Entry]) -> Result<(), Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(path, flags)?;
        configure(&db)?;
        let mut tree = Tree::default();
        let transaction = db.transaction()?;
        transaction.execute_batch(TABLES)?;
        for entry in entries {
            insert(&transaction, entry)?;
            tree.push(leaf_hash(&entry.id));
        }
        transaction.execute(
            "INSERT INTO log (only, url, size, root) VALUES (1, ?1, ?2, ?3)",
            params![url, tree.size(), tree.root()?],
        )?;
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", FORMAT)?;
        transaction.commit()?;
        db.close().map_err(|(_, error)| error.into())
    }

    /// Opens a log, computes its tree from the entries and compares it with
    /// the root that the file holds.
    pub(crate) fn open(path: &Path) -> Result<Self, Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        check_format(&db)?;
        configure(&db)?;
        // A process that was killed may have left entries that it had not
        // synced yet. They are visible now, so they must be on the disk before
        // anybody hears of them.
        move_to_database(&db, "TRUNCATE")?;

        let (url, size, root) = state(&db)?;
        let mut tree = Tree::default();
        let mut ids = db.prepare("SELECT number, id FROM entry ORDER BY number")?;
        let mut rows = ids.query([])?;
        while let Some(row) = rows.next()? {
            let (index, id): (u64, Hash) = (row.get(0)?, row.get(1)?);
            if index != tree.size() {
                return Err(Error::new(format!("entry {} is missing", tree.size())));
            }
            tree.push(leaf_hash(&id));
        }
        drop(rows);
        drop(ids);
        if (tree.size(), tree.root()?) != (size, root) {
            return Err(Error::new("the entries do not give the size and root of the log"));
        }
        Ok(Self { db, tree, url, failed: false })
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    pub(crate) fn size(&self) -> u64 {
        self.tree.size()
    }

    /// The entry with this identifier.
    ///
    /// Only the identifier is in the tree, so the statement is compared with
    /// it before anybody relies on it.
    pub(crate) fn find(&self, id: &Hash) -> Result<Option<Entry>, Error> {
        self.check()?;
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

    /// The entry at `index`.
    pub(crate) fn at(&self, index: u64) -> Result<Entry, Error> {
        self.check()?;
        let sql = "SELECT number, id, time, statement FROM entry WHERE number = ?1";
        Ok(self.db.query_row(sql, [index], entry)?)
    }

    /// Adds an entry, and returns when it is on the disk.
    ///
    /// After an error nothing more is read or written: whether the entry is on
    /// the disk is known only when the log is opened again.
    pub(crate) fn append(
        &mut self,
        id: &Hash,
        time: u64,
        statement: Vec<u8>,
    ) -> Result<Entry, Error> {
        self.check()?;
        let new = Entry { index: self.size(), id: *id, time, statement };
        self.failed = true;
        self.commit(&new)?;
        self.failed = false;
        Ok(new)
    }

    fn commit(&mut self, new: &Entry) -> Result<(), Error> {
        self.tree.push(leaf_hash(&new.id));
        let (size, root) = (self.tree.size(), self.tree.root()?);
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert(&transaction, new)?;
        let changed = transaction.execute(
            "UPDATE log SET size = ?1, root = ?2 WHERE size = ?3",
            params![size, root, new.index],
        )?;
        if changed != 1 {
            return Err(Error::new("somebody else wrote to the log"));
        }
        transaction.commit()?;
        if size.is_multiple_of(ENTRIES_PER_CHECKPOINT) {
            move_to_database(&self.db, "PASSIVE")?;
        }
        Ok(())
    }

    /// The inclusion proof of the entry at `index` in the tree of now.
    pub(crate) fn proof(&self, index: u64) -> Result<InclusionProof, Error> {
        let size = self.size();
        let path = tree::inclusion_proof(index, size, |subtree| self.tree.hash_of(subtree))?;
        Ok(InclusionProof::new(index, size, path))
    }

    fn check(&self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::new("an earlier write to the log failed"));
        }
        Ok(())
    }
}

/// Reads every entry of a log in order, without changing the file. Returns the
/// size and root that the file states.
pub(crate) fn read_all(
    path: &Path,
    mut each: impl FnMut(Entry) -> Result<(), Error>,
) -> Result<(u64, Hash), Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut db = Connection::open_with_flags(path, flags)?;
    check_format(&db)?;
    // One transaction, so that a service that runs changes nothing meanwhile.
    let transaction = db.transaction()?;
    let damage: String =
        transaction.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    if damage != "ok" {
        return Err(Error::new(format!("the database is damaged: {damage}")));
    }
    let (_, size, root) = state(&transaction)?;
    let mut query =
        transaction.prepare("SELECT number, id, time, statement FROM entry ORDER BY number")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        each(entry(row)?)?;
    }
    Ok((size, root))
}

fn insert(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let sql = "INSERT INTO entry (number, id, time, statement) VALUES (?1, ?2, ?3, ?4)";
    db.execute(sql, params![entry.index, entry.id, entry.time, entry.statement])?;
    Ok(())
}

fn state(db: &Connection) -> Result<(String, u64, Hash), Error> {
    let sql = "SELECT url, size, root FROM log";
    Ok(db.query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?)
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
    use scitt::tree::{Frontier, verify_inclusion};

    use super::*;

    #[test]
    fn the_tree_is_that_of_the_library() {
        let mut tree = Tree::default();
        let mut expected = Frontier::new();
        assert_eq!(tree.root(), Ok(expected.root()), "no entries");
        for size in 1..=130_u64 {
            let leaf = leaf_hash(&size.to_be_bytes());
            tree.push(leaf);
            expected.push(&leaf).expect("a small tree");
            let root = expected.root();
            assert_eq!((tree.size(), tree.root()), (size, Ok(root)), "{size} entries");
            for index in 0..size {
                let path = tree::inclusion_proof(index, size, |subtree| tree.hash_of(subtree));
                let path = path.expect("a proof");
                let leaf = leaf_hash(&(index + 1).to_be_bytes());
                assert_eq!(verify_inclusion(&leaf, index, size, &path, &root), Ok(()));
            }
        }
    }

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
        Store::create(&path, "https://log.example", &[entry(0), entry(1)]).expect("a log");
        let mut store = Store::open(&path).expect("the log");
        let setting = |name| store.db.pragma_query_value(None, name, |row| row.get(0));
        let mode: String =
            store.db.pragma_query_value(None, "journal_mode", |row| row.get(0)).expect("a mode");
        assert_eq!(mode, "wal", "journal_mode");
        for (name, expected) in [("synchronous", 2_i64), ("secure_delete", 1)] {
            assert_eq!(setting(name), Ok(expected), "{name}");
        }
        store.append(&[2; 32], 1, vec![2]).expect("an entry");
        assert!(store.append(&[2; 32], 1, vec![2]).is_err(), "the same entry again");
        assert!(store.append(&[3; 32], 1, vec![3]).is_err(), "after a failed write");
        assert!(store.find(&[2; 32]).is_err(), "nothing is read either");
        drop(store);
        let store = Store::open(&path).expect("the log");
        assert_eq!(store.size(), 3, "what was committed");
        assert_eq!(store.find(&[3; 32]), Ok(None), "what was not");
        drop(store);
        std::fs::remove_file(&path).expect("the file");
    }
}
