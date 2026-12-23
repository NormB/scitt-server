// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What a witness keeps, in its SQLite file: the last checkpoint that it signed
//! of each log, and the evidence.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use scitt::checkpoint::{Fork, KeyLine, SignedCheckpoint};
use scitt::tree::Hash;

use super::{Evidence, EvidenceKind};
use crate::Error;
use crate::store::{configure, move_to_database};

/// Marks a file as the state of a witness.
const APPLICATION_ID: i32 = 0x7769_746e;
/// The format of the tables. A program refuses every other one.
const FORMAT: i32 = 1;

/// After how many writes the write-ahead log is moved into the database.
const WRITES_PER_CHECKPOINT: u32 = 256;

/// The most checkpoints with a wrong proof that are kept of one log.
pub(super) const MAX_SUSPECTS: usize = 16;

/// There is no table of logs: a log without a row in `state` was never signed
/// for, and each row is read at the start, whatever the file of logs says.
const TABLES: &str = "
    CREATE TABLE key (
        number INTEGER PRIMARY KEY,
        line TEXT NOT NULL UNIQUE
    ) STRICT;
    CREATE TABLE state (
        origin TEXT PRIMARY KEY,
        note TEXT NOT NULL
    ) STRICT;
    CREATE TABLE fork (
        origin TEXT PRIMARY KEY,
        first TEXT NOT NULL,
        second TEXT NOT NULL
    ) STRICT;
    CREATE TABLE suspect (
        number INTEGER PRIMARY KEY,
        origin TEXT NOT NULL,
        size INTEGER NOT NULL,
        root BLOB NOT NULL,
        note TEXT NOT NULL,
        UNIQUE (origin, size, root)
    ) STRICT;
    CREATE TABLE newer (
        origin TEXT PRIMARY KEY,
        note TEXT NOT NULL
    ) STRICT;
";

/// The state of a witness, open for writing.
#[derive(Debug)]
pub(super) struct Store {
    db: Connection,
    writes: u32,
    /// A write failed, and nobody knows what is on the disk.
    failed: bool,
}

impl Store {
    /// Makes the file of a new witness.
    pub(super) fn create(path: &Path, keys: &[KeyLine]) -> Result<(), Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(path, flags)?;
        configure(&db)?;
        let transaction = db.transaction()?;
        transaction.execute_batch(TABLES)?;
        for key in keys {
            transaction.execute("INSERT INTO key (line) VALUES (?1)", [key.to_string()])?;
        }
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", FORMAT)?;
        transaction.commit()?;
        db.close().map_err(|(_, error)| error.into())
    }

    /// Opens the state. A file that is missing is an error: it is not made.
    pub(super) fn open(path: &Path) -> Result<Self, Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        check_format(&db)?;
        configure(&db)?;
        // A process that was killed may have left a state that it had not
        // synced yet. It must be on the disk before anybody hears of it.
        move_to_database(&db, "TRUNCATE")?;
        // A row that a damaged file hides would make a log look new.
        let found: String = db.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
        if found != "ok" {
            return Err(Error::new(format!("the database is damaged: {found}")));
        }
        Ok(Self { db, writes: 0, failed: false })
    }

    /// The keys that the witness was made with.
    pub(super) fn keys(&self) -> Result<Vec<KeyLine>, Error> {
        let lines =
            rows(&self.db, "SELECT line FROM key ORDER BY number", |row| row.get::<_, String>(0))?;
        lines.iter().map(|line| Ok(line.parse()?)).collect()
    }

    /// The last checkpoint of every log that the witness ever signed for.
    pub(super) fn states(&self) -> Result<Vec<(String, String)>, Error> {
        rows(&self.db, "SELECT origin, note FROM state", |row| Ok((row.get(0)?, row.get(1)?)))
    }

    /// The logs of which a fork is kept.
    pub(super) fn forks(&self) -> Result<Vec<String>, Error> {
        rows(&self.db, "SELECT origin FROM fork", |row| row.get(0))
    }

    /// The logs that have shown that the state is an older copy.
    pub(super) fn old_copies(&self) -> Result<Vec<String>, Error> {
        rows(&self.db, "SELECT origin FROM newer", |row| row.get(0))
    }

    /// Log, size and root of each checkpoint with a wrong proof, oldest first.
    pub(super) fn suspects(&self) -> Result<Vec<(String, u64, Hash)>, Error> {
        rows(&self.db, "SELECT origin, size, root FROM suspect ORDER BY number", |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
    }

    /// An error if a write has failed: what is on the disk is known only when
    /// the state is opened again.
    pub(super) fn usable(&self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::new("an earlier write of the state failed"));
        }
        Ok(())
    }

    /// Replaces the last checkpoint of a log, `None` if there was none. It is on
    /// the disk after that. An error if the database has another one than `old`:
    /// then somebody else has written to it, and the decision is worth nothing.
    pub(super) fn store(
        &mut self,
        origin: &str,
        old: Option<&str>,
        note: &str,
    ) -> Result<(), Error> {
        self.write(|transaction| {
            let changed = if let Some(old) = old {
                let sql = "UPDATE state SET note = ?3 WHERE origin = ?1 AND note = ?2";
                transaction.execute(sql, [origin, old, note])?
            } else {
                let sql = "INSERT INTO state (origin, note) VALUES (?1, ?2) ON CONFLICT DO NOTHING";
                transaction.execute(sql, [origin, note])?
            };
            if changed == 1 {
                return Ok(());
            }
            Err(Error::new(format!(
                "somebody else has changed the state of {origin} while this witness runs"
            )))
        })
    }

    /// Keeps the first fork of a log. A later one changes nothing.
    pub(super) fn keep_fork(&mut self, origin: &str, fork: &Fork) -> Result<(), Error> {
        self.write(|transaction| {
            let sql = "INSERT INTO fork (origin, first, second) VALUES (?1, ?2, ?3)
                ON CONFLICT DO NOTHING";
            transaction
                .execute(sql, [origin, &fork.first.to_string(), &fork.second.to_string()])?;
            Ok(())
        })
    }

    /// Keeps a checkpoint with a wrong proof, and of those of its log only the
    /// last [`MAX_SUSPECTS`].
    pub(super) fn keep_suspect(&mut self, note: &SignedCheckpoint) -> Result<(), Error> {
        let checkpoint = note.checkpoint();
        self.write(|transaction| {
            let sql = "INSERT INTO suspect (origin, size, root, note) VALUES (?1, ?2, ?3, ?4)";
            let (origin, size, root) = (checkpoint.origin(), checkpoint.size(), checkpoint.root());
            transaction.execute(sql, params![origin, size, root, note.to_string()])?;
            let sql = "DELETE FROM suspect WHERE origin = ?1 AND number NOT IN (
                SELECT number FROM suspect WHERE origin = ?1 ORDER BY number DESC LIMIT ?2)";
            transaction.execute(sql, params![origin, MAX_SUSPECTS])?;
            Ok(())
        })
    }

    /// Keeps the checkpoint that shows that the state of a log is an older copy.
    pub(super) fn keep_newer(&mut self, origin: &str, note: &str) -> Result<(), Error> {
        self.write(|transaction| {
            let sql = "INSERT INTO newer (origin, note) VALUES (?1, ?2) ON CONFLICT DO NOTHING";
            transaction.execute(sql, [origin, note])?;
            Ok(())
        })
    }

    /// One transaction, which is on the disk when this returns. After an error
    /// nothing more is written.
    fn write(
        &mut self,
        change: impl FnOnce(&Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.usable()?;
        self.failed = true;
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        change(&transaction)?;
        transaction.commit()?;
        self.writes += 1;
        if self.writes >= WRITES_PER_CHECKPOINT {
            move_to_database(&self.db, "PASSIVE")?;
            self.writes = 0;
        }
        self.failed = false;
        Ok(())
    }
}

/// Reads the evidence. The witness can run meanwhile.
pub(super) fn evidence(path: &Path) -> Result<Vec<Evidence>, Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(path, flags)?;
    check_format(&db)?;
    let mut found = Vec::new();
    for (kind, sql) in [
        (EvidenceKind::Fork, "SELECT origin, first, second FROM fork ORDER BY origin"),
        (
            EvidenceKind::OldCopy,
            // Without a state the witness has forgotten the log.
            "SELECT origin, newer.note, state.note FROM newer LEFT JOIN state USING (origin)
                ORDER BY origin",
        ),
        (EvidenceKind::Suspect, "SELECT origin, note, NULL FROM suspect ORDER BY origin, number"),
    ] {
        found.extend(rows(&db, sql, |row| {
            let notes = [Some(row.get(1)?), row.get(2)?];
            Ok(Evidence { origin: row.get(0)?, kind, notes: notes.into_iter().flatten().collect() })
        })?);
    }
    Ok(found)
}

fn rows<T>(
    db: &Connection,
    sql: &str,
    row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, Error> {
    Ok(db.prepare(sql)?.query_map([], row)?.collect::<rusqlite::Result<_>>()?)
}

fn check_format(db: &Connection) -> Result<(), Error> {
    let number = |name| db.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
    if number("application_id")? != APPLICATION_ID {
        return Err(Error::new("the file is not the state of a witness"));
    }
    let format = number("user_version")?;
    if format != FORMAT {
        return Err(Error::new(format!(
            "the state has format {format}, and this version of scitt-server has {FORMAT}"
        )));
    }
    Ok(())
}
