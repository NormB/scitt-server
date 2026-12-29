// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The database of a copy. It has the tables of a log, and beside them the issuer,
//! the subject and the digest of each entry, each with an index.
//!
//! What is past the newest checkpoint was checked, but no checkpoint covers it
//! yet: nobody outside of `follow` sees it.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};
use scitt::checkpoint::KeyLine;
use scitt::statement::Statement;
use scitt::tree::leaf_hash;

use super::replay::{Checked, Replay};
use super::source::Split;
use super::{Signed, seen};
use crate::files::{self, WriteLock};
use crate::tiles::{self, Tree};
use crate::{Error, store};

/// Marks a file as a copy: "scic".
const APPLICATION_ID: i32 = 0x7363_6963;
const FORMAT: i32 = 2;

/// The oldest format that can be read. It has no digests.
const OLDEST_FORMAT: i32 = 1;

pub(super) const TABLES: &str = "
    CREATE TABLE claim (
        number INTEGER PRIMARY KEY REFERENCES entry (number),
        issuer TEXT NOT NULL,
        subject TEXT NOT NULL,
        digest BLOB
    ) STRICT;
    CREATE INDEX claim_issuer ON claim (issuer, number);
    CREATE INDEX claim_subject ON claim (subject, number);
    CREATE INDEX claim_digest ON claim (digest, number);
    CREATE TABLE copy (
        only INTEGER PRIMARY KEY CHECK (only = 1),
        key TEXT NOT NULL,
        is_given INTEGER NOT NULL,
        reported INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE fork (
        only INTEGER PRIMARY KEY CHECK (only = 1),
        first BLOB NOT NULL,
        second BLOB NOT NULL,
        hashes BLOB NOT NULL
    ) STRICT;
";

/// Why nothing goes on from a copy with evidence.
pub(crate) const FORKED: &str = "FORK: the log signed two different trees. The copy has both \
    checkpoints, and does not go on";

/// Memory for pages of the database, in KiB. Each new entry changes a page of
/// the indexes at a place that nobody can foresee.
const CACHE_KIB: u32 = 65_536;

/// A copy that this process alone writes to.
#[derive(Debug)]
pub(crate) struct Copy {
    db: Connection,
    /// The last field, so that it is given back after the database is closed.
    _lock: WriteLock,
}

impl Copy {
    /// Opens the copy in `directory`, or makes an empty one, which has no key.
    pub(crate) fn open(directory: &Path) -> Result<Self, Error> {
        if !directory.is_dir() {
            files::create_directory(directory)?;
        }
        let path = directory.join(files::COPY);
        if !files::is_file(&path)? {
            // A run that was killed at its start can have left the lock.
            for file in directory.read_dir().map_err(Error::file(directory))? {
                let name = file.map_err(Error::file(directory))?.file_name();
                if !files::is_lock(&name) {
                    let place = directory.display();
                    let text = format!("{place}: the directory has other files than a copy");
                    return Err(Error::new(text));
                }
            }
        }
        let lock = WriteLock::take(directory)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(&path, flags)?;
        store::configure(&db)?;
        db.execute_batch(&format!("PRAGMA cache_size = -{CACHE_KIB}"))?;
        let tables: u64 =
            db.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if tables == 0 {
            let transaction = db.transaction()?;
            transaction.execute_batch(store::TABLES)?;
            transaction.execute_batch(tiles::TABLE)?;
            transaction.execute_batch(TABLES)?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            transaction.pragma_update(None, "user_version", FORMAT)?;
            transaction.commit()?;
            files::sync_directory(directory)?;
        }
        convert(&mut db)?;
        Ok(Self { db, _lock: lock })
    }

    /// The key of the log, which never changes, if a run has got that far.
    pub(crate) fn key(&self) -> Result<Option<KeyLine>, Error> {
        key(&self.db)
    }

    /// Says for good whose copy this is.
    pub(crate) fn set_key(&self, key: &KeyLine) -> Result<(), Error> {
        let sql = "INSERT INTO copy (only, key, is_given, reported) VALUES (1, ?1, 0, 0)";
        self.db.execute(sql, [key.to_string()])?;
        Ok(())
    }

    /// Whether somebody gave the key, and it is not only what the log says. `now`:
    /// this run has it.
    pub(crate) fn key_is_given(&self, now: bool) -> Result<bool, Error> {
        if now {
            self.db.execute("UPDATE copy SET is_given = 1 WHERE is_given = 0", [])?;
        }
        Ok(self.db.query_row("SELECT is_given FROM copy", [], |row| row.get(0))?)
    }

    /// The newest checkpoint.
    pub(crate) fn newest(&self, key: &KeyLine) -> Result<Option<Signed>, Error> {
        let note = store::checkpoint_of(&self.db, None)?;
        note.map(|note| Signed::read(note, key)).transpose()
    }

    /// The entries that are here, also those that no checkpoint covers yet.
    pub(crate) fn held(&self) -> Result<u64, Error> {
        held(&self.db)
    }

    /// The tree of the first `size` entries.
    pub(crate) fn tree(&self, size: u64) -> Tree<'_> {
        Tree::new(&self.db, size)
    }

    /// Everything that the entries after those that are here depend on.
    pub(crate) fn replay(&self) -> Result<Replay, Error> {
        replay(&self.db)
    }

    /// Adds entries, and returns when they are on the disk.
    pub(crate) fn add(&mut self, entries: &[Checked]) -> Result<(), Error> {
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        add(&transaction, entries)?;
        let sql = "INSERT INTO claim (number, issuer, subject, digest) VALUES (?1, ?2, ?3, ?4)";
        let mut query = transaction.prepare(sql)?;
        for Checked { entry, issuer, subject, digest, .. } in entries {
            query.execute(params![entry.index, issuer, subject, digest])?;
        }
        drop(query);
        transaction.commit()?;
        store::move_to_database(&self.db, "PASSIVE")
    }

    /// Adds the checkpoint of all entries that are here.
    pub(crate) fn finish(&self, signed: &Signed) -> Result<(), Error> {
        let sql = "INSERT INTO checkpoint (size, note) VALUES (?1, ?2)";
        self.db.execute(sql, params![signed.size, signed.note])?;
        store::move_to_database(&self.db, "PASSIVE")
    }

    /// The checkpoint that is here has got more signatures of witnesses.
    pub(crate) fn replace(&self, signed: &Signed) -> Result<(), Error> {
        let sql = "UPDATE checkpoint SET note = ?2 WHERE size = ?1";
        self.db.execute(sql, params![signed.size, signed.note])?;
        Ok(())
    }

    /// Takes the entries from `size` on away.
    pub(crate) fn cut(&mut self, size: u64) -> Result<(), Error> {
        let transaction = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for table in ["claim", "own", "entry"] {
            transaction.execute(&format!("DELETE FROM {table} WHERE number >= ?1"), [size])?;
        }
        tiles::cut(&transaction, size)?;
        transaction.commit()?;
        Ok(())
    }

    /// The entries up to this size were reported.
    pub(crate) fn reported(&self) -> Result<u64, Error> {
        Ok(self.db.query_row("SELECT reported FROM copy", [], |row| row.get(0))?)
    }

    pub(crate) fn set_reported(&self, size: u64) -> Result<(), Error> {
        self.db.execute("UPDATE copy SET reported = ?1", [size])?;
        Ok(())
    }

    pub(crate) const fn db(&self) -> &Connection {
        &self.db
    }

    /// Whether the log was found to have signed two trees.
    pub(crate) fn has_fork(&self) -> Result<bool, Error> {
        has_fork(&self.db)
    }

    /// Keeps the evidence for good. If the sizes are not the same, `split` has the
    /// hashes that the log signed with the newer one.
    pub(crate) fn keep_fork(
        &self,
        first: &Signed,
        second: &Signed,
        split: Option<&Split>,
    ) -> Result<(), Error> {
        let hashes = split.map(Split::to_bytes).unwrap_or_default();
        let sql = "INSERT INTO fork (only, first, second, hashes) VALUES (1, ?1, ?2, ?3)";
        self.db.execute(sql, params![first.note, second.note, hashes])?;
        Ok(())
    }
}

/// Adds entries with their tiles to the tables that a log and a copy both have.
pub(crate) fn add(db: &Connection, entries: &[Checked]) -> Result<(), Error> {
    let Some(first) = entries.first() else { return Ok(()) };
    let mut tree = Tree::new(db, first.entry.index);
    for Checked { entry, is_own, .. } in entries {
        store::insert(db, entry).or_else(|error| {
            let sql = "SELECT number FROM entry WHERE id = ?1";
            let first = db.query_row(sql, [entry.id], |row| row.get(0)).optional()?;
            Err(first.map_or(error, |first| seen::twice(first, entry.index)))
        })?;
        if *is_own {
            store::insert_own(db, entry.index)?;
        }
        tree.push(leaf_hash(&entry.id))?;
    }
    tree.save()
}

/// The number of entries, whose numbers have no gap.
pub(crate) fn held(db: &Connection) -> Result<u64, Error> {
    let sql = "SELECT number + 1 FROM entry ORDER BY number DESC LIMIT 1";
    Ok(db.query_row(sql, [], |row| row.get(0)).optional()?.unwrap_or(0))
}

/// Goes on after the entries of a database.
pub(crate) fn replay(db: &Connection) -> Result<Replay, Error> {
    let size = held(db)?;
    if size == 0 {
        return Ok(Replay::new());
    }
    let time = "SELECT time FROM entry ORDER BY number DESC LIMIT 1";
    let time = db.query_row(time, [], |row| row.get(0))?;
    let own = "SELECT EXISTS (SELECT 1 FROM own WHERE number = ?1)";
    let is_own = db.query_row(own, [size - 1], |row| row.get(0))?;
    Ok(Replay::after(store::rules(db)?, Tree::new(db, size).frontier()?, time, is_own))
}

/// Whether the log was found to have signed two trees.
pub(crate) fn has_fork(db: &Connection) -> Result<bool, Error> {
    Ok(db.query_row("SELECT EXISTS (SELECT 1 FROM fork)", [], |row| row.get(0))?)
}

/// The key of the log that this is a copy of.
pub(crate) fn key(db: &Connection) -> Result<Option<KeyLine>, Error> {
    let found = db.query_row("SELECT key FROM copy", [], |row| row.get::<_, String>(0));
    Ok(found.optional()?.map(|key| key.parse()).transpose()?)
}

/// Opens a copy to read it only. `follow` can run meanwhile.
pub(crate) fn open_to_read(path: &Path) -> Result<Connection, Error> {
    let db = store::open_file(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    check_format(&db)?;
    Ok(db)
}

/// The digest of what a statement is about, if it has one: those that the service
/// makes itself have their content in them. Its length says of which hash it is.
pub(crate) fn digest_of(statement: &Statement) -> Option<&[u8]> {
    match statement.cose().hash_envelope() {
        Ok(Some((_, digest))) => Some(digest),
        _ => None,
    }
}

/// Makes the newest format of an older one, in one transaction, and says so. The
/// program that wrote the older one refuses the copy then.
fn convert(db: &mut Connection) -> Result<(), Error> {
    check_format(db)?;
    let from = format(db)?;
    if from == FORMAT {
        return Ok(());
    }
    let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch("ALTER TABLE claim ADD COLUMN digest BLOB")?;
    let mut entries = transaction.prepare("SELECT number, statement FROM entry")?;
    let mut claim = transaction.prepare("UPDATE claim SET digest = ?2 WHERE number = ?1")?;
    let mut rows = entries.query([])?;
    while let Some(row) = rows.next()? {
        let number: u64 = row.get(0)?;
        let statement = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
        claim.execute(params![number, digest_of(&store::read_stored(statement)?)])?;
    }
    drop((rows, claim));
    drop(entries);
    transaction.execute_batch("CREATE INDEX claim_digest ON claim (digest, number)")?;
    transaction.pragma_update(None, "user_version", FORMAT)?;
    transaction.commit()?;
    store::move_to_database(db, "PASSIVE")?;
    eprintln!(
        "CONVERTED: the copy had format {from} and has {FORMAT} now, so that search can find a file \
         or a digest. scitt-server 0.3.0 cannot read it any more. For that version, make a new copy \
         in another directory."
    );
    Ok(())
}

/// Whether the entries of a copy have their digests.
pub(crate) fn has_digests(db: &Connection) -> Result<bool, Error> {
    Ok(format(db)? > OLDEST_FORMAT)
}

fn format(db: &Connection) -> Result<i32, Error> {
    Ok(db.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn check_format(db: &Connection) -> Result<(), Error> {
    let id: i32 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    if id != APPLICATION_ID {
        return Err(Error::new("the file is not a copy that scitt-server follow made"));
    }
    let format = format(db)?;
    if !(OLDEST_FORMAT..=FORMAT).contains(&format) {
        return Err(Error::new(format!(
            "the copy has format {format}, and this version of scitt-server has {FORMAT}: a newer \
             version made it"
        )));
    }
    Ok(())
}
