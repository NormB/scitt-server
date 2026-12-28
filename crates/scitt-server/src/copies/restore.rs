// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use scitt::checkpoint::KeyLine;
use scitt::client::ServiceUrl;

use super::replay::{Checked, CheckedNote, Known, fork};
use super::source::Source;
use super::{PublicLog, Signed, copy, entries_lost, find_fork, part, replay_to};
use crate::anchor::Anchor;
use crate::files::{self, PrivateKeys, WriteLock};
use crate::tiles::Tree;
use crate::{Error, ErrorKind, store};

/// About how much is written in one transaction to a database that is not a log
/// yet.
const MAX_ENTRIES: usize = 8192;
const MAX_BYTES: usize = 32 << 20;

/// A log that has got entries back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    before: u64,
    size: u64,
    is_known: bool,
}

impl Restored {
    /// The size of the log before, 0 if there was no database.
    #[must_use]
    pub const fn before(&self) -> u64 {
        self.before
    }

    /// The size of the log now.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Whether the newest line of the anchor file is this state. If not, nothing
    /// shows that nobody has a newer one, and the log does not go on by itself.
    #[must_use]
    pub const fn is_known_to_anchor(&self) -> bool {
        self.is_known
    }
}

/// Gives the log in `directory` the entries that it lacks, from a copy or an
/// export, or from a service that still has them. Each is checked as
/// [`verify_public`](super::verify_public) does.
///
/// If there is no database but the keys, `url` and `anchor` are what
/// [`Setup`](crate::Setup) had, and all of the log comes from there. Else `url`
/// has to be `None`, and `anchor` is as in
/// [`Service::open_with_anchor`](crate::Service::open_with_anchor).
///
/// Nothing is signed, and the anchor file is not changed. **This does not say
/// that the log is the newest one.** That is for its next start to find out,
/// which refuses to write as for any other log.
///
/// `known` has checkpoints that somebody kept.
///
/// # Errors
///
/// [`ErrorKind::EntriesLost`] if the anchor file or `known` have a larger size
/// than what was found. The entries that were found stay in the log, and another
/// source can have the rest. [`ErrorKind::Fork`] if one of them has another root,
/// and [`Error`] if an entry is wrong or if there is something else than this
/// log. Nothing is changed then.
pub fn restore(
    directory: &Path,
    log: &PublicLog,
    url: Option<&str>,
    anchor: Option<&Path>,
    known: &[Vec<u8>],
) -> Result<Restored, Error> {
    let lock = WriteLock::take(directory)?;
    let path = directory.join(files::DATABASE);
    let is_new = !files::is_file(&path)?;
    if is_new {
        // SQLite would take it for a part of the new database.
        let old = directory.join(format!("{}-wal", files::DATABASE));
        if old.metadata().is_ok_and(|file| file.len() != 0) {
            return Err(Error::new(format!(
                "{} is left of the lost database and can have entries that are nowhere else: \
                 keep it in another directory first",
                old.display()
            )));
        }
    }
    let source = log.open()?;
    let (db, key, stored_anchor) = if is_new {
        open_new(directory, log, &source, url, anchor)?
    } else {
        if url.is_some() {
            return Err(Error::new("the log is there and has its address already"));
        }
        let db = store::open_to_write(&path)?;
        let key = store::rules(&db)?.keys.checkpoint.first().cloned();
        let key = key.ok_or_else(|| Error::new("the log has no checkpoint key"))?;
        if log.key.as_ref().is_some_and(|given| *given != key) {
            return Err(Error::new("the log has another checkpoint key than the one given"));
        }
        let stored: String = db.query_row("SELECT anchor FROM log", [], |row| row.get(0))?;
        (db, key, PathBuf::from(stored))
    };
    let newest = Signed::read(source.checkpoint()?, &key)?;
    let held = copy::held(&db)?;
    let before = if is_new { 0 } else { held };
    let mut state = (held, Tree::new(&db, held).root()?);
    if !is_new {
        let own = store::checkpoint_of(&db, None)?.map(|note| Signed::read(note, &key));
        if own.transpose()?.is_none_or(|own| (own.size, own.root) != state) {
            let text = "the log here is damaged: its entries do not give its newest checkpoint";
            return Err(Error::new(text));
        }
    }

    // Both files have a say, as at a start. They stay locked until the end.
    let mut anchors = Vec::new();
    for path in anchor.into_iter().chain([stored_anchor.as_path()]) {
        if !anchors.iter().any(|found: &Anchor| found.is_at(path)) {
            anchors.extend(Anchor::open(path)?);
        }
    }
    let mut roots = Signed::read_known(known, &key)?;
    // The next start asks the first of them whether this is the newest state.
    let next = anchor.unwrap_or(&stored_anchor);
    let mut last_line = None;
    for anchor in &anchors {
        let last = roots.add_anchor(anchor)?;
        if anchor.is_at(next) {
            last_line = last;
        }
    }
    roots.compare(held, |size| Tree::new(&db, size).root())?;

    if newest.size > held {
        if held != 0 && find_fork(&source, state, &newest)?.is_some() {
            return Err(if is_new { other_run(directory) } else { fork(held) });
        }
        roots = extend(&source, &db, &newest, &key, roots, is_new)?;
        state = (newest.size, newest.root);
    } else if Tree::new(&db, newest.size).root()? != newest.root {
        return Err(if is_new { other_run(directory) } else { fork(newest.size) });
    } else if is_new && newest.size == held {
        // Only the last step is missing, or only the new name.
        if store::checkpoint_of(&db, Some(held))?.is_none() {
            let note = copy::replay(&db)?.check_note(&newest)?;
            let transaction = db.unchecked_transaction()?;
            insert(&transaction, &newest, &note)?;
            transaction.commit()?;
        }
    } else if is_new {
        return Err(other_run(directory));
    }
    // The rename needs all of it in one file. Others can read a log meanwhile.
    store::move_to_database(&db, if is_new { "TRUNCATE" } else { "PASSIVE" })?;
    db.close().map_err(|(_, error)| Error::from(error))?;
    if is_new {
        let new = directory.join(files::RESTORING);
        std::fs::rename(&new, &path).map_err(Error::file(&new))?;
        files::sync_directory(directory)?;
    }
    let size = state.0;
    let is_known = last_line == Some(state);
    let largest = roots.largest()?;
    drop((anchors, lock));
    if largest > size {
        let error = entries_lost(size, largest, "the anchor file or a checkpoint that was given");
        let text =
            format!("{error}. {} came back; the rest has to come from elsewhere", size - before);
        return Err(Error::of(ErrorKind::EntriesLost, text));
    }
    Ok(Restored { before, size, is_known })
}

/// A run that was cut off had another source, and what it left does not fit.
fn other_run(directory: &Path) -> Error {
    let path = directory.join(files::RESTORING);
    Error::new(format!(
        "{} has entries of a run that was cut off, and they are not a part of what is there now: \
         go on with the place of that run, or remove the file",
        path.display()
    ))
}

/// The database of a log that is not there yet, as far as it has got.
fn open_new(
    directory: &Path,
    log: &PublicLog,
    source: &Source,
    url: Option<&str>,
    anchor: Option<&Path>,
) -> Result<(Connection, KeyLine, PathBuf), Error> {
    let url = url.ok_or_else(|| {
        Error::new("there is no log here. To make it again, its address is needed (--url)")
    })?;
    let url = ServiceUrl::allowing_http(url)?.to_string();
    let key = log.key(source)?;
    let origin = url.split_once("://").map(|(_, host)| format!("{host}/{}", super::LOG));
    if origin.as_deref() != Some(key.name()) {
        let text = format!("the log is that of {}, not of this address", key.name());
        return Err(Error::new(text));
    }
    PrivateKeys::read(directory, files::CHECKPOINT_KEY_NAMES)?.take(key.key())?;
    let anchor = crate::service::anchor_path(directory, anchor)?;
    let path = directory.join(files::RESTORING);
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut db = Connection::open_with_flags(&path, flags)?;
    store::configure(&db)?;
    let tables: u64 = db.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
    if tables == 0 {
        let transaction = db.transaction()?;
        store::create_tables(&transaction, &url, &anchor)?;
        transaction.commit()?;
    }
    // This run can name another place than the one before.
    let text = anchor.to_str().ok_or_else(|| Error::new("the anchor path is no text"))?;
    db.execute("UPDATE log SET url = ?1, anchor = ?2", [url.as_str(), text])?;
    Ok((db, key, anchor))
}

/// Adds the entries up to `newest` with its checkpoint. A log gets them in one
/// step, and a database that is not one yet in several.
fn extend(
    source: &Source,
    db: &Connection,
    newest: &Signed,
    key: &KeyLine,
    known: Known,
    is_new: bool,
) -> Result<Known, Error> {
    let mut replay = copy::replay(db)?.with(known);
    let mut transaction = Some(db.unchecked_transaction()?);
    let (mut waiting, mut bytes): (Vec<Checked>, usize) = (Vec::new(), 0);
    // A log of an older format gets the new one with its entries, or stays as it is.
    let format = store::convert_in(db)?;
    let note = replay_to(source, &mut replay, newest, key, None, |entries| {
        bytes += entries.iter().map(|entry| entry.entry.statement.len()).sum::<usize>();
        waiting.extend(entries);
        if waiting.len() >= part(MAX_ENTRIES) || bytes >= MAX_BYTES {
            copy::add(db, &waiting)?;
            waiting.clear();
            bytes = 0;
            if is_new && let Some(done) = transaction.take() {
                done.commit()?;
                store::move_to_database(db, "PASSIVE")?;
                transaction = Some(db.unchecked_transaction()?);
            }
        }
        Ok(())
    })?;
    copy::add(db, &waiting)?;
    insert(db, newest, &note)?;
    if let Some(done) = transaction {
        done.commit()?;
    }
    store::say_converted(format);
    Ok(replay.into_known())
}

fn insert(db: &Connection, newest: &Signed, note: &CheckedNote) -> Result<(), Error> {
    let has_quorum = note.has_quorum == Some(true);
    store::insert_restored(db, newest.size, &newest.note, &note.cosignatures, has_quorum)
}
