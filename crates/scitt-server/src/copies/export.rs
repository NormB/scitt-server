// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::Connection;
use scitt::checkpoint::KeyLine;
use scitt::tile::{Content, Tile};

use super::source::Source;
use super::{LOG, Signed, copy, part, search};
use crate::files::{self, WriteLock};
use crate::store::{self, Entry};
use crate::tiles::{HASHES, Tree};
use crate::{Error, ErrorKind, reader};

/// How many entries are written before the export says how far it is.
const STAGE: usize = 65_536;

/// How far an export is whose checkpoint is older or not there yet: a size, and
/// the root of the log at this size.
const PROGRESS: &str = "export.progress";

/// Writes what everybody can read of a log, or of the copy that
/// [`follow`](super::follow()) keeps, as files with the paths that a service has: a web
/// server for files then serves the log. The service can run meanwhile. Returns
/// the size of the exported log.
///
/// `to` is a new directory, or one with an older export of the same log: only
/// what is new is written then. A run that was cut off goes on where it was; what
/// is there stays an export of the older state until all is written.
///
/// Of a log whose policy names witnesses it is the newest checkpoint that enough of
/// them have signed, as the service gives it at the same path. A copy does not know
/// which one that is: its export has the newest checkpoint of the copy.
///
/// # Errors
///
/// [`Error`] if `to` has something else, or if no checkpoint of the log has the
/// signatures of enough witnesses yet, and [`ErrorKind::Fork`] if it has
/// another version of this log. [`Error`] too if a file cannot be read or
/// written; what is there stays an export of an older state.
pub fn export(directory: &Path, to: &Path) -> Result<u64, Error> {
    let copied = directory.join(files::COPY);
    let (db, newest, shown, key) = if files::is_file(&copied)? {
        let db = copy::open_to_read(&copied)?;
        let newest = search::newest(&db)?;
        let key = copy::key(&db)?.ok_or_else(|| Error::new("the copy has no key"))?;
        (db, newest, None, key)
    } else {
        let db = store::open_to_read(&directory.join(files::DATABASE))?;
        let rules = store::rules(&db)?;
        let key = rules.keys.checkpoint.first().cloned();
        let key = key.ok_or_else(|| Error::new("the log has no checkpoint key"))?;
        let note = store::checkpoint_of(&db, None)?;
        let note = note.ok_or_else(|| Error::new("the log has no checkpoint"))?;
        let newest = Signed::read(note, &key)?;
        let shown = store::shown_checkpoint(&db, &rules)?.ok_or_else(|| {
            Error::new(
                "no checkpoint of the log has the signatures of enough witnesses yet, so the \
                 service has none at /tlog/1/checkpoint either. Export it when there is one",
            )
        })?;
        let shown = Signed::read(shown, &key)?;
        (db, newest, Some(shown), key)
    };
    let shown = shown.as_ref().unwrap_or(&newest);
    check_directory(to)?;
    let _lock = WriteLock::take(to)?;
    let log = to.join(LOG);
    std::fs::create_dir_all(&log).map_err(Error::file(&log))?;
    let progress = to.join(PROGRESS);
    let mut size = older(&db, &log, &newest, shown, &key)?;
    let stage = (part(STAGE) as u64 / HASHES).max(1) * HASHES;
    let is_new = size < shown.size;
    if is_new {
        // Before the policy named witnesses, a run can have come further.
        let there = read_progress(&db, &progress, &newest)?.min(shown.size / stage * stage);
        size = size.max(there);
    }
    let source = Source::Database(db);
    while size < shown.size {
        let next = (size / stage + 1) * stage;
        if next < shown.size {
            write_stage(&source, &log, size, next, true)?;
            let Source::Database(db) = &source else { break };
            let root = Tree::new(db, next).root()?;
            write(&progress, format!("{next} {}\n", BASE64.encode(root)).as_bytes())?;
            files::sync_directory(to)?;
            size = next;
        } else {
            write_stage(&source, &log, size, shown.size, false)?;
            size = shown.size;
        }
    }
    if is_new {
        write(&log.join("checkpoint"), &shown.note)?;
        files::sync_directory(&log)?;
    }
    match std::fs::remove_file(&progress) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(Error::file(&progress)(error))
        }
        _ => Ok(size),
    }
}

/// The name of the log in `directory`, or of the one that a copy there is of.
///
/// # Errors
///
/// [`Error`] if there is neither, or if it cannot be read.
pub fn name_of(directory: &Path) -> Result<String, Error> {
    let copied = directory.join(files::COPY);
    let db = if files::is_file(&copied)? {
        copy::open_to_read(&copied)?
    } else {
        store::open_to_read(&directory.join(files::DATABASE))?
    };
    Ok(store::rules(&db)?.policy.name().to_owned())
}

/// Refuses a directory with other files than an export. One that was cut off can
/// have no checkpoint yet.
fn check_directory(to: &Path) -> Result<(), Error> {
    if !to.is_dir() {
        return std::fs::create_dir_all(to).map_err(Error::file(to));
    }
    for file in to.read_dir().map_err(Error::file(to))? {
        let name = file.map_err(Error::file(to))?.file_name();
        let ours = name == "tlog" || files::is_lock(&name);
        if !ours && !name.to_str().is_some_and(|name| name.starts_with(PROGRESS)) {
            // A web server can have its own files beside an export that is whole.
            if to.join(LOG).join("checkpoint").is_file() {
                continue;
            }
            let text = format!("{}: the directory has other files than an export", to.display());
            return Err(Error::new(text));
        }
    }
    Ok(())
}

/// Up to where the files of a run that was cut off are there, 0 if there is none.
fn read_progress(db: &Connection, path: &Path, newest: &Signed) -> Result<u64, Error> {
    let text = match std::fs::read_to_string(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        text => text.map_err(Error::file(path))?,
    };
    let wrong = || {
        let text = "it is of an export of something else: remove it and the files beside it";
        Error::new(text).within(&path.display().to_string())
    };
    let (size, root) = text.trim_end().split_once(' ').ok_or_else(wrong)?;
    let size: u64 = size.parse().map_err(|_| wrong())?;
    if size > newest.size {
        let text = format!(
            "the export has files of {size} entries already, and the log or copy that is given has \
             {}: go on with one that has them, or bring this copy up to date first",
            newest.size
        );
        return Err(Error::new(text));
    }
    if BASE64.encode(Tree::new(db, size).root()?) != root {
        return Err(wrong());
    }
    Ok(size)
}

/// The size of the export that is there, 0 if there is none. It must be a part
/// of the log, whose newest checkpoint is `newest`. `shown` is the one to export.
fn older(
    db: &Connection,
    log: &Path,
    newest: &Signed,
    shown: &Signed,
    key: &KeyLine,
) -> Result<u64, Error> {
    let path = log.join("checkpoint");
    let note = match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        note => note.map_err(Error::file(&path))?,
    };
    let there =
        Signed::read(note, key).map_err(|error| error.within(&path.display().to_string()))?;
    if there.size > newest.size {
        return Err(super::entries_lost(newest.size, there.size, "the export that is there"));
    }
    if Tree::new(db, there.size).root()? != there.root {
        let text = format!(
            "FORK: the export that is there has another tree of {} entries, which the log signed",
            there.size
        );
        return Err(Error::of(ErrorKind::Fork, text));
    }
    if there.size == shown.size && there.note != shown.note {
        // More signatures of witnesses.
        let replay = copy::replay(db)?;
        if replay.is_better(shown, &there) {
            write(&path, &shown.note)?;
            files::sync_directory(log)?;
        }
    }
    Ok(there.size)
}

/// Writes all files of the log with `to` entries that it does not have with
/// `size`, and returns when they are on the disk. `full`: only those that never
/// change.
fn write_stage(source: &Source, log: &Path, size: u64, to: u64, full: bool) -> Result<(), Error> {
    let Source::Database(db) = source else {
        return Err(Error::new("only a log or a copy can be exported"));
    };
    let mut written = Written::default();
    let statements = log.join("statements");
    std::fs::create_dir_all(&statements).map_err(Error::file(&statements))?;
    let sql = "SELECT number, id, time, statement, classical FROM entry
        WHERE number >= ?1 AND number < ?2 ORDER BY number";
    let mut query = db.prepare(sql)?;
    for number in size / HASHES..to.div_ceil(HASHES) {
        let first = number * HASHES;
        let end = (first + HASHES).min(to);
        let entries = query.query_map([first, end], store::entry)?;
        let entries: Vec<Entry> = entries.collect::<Result<_, _>>()?;
        if entries.len() as u64 != end - first {
            return Err(Error::new(format!("an entry from {first} on is missing")));
        }
        written.write(&statements.join(number.to_string()), &reader::statements_file(&entries))?;
        written.write_tile(source, log, Content::Entries, number, to)?;
    }
    for level in 0..=7_u8 {
        let hashes = |size: u64| size >> (8 * u32::from(level));
        let end = if full { hashes(to) / HASHES } else { hashes(to).div_ceil(HASHES) };
        for number in hashes(size) / HASHES..end {
            written.write_tile(source, log, Content::Hashes { level }, number, to)?;
        }
    }
    written.directories.iter().try_for_each(|directory| files::sync_directory(directory))
}

/// What one stage wrote. The files are on the disk, and the names in these
/// directories are not yet.
#[derive(Default)]
struct Written {
    directories: BTreeSet<PathBuf>,
}

impl Written {
    fn write(&mut self, path: &Path, content: &[u8]) -> Result<(), Error> {
        let parent = files::parent(path);
        if !self.directories.contains(parent) {
            std::fs::create_dir_all(parent).map_err(Error::file(parent))?;
            // Those above can be new too.
            let above = parent.ancestors().take_while(|above| !above.ends_with(LOG));
            self.directories.extend(above.map(Path::to_owned));
        }
        write(path, content)
    }

    fn write_tile(
        &mut self,
        source: &Source,
        log: &Path,
        content: Content,
        number: u64,
        size: u64,
    ) -> Result<(), Error> {
        let Some(tile) = Tile::new(content, number, size) else { return Ok(()) };
        self.write(&log.join(tile.path()), &source.tile(content, number, size)?)
    }
}

/// Gives a file this content, all of it or nothing, also if the power fails.
fn write(path: &Path, content: &[u8]) -> Result<(), Error> {
    let new = path.with_added_extension("new");
    // One that is left of a run that was cut off. Nothing is written through a link.
    match std::fs::remove_file(&new) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(Error::file(&new)(error));
        }
        _ => {}
    }
    let mut file = std::fs::File::create_new(&new).map_err(Error::file(&new))?;
    file.write_all(content).and_then(|()| file.sync_all()).map_err(Error::file(&new))?;
    std::fs::rename(&new, path).map_err(Error::file(path))
}
