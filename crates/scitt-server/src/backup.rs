// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Copies of a log for the day when its disk breaks.

use std::io::ErrorKind;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

use crate::copies::Signed;
use crate::files::{self, WriteLock};
use crate::tiles::Tree;
use crate::{Error, certificate, store, verify};

/// How the name of a copy begins that [`backup_and_keep`] makes. The time follows, such
/// as `20261231-023000`.
const NAME: &str = "log-";

/// What the name of a copy ends with until it is whole, and again before it is deleted.
const NOT_WHOLE: &str = ".new";

/// The files that a copy can have. One with another file is no longer only a copy.
const FILES: [&str; 4] = ["log.sqlite", "log.sqlite-journal", "log.sqlite-shm", "log.sqlite-wal"];

/// Copies the log in `directory` into the new directory `to`, as it is at one
/// moment. The service can run meanwhile. The private keys are not copied, and nor is
/// the note of the service of what it compared: the first start of the copy compares
/// every entry before it answers.
///
/// # Errors
///
/// [`Error`] if `to` is there and not empty, or if a file cannot be read or
/// written.
pub fn backup(directory: &Path, to: &Path) -> Result<(), Error> {
    let db = store::open_to_read(&directory.join(files::DATABASE))?;
    files::create_directory(to)?;
    let copy = to.join(files::DATABASE);
    store::copy(&db, &copy)?;
    files::sync_directory(to)
}

/// What [`backup_and_keep`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backups {
    made: PathBuf,
    deleted: Vec<PathBuf>,
    left: Vec<PathBuf>,
}

impl Backups {
    /// The new copy.
    #[must_use]
    pub fn made(&self) -> &Path {
        &self.made
    }

    /// The older copies that were deleted.
    #[must_use]
    pub fn deleted(&self) -> &[PathBuf] {
        &self.deleted
    }

    /// What has the name of a copy and was left alone and not counted: it has other files
    /// too, cannot be read, or has something that the new copy does not have.
    #[must_use]
    pub fn left(&self) -> &[PathBuf] {
        &self.left
    }
}

/// Makes a [`backup`] in a new directory below `to`, named by the time, checks it as
/// [`verify`](crate::verify()) does, and then deletes older ones, so that `keep` are there.
///
/// Only copies that this made are deleted, and only if the new one has all that they
/// have. So those from before entries were lost stay, and so do those of another log.
///
/// # Errors
///
/// [`Error`] if the copy cannot be made or is not a good log. Nothing is deleted then. If
/// an old one cannot be deleted, the new one is there all the same.
pub fn backup_and_keep(directory: &Path, to: &Path, keep: NonZeroUsize) -> Result<Backups, Error> {
    if files::is_file(&to.join(files::DATABASE))? {
        let text = "is a log or one copy: this takes a directory for the copies";
        return Err(Error::new(format!("{} {text}", to.display())));
    }
    if !to.is_dir() {
        files::create_directory(to)?;
    }
    let _lock = WriteLock::take(to)?;
    let (mut older, unfinished) = there(to)?;
    // From runs that were cut off.
    for path in unfinished {
        delete(&path)?;
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let time: String = certificate::utc(now).chars().filter(char::is_ascii_digit).collect();
    let (day, time) = time.split_at(8);
    let made = to.join(format!("{NAME}{day}-{time}"));
    if made.symlink_metadata().is_ok() {
        return Err(Error::new(format!("{} is there already", made.display())));
    }
    let new = not_whole(&made);
    let copied = backup(directory, &new).and_then(|()| verify::verify(&new, &[]).map(|_| ()));
    if let Err(error) = copied {
        // A bad copy each night would fill the disk.
        let _ = delete(&new);
        return Err(error);
    }
    std::fs::rename(&new, &made).map_err(Error::file(&made))?;
    files::sync_directory(to)?;

    let db = store::open_to_read(&made.join(files::DATABASE))?;
    let mut done = Backups { made, deleted: Vec::new(), left: Vec::new() };
    older.sort_unstable();
    let mut kept = 1;
    for path in older.into_iter().rev() {
        if !is_part_of(&path, &db) {
            done.left.push(path);
        } else if kept < keep.get() {
            kept += 1;
        } else {
            let old = not_whole(&path);
            std::fs::rename(&path, &old).map_err(Error::file(&path))?;
            delete(&old)?;
            done.deleted.push(path);
        }
    }
    files::sync_directory(to)?;
    Ok(done)
}

fn not_whole(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(NOT_WHOLE);
    name.into()
}

/// The directories with the name of a copy, and those of one that is not whole.
fn there(to: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>), Error> {
    let (mut whole, mut unfinished) = (Vec::new(), Vec::new());
    for file in to.read_dir().map_err(Error::file(to))? {
        let file = file.map_err(Error::file(to))?;
        // Not what a link leads to.
        if !file.file_type().map_err(Error::file(&file.path()))?.is_dir() {
            continue;
        }
        let name = file.file_name();
        let Some(name) = name.to_str() else { continue };
        match name.strip_suffix(NOT_WHOLE) {
            Some(name) if is_name(name) => unfinished.push(file.path()),
            None if is_name(name) => whole.push(file.path()),
            _ => {}
        }
    }
    Ok((whole, unfinished))
}

fn is_name(name: &str) -> bool {
    let is_time = |(place, byte): (usize, u8)| match place {
        8 => byte == b'-',
        _ => byte.is_ascii_digit(),
    };
    name.strip_prefix(NAME)
        .is_some_and(|time| time.len() == 15 && time.bytes().enumerate().all(is_time))
}

/// Whether the copy at `path` has nothing that `new` does not have.
fn is_part_of(path: &Path, new: &Connection) -> bool {
    let has_other_files = || {
        path.read_dir().map_or(true, |mut files| {
            files.any(|file| {
                file.map_or(true, |file| FILES.iter().all(|&name| file.file_name() != name))
            })
        })
    };
    let compare = || {
        let old = newest(&store::open_to_read(&path.join(files::DATABASE))?)?;
        Ok::<_, Error>(
            old.size <= newest(new)?.size && Tree::new(new, old.size).root()? == old.root,
        )
    };
    !has_other_files() && compare().unwrap_or(false)
}

fn newest(db: &Connection) -> Result<Signed, Error> {
    let rules = store::rules(db)?;
    let none = || Error::new("the log has no checkpoint");
    let key = rules.keys.checkpoint.first().ok_or_else(none)?;
    Signed::read(store::checkpoint_of(db, None)?.ok_or_else(none)?, key)
}

/// Deletes a copy, and nothing that somebody else put there.
fn delete(path: &Path) -> Result<(), Error> {
    for name in FILES {
        let file = path.join(name);
        match std::fs::remove_file(&file) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(Error::file(&file)(error));
            }
            _ => {}
        }
    }
    std::fs::remove_dir(path).map_err(Error::file(path))
}
