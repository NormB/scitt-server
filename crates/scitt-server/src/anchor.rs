// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The anchor file: a line for each checkpoint, kept apart from the log.
//!
//! A log that is started from an older copy would give numbers to other
//! statements than before, and contradict receipts that are out. The anchor
//! file still knows the newer checkpoints, so the start finds it.
//!
//! Two copies of a log name the same file. So a process locks the file before
//! it reads it, and before each line it looks whether the file is still as it
//! left it.

use std::fs::{File, Metadata, OpenOptions, TryLockError};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Seek as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use scitt::tree::Hash;

use crate::{Error, files};

/// Size, root in base64, time, LF: more than any line has.
const MAX_LINE_LEN: u64 = 128;

/// The file, which no other process has.
#[derive(Debug)]
pub(crate) struct Anchor {
    file: File,
    path: PathBuf,
    /// The length of the whole lines.
    len: u64,
    writable: bool,
}

/// What the file says about a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Finding {
    /// The newest checkpoint of the log is the last line.
    Confirmed,
    /// The last line is the checkpoint before the newest, as after a crash
    /// between the commit and the line.
    OneBehind,
    /// The file does not know the newest checkpoint. Nothing in it is against
    /// the log.
    Unknown(String),
    /// The file knows a checkpoint that this log does not have.
    Contradicted(String),
}

/// Closing the file is not enough: a child that another thread is starting has
/// a copy of it for a moment, which would keep the lock.
impl Drop for Anchor {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn is_same(one: &Metadata, other: &Metadata) -> bool {
    (one.dev(), one.ino()) == (other.dev(), other.ino())
}

impl Anchor {
    /// Makes a new file.
    pub(crate) fn create(path: &Path) -> Result<Self, Error> {
        let mut options = OpenOptions::new();
        let options = options.read(true).append(true).create_new(true).mode(0o600);
        let file = options.open(path).map_err(Error::file(path))?;
        let anchor = Self::lock(file, path, true)?;
        files::sync_directory(files::parent(path))?;
        Ok(anchor)
    }

    /// Opens a file; `None` if there is none.
    pub(crate) fn open(path: &Path) -> Result<Option<Self>, Error> {
        let mut options = OpenOptions::new();
        let options = options.read(true);
        let (file, writable) = match options.append(true).open(path) {
            // It can still say something about the log.
            Err(error) if error.kind() != ErrorKind::NotFound => (File::open(path), false),
            opened => (opened, true),
        };
        match file {
            Ok(file) => Self::lock(file, path, writable).map(Some),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::file(path)(error)),
        }
    }

    fn lock(file: File, path: &Path, writable: bool) -> Result<Self, Error> {
        match file.try_lock() {
            Ok(()) => Ok(Self { file, path: path.to_owned(), len: 0, writable }),
            Err(TryLockError::WouldBlock) => Err(Error::new(format!(
                "{}: another process uses this anchor file, for this log or for a copy of it",
                path.display()
            ))),
            Err(TryLockError::Error(error)) => Err(Error::file(path)(error)),
        }
    }

    /// Whether `path` is another name of this file.
    pub(crate) fn is_at(&self, path: &Path) -> bool {
        let (Ok(own), Ok(there)) = (self.file.metadata(), path.metadata()) else { return false };
        is_same(&own, &there)
    }

    /// Refuses a file that somebody else changed, or that is no longer at its
    /// path.
    pub(crate) fn check(&self) -> Result<(), Error> {
        let own = self.file.metadata().map_err(Error::file(&self.path))?;
        let there = self.path.metadata().map_err(Error::file(&self.path))?;
        if own.len() != self.len || !is_same(&own, &there) {
            return Err(Error::new(format!(
                "{}: somebody else changed the anchor file",
                self.path.display()
            )));
        }
        Ok(())
    }

    /// Adds a line, and returns when it is on the disk.
    pub(crate) fn add(&mut self, size: u64, root: &Hash, time: u64) -> Result<(), Error> {
        self.check()?;
        let line = format!("{size} {} {time}\n", STANDARD.encode(root));
        let written = self.file.write_all(line.as_bytes()).and_then(|()| self.file.sync_data());
        written.map_err(Error::file(&self.path))?;
        self.len += line.len() as u64;
        Ok(())
    }

    /// Takes a line away that a crash or a full disk cut. Refuses a file that
    /// cannot get new lines.
    pub(crate) fn cut(&self) -> Result<(), Error> {
        if !self.writable {
            return Err(Error::new(format!("{} cannot be written", self.path.display())));
        }
        let found = self.file.metadata().map_err(Error::file(&self.path))?;
        if found.len() == self.len {
            return Ok(());
        }
        self.file.set_len(self.len).map_err(Error::file(&self.path))
    }

    /// Compares the file with a log, and changes nothing. `root_of` gives the
    /// root of the checkpoint of a size in base64, if the log has one; `newest` is the
    /// size of the newest, and `before` that of the one before it.
    pub(crate) fn compare(
        &mut self,
        root_of: impl Fn(u64) -> Result<Option<Vec<u8>>, Error>,
        newest: u64,
        before: Option<u64>,
    ) -> Result<Finding, Error> {
        let place = self.path.display();
        self.file.rewind().map_err(Error::file(&self.path))?;
        self.len = 0;
        let mut last = None;
        let mut reader = BufReader::new(&self.file);
        let mut line = Vec::new();
        loop {
            line.clear();
            let mut limited = (&mut reader).take(MAX_LINE_LEN);
            limited.read_until(b'\n', &mut line).map_err(Error::file(&self.path))?;
            if line.last() != Some(&b'\n') {
                // The end, or a line that a crash cut.
                if line.len() as u64 == MAX_LINE_LEN {
                    return Err(Error::new(format!("{place}: a line is too long")));
                }
                break;
            }
            let read = read_line(&line);
            let (size, root) =
                read.ok_or_else(|| Error::new(format!("{place}: a line has a wrong form")))?;
            if size > newest {
                return Ok(Finding::Contradicted(format!(
                    "{place} has a checkpoint of {size} entries, and the log has {newest}: \
                     entries are lost, this is an older copy"
                )));
            }
            if root_of(size)?.is_none_or(|own| own != root.as_bytes()) {
                return Ok(Finding::Contradicted(format!(
                    "{place} has another checkpoint of {size} entries than the log"
                )));
            }
            last = Some(size);
            self.len += line.len() as u64;
        }
        Ok(match last {
            Some(size) if size == newest => Finding::Confirmed,
            Some(_) if last == before => Finding::OneBehind,
            Some(size) => Finding::Unknown(format!(
                "{place} ends with a checkpoint of {size} entries, and the log has {newest}"
            )),
            None => Finding::Unknown(format!("{place} is empty")),
        })
    }

    /// Its whole lines, each a size with its root. Changes nothing.
    pub(crate) fn roots(
        &self,
    ) -> Result<impl Iterator<Item = Result<(u64, Hash), Error>> + 'static, Error> {
        let path = self.path.clone();
        // At a place of its own in the file.
        let mut reader = BufReader::new(File::open(&path).map_err(Error::file(&path))?);
        let mut next = move || -> Result<Option<(u64, Hash)>, Error> {
            let mut line = Vec::new();
            let mut limited = (&mut reader).take(MAX_LINE_LEN);
            limited.read_until(b'\n', &mut line).map_err(Error::file(&path))?;
            if line.last() != Some(&b'\n') && (line.len() as u64) < MAX_LINE_LEN {
                return Ok(None);
            }
            let read = read_line(&line);
            let read = read.and_then(|(size, root)| {
                Some((size, STANDARD.decode(root).ok()?.try_into().ok()?))
            });
            let place = path.display();
            read.map(Some).ok_or_else(|| Error::new(format!("{place}: a line has a wrong form")))
        };
        Ok(std::iter::from_fn(move || next().transpose()))
    }

    /// Makes room at `path` for a new file. This one gets a name beside it that
    /// nothing has yet, so that no older evidence is written over.
    pub(crate) fn put_aside(&self, size: u64) -> Result<(), Error> {
        let names = (0_u64..).map(|number| match number {
            0 => format!("before-{size}"),
            _ => format!("before-{size}-{number}"),
        });
        let mut paths = names.map(|name| self.path.with_added_extension(name));
        let free = paths.find(|path| {
            path.symlink_metadata().is_err_and(|error| error.kind() == ErrorKind::NotFound)
        });
        let free = free.ok_or_else(|| Error::new("there is no free name"))?;
        std::fs::rename(&self.path, free).map_err(Error::file(&self.path))
    }

    /// Whether the file has nothing in it.
    pub(crate) fn is_empty(&self) -> bool {
        self.file.metadata().is_ok_and(|found| found.len() == 0)
    }
}

/// The size and the root, which is 32 bytes in base64.
fn read_line(line: &[u8]) -> Option<(u64, &str)> {
    let line = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let mut parts = line.split(' ');
    let (size, root, time) = (parts.next()?, parts.next()?, parts.next()?);
    let _: u64 = time.parse().ok()?;
    let _: Hash = STANDARD.decode(root).ok()?.try_into().ok()?;
    parts.next().is_none().then_some((size.parse().ok()?, root))
}
