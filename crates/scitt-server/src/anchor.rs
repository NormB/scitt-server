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
use std::io::{BufRead, BufReader, ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use scitt::tree::Hash;

use crate::{Error, files};

/// Size, root in base64, time, LF: more than any line has.
const MAX_LINE_LEN: u64 = 128;

/// How much of the end of the file a start reads: more than 16,000 lines.
const RECENT_LEN: u64 = 1 << 20;

/// The file, which no other process has.
#[derive(Debug)]
pub(crate) struct Anchor {
    file: File,
    path: PathBuf,
    /// The length of the whole lines.
    len: u64,
    /// Where the lines begin that were compared.
    compared_from: u64,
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
            Ok(()) => Ok(Self { file, path: path.to_owned(), len: 0, compared_from: 0, writable }),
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

    /// The path of the file and the length of its older part, if that was not
    /// compared.
    pub(crate) fn not_compared(&self) -> Option<(PathBuf, u64)> {
        (self.compared_from > 0).then(|| (self.path.clone(), self.compared_from))
    }

    /// Compares the end of the file with a log, or `all` of it, and changes
    /// nothing. `root_of` gives the root of the checkpoint of a size in base64, if
    /// the log has one; `newest` is the size of the newest, and `before` that of
    /// the one before it.
    pub(crate) fn compare(
        &mut self,
        root_of: impl FnMut(u64) -> Result<Option<Vec<u8>>, Error>,
        newest: u64,
        before: Option<u64>,
        all: bool,
    ) -> Result<Finding, Error> {
        let place = self.path.display();
        let file = |error| Error::file(&self.path)(error);
        let len = self.file.metadata().map_err(file)?.len();
        let mut start = if all { 0 } else { len.saturating_sub(RECENT_LEN) };
        let mut reader = BufReader::new(&self.file);
        reader.seek(SeekFrom::Start(start)).map_err(file)?;
        if start > 0 {
            // To the beginning of a line.
            let mut cut = Vec::new();
            let mut limited = (&mut reader).take(MAX_LINE_LEN);
            start += limited.read_until(b'\n', &mut cut).map_err(file)? as u64;
        }
        self.compared_from = start;
        self.len = start;
        let last = match compare_lines(&mut reader, &self.path, root_of, newest)? {
            Ok((last, len)) => {
                self.len += len;
                last
            }
            Err(why) => return Ok(Finding::Contradicted(why)),
        };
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

/// Compares each line of `reader` with a log. Returns the size in the last one
/// and the length of the whole lines, or what is against the log.
fn compare_lines(
    mut reader: impl BufRead,
    path: &Path,
    mut root_of: impl FnMut(u64) -> Result<Option<Vec<u8>>, Error>,
    newest: u64,
) -> Result<Result<(Option<u64>, u64), String>, Error> {
    let place = path.display();
    let (mut last, mut len) = (None, 0);
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut limited = (&mut reader).take(MAX_LINE_LEN);
        limited.read_until(b'\n', &mut line).map_err(Error::file(path))?;
        if line.last() != Some(&b'\n') {
            // The end, or a line that a crash cut.
            if line.len() as u64 == MAX_LINE_LEN {
                return Err(Error::new(format!("{place}: a line is too long")));
            }
            return Ok(Ok((last, len)));
        }
        let read = read_line(&line);
        let (size, root) =
            read.ok_or_else(|| Error::new(format!("{place}: a line has a wrong form")))?;
        if size > newest {
            return Ok(Err(format!(
                "{place} has a checkpoint of {size} entries, and the log has {newest}: \
                 entries are lost, this is an older copy"
            )));
        }
        if root_of(size)?.is_none_or(|own| own != root.as_bytes()) {
            return Ok(Err(format!(
                "{place} has another checkpoint of {size} entries than the log"
            )));
        }
        last = Some(size);
        len += line.len() as u64;
    }
}

/// Compares the first `end` bytes of the file at `path`, which a start left out.
/// `newest` is the size that the log had then.
pub(crate) fn compare_older(
    path: &Path,
    end: u64,
    root_of: impl FnMut(u64) -> Result<Option<Vec<u8>>, Error>,
    newest: u64,
) -> Result<(), Error> {
    let file = File::open(path).map_err(Error::file(path))?;
    match compare_lines(BufReader::new(file).take(end), path, root_of, newest)? {
        Ok((_, len)) if len == end => Ok(()),
        Ok(_) => Err(Error::new(format!("{}: it was cut", path.display()))),
        Err(why) => Err(Error::new(why)),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A start reads the end of a long file. The rest is compared later.
    #[test]
    fn a_long_file_is_compared_in_two_parts() {
        let name = format!("scitt-server-anchor-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let root = STANDARD.encode([7; 32]);
        let lines = |wrong: u64| -> String {
            let other = STANDARD.encode([8; 32]);
            let root = |size| if size == wrong { &other } else { &root };
            let lines: Vec<String> =
                (2..40_000).map(|size| format!("{size} {} 1\n", root(size))).collect();
            lines.concat()
        };
        let root_of = |_| Ok(Some(root.clone().into_bytes()));
        for (wrong, at_start, later) in [(0, true, true), (39_000, false, true), (30, true, false)]
        {
            std::fs::write(&path, lines(wrong)).expect("a file");
            let mut anchor = Anchor::open(&path).expect("the file").expect("it is there");
            let found = anchor.compare(root_of, 39_999, Some(39_998), false).expect("lines");
            assert_eq!(found == Finding::Confirmed, at_start, "{wrong}: {found:?}");
            let (_, end) = anchor.not_compared().expect("an older part");
            assert_eq!(compare_older(&path, end, root_of, 39_999).is_ok(), later, "{wrong}");
            if at_start {
                anchor.add(40_000, &[7; 32], 1).expect("a new line at the end");
            }
            let all = anchor.compare(root_of, 40_000, Some(39_999), true).expect("lines");
            let good = wrong == 0;
            assert_eq!(all == Finding::Confirmed, good, "{wrong}: all of it: {all:?}");
            assert_eq!(anchor.not_compared(), None, "nothing is left");
        }
        std::fs::remove_file(&path).expect("the file");
    }
}
