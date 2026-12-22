// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The anchor file: a line for each checkpoint, kept apart from the log.
//!
//! A log that is started from an older copy would give numbers to other
//! statements than before, and contradict receipts that are out. The anchor
//! file still knows the newer checkpoints, so the start finds it.

use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use scitt::tree::Hash;

use crate::{Error, files};

/// Size, root in base64, time, LF: more than any line has.
const MAX_LINE_LEN: u64 = 128;

/// The file, open for new lines.
#[derive(Debug)]
pub(crate) struct Anchor {
    file: File,
    path: PathBuf,
}

/// What the file says about a log.
#[derive(Debug)]
pub(crate) enum Finding {
    /// The newest checkpoint of the log is the last line.
    Confirmed(Anchor),
    /// The last line is the checkpoint before the newest, as after a crash
    /// between the commit and the line.
    OneBehind(Anchor),
    /// The file does not know the newest checkpoint. Nothing in it is against
    /// the log. Without a file there is no anchor to go on with.
    Unknown(String),
    /// The file knows a checkpoint that this log does not have.
    Contradicted(String),
}

impl Anchor {
    /// Makes a new file.
    pub(crate) fn create(path: &Path) -> Result<Self, Error> {
        let mut options = OpenOptions::new();
        let options = options.append(true).create_new(true).mode(0o600);
        let file = options.open(path).map_err(Error::file(path))?;
        files::sync_directory(files::parent(path))?;
        Ok(Self { file, path: path.to_owned() })
    }

    /// Adds a line, and returns when it is on the disk.
    pub(crate) fn add(&mut self, size: u64, root: &Hash, time: u64) -> Result<(), Error> {
        let line = format!("{size} {} {time}\n", STANDARD.encode(root));
        let written = self.file.write_all(line.as_bytes()).and_then(|()| self.file.sync_data());
        written.map_err(Error::file(&self.path))
    }

    /// Compares the file with a log. `root_of` gives the root of the
    /// checkpoint of a size, if the log has one; `newest` is the size of the
    /// newest, and `before` that of the one before it.
    pub(crate) fn compare(
        path: &Path,
        root_of: impl Fn(u64) -> Result<Option<Hash>, Error>,
        newest: u64,
        before: Option<u64>,
    ) -> Result<Finding, Error> {
        let mut file = match OpenOptions::new().read(true).append(true).open(path) {
            Ok(file) => file,
            Err(error) => return Ok(Finding::Unknown(format!("{}: {error}", path.display()))),
        };
        let place = path.display();
        let mut last = None;
        let mut whole = 0;
        let mut reader = BufReader::new(&file);
        let mut line = Vec::new();
        loop {
            line.clear();
            let mut limited = std::io::Read::take(&mut reader, MAX_LINE_LEN);
            limited.read_until(b'\n', &mut line).map_err(Error::file(path))?;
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
            if root_of(size)? != Some(root) {
                return Ok(Finding::Contradicted(format!(
                    "{place} has another checkpoint of {size} entries than the log"
                )));
            }
            last = Some(size);
            whole += line.len() as u64;
        }
        file.set_len(whole).map_err(Error::file(path))?;
        file.seek(SeekFrom::End(0)).map_err(Error::file(path))?;
        let anchor = Self { file, path: path.to_owned() };
        Ok(match last {
            Some(size) if size == newest => Finding::Confirmed(anchor),
            Some(_) if last == before => Finding::OneBehind(anchor),
            _ => Finding::Unknown(format!("{place} does not have the newest checkpoint")),
        })
    }
}

fn read_line(line: &[u8]) -> Option<(u64, Hash)> {
    let line = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let mut parts = line.split(' ');
    let (size, root, time) = (parts.next()?, parts.next()?, parts.next()?);
    let _: u64 = time.parse().ok()?;
    let root = STANDARD.decode(root).ok()?.try_into().ok()?;
    parts.next().is_none().then_some((size.parse().ok()?, root))
}
