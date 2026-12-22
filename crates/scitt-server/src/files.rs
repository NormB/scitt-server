// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The directory of a log.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use scitt::signer::SigningKey;
use zeroize::Zeroizing;

use crate::Error;

pub(crate) const DATABASE: &str = "log.sqlite";
pub(crate) const RECEIPT_KEY: &str = "receipt-key.pem";
pub(crate) const RECEIPT_PUBLIC_KEY: &str = "receipt-public-key.pem";
pub(crate) const OPERATOR_KEY: &str = "operator-key.pem";
/// With Ed25519, and with ML-DSA-44 if the log has such a key.
pub(crate) const CHECKPOINT_KEYS: [&str; 2] =
    ["checkpoint-key.pem", "checkpoint-key-ml-dsa-44.pem"];
pub(crate) const CHECKPOINT_PUBLIC_KEYS: &str = "checkpoint-public-keys.txt";
const LOCK: &str = "lock";

/// The most bytes of a key file. One with an ML-DSA-87 key has under 7,000.
const MAX_KEY_FILE_LEN: usize = 16_384;

/// Makes a directory that only this user can enter. One that is there must be
/// empty, and is made private too.
pub(crate) fn create_directory(path: &Path) -> Result<(), Error> {
    if path.is_dir() {
        let mut entries = path.read_dir().map_err(Error::file(path))?;
        if entries.next().is_some() {
            return Err(Error::new(format!("{}: the directory is not empty", path.display())));
        }
        let private = std::fs::Permissions::from_mode(0o700);
        return std::fs::set_permissions(path, private).map_err(Error::file(path));
    }
    DirBuilder::new().mode(0o700).create(path).map_err(Error::file(path))?;
    sync_directory(parent(path))
}

/// The directory that has the name of `path` in it.
pub(crate) fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    }
}

/// Writes the names in a directory to the disk.
pub(crate) fn sync_directory(path: &Path) -> Result<(), Error> {
    File::open(path).and_then(|directory| directory.sync_all()).map_err(Error::file(path))
}

/// Writes a new file that only this user can read.
pub(crate) fn write_new(path: &Path, text: &str) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    let options = options.write(true).create_new(true).mode(0o600);
    options
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .map_err(Error::file(path))
}

/// Reads a private key, PKCS #8 in PEM, from a file that nobody but its owner
/// can read or write.
///
/// # Errors
///
/// [`Error`] if others can use the file, or if it has no such key.
pub fn read_private_key(path: &Path) -> Result<SigningKey, Error> {
    let pem = read_private(path)?;
    let place = path.display().to_string();
    SigningKey::from_pkcs8_pem(&pem).map_err(|error| Error::from(error).within(&place))
}

/// Reads a file that nobody but its owner can read or write.
pub(crate) fn read_private(path: &Path) -> Result<Zeroizing<String>, Error> {
    let file = File::open(path).map_err(Error::file(path))?;
    let mode = file.metadata().map_err(Error::file(path))?.permissions().mode();
    if mode & 0o077 != 0 {
        let place = path.display().to_string();
        let text = format!("others than its owner can use this private key: chmod 600 {place}");
        return Err(Error::new(text).within(&place));
    }
    // As long as it can get, so that no copy of the key is left behind.
    let mut pem = Zeroizing::new(String::with_capacity(MAX_KEY_FILE_LEN));
    file.take(MAX_KEY_FILE_LEN as u64).read_to_string(&mut pem).map_err(Error::file(path))?;
    Ok(pem)
}

/// The right to write to a log, which one process has at a time. The system
/// takes it back when the process ends, however that happens.
#[derive(Debug)]
pub(crate) struct WriteLock {
    file: File,
}

/// Closing the file is not enough: a child that another thread is starting has
/// a copy of it for a moment, which would keep the lock.
impl Drop for WriteLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl WriteLock {
    pub(crate) fn take(directory: &Path) -> Result<Self, Error> {
        let path: PathBuf = directory.join(LOCK);
        let mut options = OpenOptions::new();
        let options = options.write(true).create(true).truncate(false).mode(0o600);
        let file = options.open(&path).map_err(Error::file(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(Error::new(format!(
                "{}: another process writes to this log",
                directory.display()
            ))),
            Err(TryLockError::Error(error)) => Err(Error::file(&path)(error)),
        }
    }
}
