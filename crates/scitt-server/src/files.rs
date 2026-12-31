// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The directory of a log or of a witness.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use scitt::key::{KeyType, PublicKey};
use scitt::signer::SigningKey;
use zeroize::Zeroizing;

use crate::Error;
use crate::policy::hex;

pub(crate) const DATABASE: &str = "log.sqlite";
/// The copy of a log that `follow` keeps.
pub(crate) const COPY: &str = "copy.sqlite";
/// A log that `restore` has not finished.
pub(crate) const RESTORING: &str = "restore.sqlite";
/// What a check beside the service found wrong. While the file is there, a start
/// reads the whole log first.
pub(crate) const DAMAGE: &str = "damage.txt";
/// The last good time that a running service saw.
pub(crate) const CLOCK: &str = "clock";
pub(crate) const RECEIPT_KEY: &str = "receipt-key.pem";
pub(crate) const CLASSICAL_RECEIPT_KEY: &str = "receipt-key-es256.pem";
/// The keys whose receipts are good, those with ML-DSA only.
pub(crate) const RECEIPT_PUBLIC_KEYS: &str = "receipt-public-key.pem";
/// The others whose receipts are good.
pub(crate) const CLASSICAL_RECEIPT_PUBLIC_KEYS: &str = "receipt-public-key-classical.pem";
pub(crate) const OPERATOR_KEY: &str = "operator-key.pem";
/// Those of all operators in force.
pub(crate) const OPERATOR_PUBLIC_KEYS: &str = "operator-public-key.pem";
/// With ML-DSA-44, and with Ed25519 if the log has such a key.
pub(crate) const CHECKPOINT_KEYS: [&str; 2] = ["checkpoint-key.pem", "checkpoint-key-ed25519.pem"];
/// How the names of all files with private keys of one use begin. They end with
/// `.pem`.
pub(crate) const RECEIPT_KEY_NAMES: &str = "receipt-key";
pub(crate) const CHECKPOINT_KEY_NAMES: &str = "checkpoint-key";
pub(crate) const CHECKPOINT_PUBLIC_KEYS: &str = "checkpoint-public-keys.txt";

pub(crate) const WITNESS_DATABASE: &str = "witness.sqlite";
pub(crate) const WITNESS_KEY: &str = "witness-key.pem";
pub(crate) const CLASSICAL_WITNESS_KEY: &str = "witness-key-ed25519.pem";
pub(crate) const WITNESS_KEY_NAMES: &str = "witness-key";
pub(crate) const WITNESS_PUBLIC_KEYS: &str = "witness-public-keys.txt";
const LOCK: &str = "lock";

/// The most bytes of a key file. One with an ML-DSA-87 key has under 7,000.
const MAX_KEY_FILE_LEN: usize = 16_384;

/// Whether a file with this name is the one that keeps others out.
pub(crate) fn is_lock(name: &std::ffi::OsStr) -> bool {
    name == LOCK
}

/// Whether there is a file at `path`. If nobody may look, that is an error and no
/// answer: the file can be there.
pub(crate) fn is_file(path: &Path) -> Result<bool, Error> {
    match path.metadata() {
        Ok(found) => Ok(found.is_file()),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(false)
        }
        Err(error) => Err(Error::file(path)(error)),
    }
}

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
    write_new_with(path, text, 0o600)
}

/// Writes a new file with these permissions, less those of the umask.
pub(crate) fn write_new_with(path: &Path, text: &str, mode: u32) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    let options = options.write(true).create_new(true).mode(mode);
    let mut file = options.open(path).map_err(Error::file(path))?;
    let written = file.write_all(text.as_bytes()).and_then(|()| file.sync_all());
    written.map_err(|error| {
        // Not a part of it.
        let _ = std::fs::remove_file(path);
        Error::file(path)(error)
    })
}

/// Gives a file of the log this text, all of it or nothing. With an empty text
/// there is no file.
pub(crate) fn replace(path: &Path, text: &str) -> Result<(), Error> {
    let absent = |error: &std::io::Error| error.kind() == ErrorKind::NotFound;
    let found = match std::fs::read(path) {
        Err(error) if absent(&error) => Vec::new(),
        found => found.map_err(Error::file(path))?,
    };
    if found == text.as_bytes() {
        return Ok(());
    }
    if text.is_empty() {
        std::fs::remove_file(path).map_err(Error::file(path))?;
    } else {
        let new = path.with_added_extension("new");
        // From an attempt before that did not end.
        std::fs::remove_file(&new)
            .or_else(|error| if absent(&error) { Ok(()) } else { Err(error) })
            .map_err(Error::file(&new))?;
        write_new(&new, text)?;
        std::fs::rename(&new, path).map_err(Error::file(path))?;
    }
    sync_directory(parent(path))
}

/// Makes a private key in the new file `path`, which only this user can read,
/// and writes the public one beside it, with `.pub` added to the name. Returns
/// the public key.
///
/// # Errors
///
/// [`Error`] if one of the files exists or cannot be written, or if there are no
/// keys of this type. There is then no private key without its public one.
pub fn make_key(path: &Path, key_type: KeyType) -> Result<PublicKey, Error> {
    let public = path.with_added_extension("pub");
    for path in [path, &public] {
        if path.symlink_metadata().is_ok() {
            return Err(Error::new(format!("{}: the file exists already", path.display())));
        }
    }
    let key = SigningKey::generate(key_type)?;
    let pem = key.to_pkcs8_pem()?;
    // The public key is on the disk before there is a private one.
    write_new(&public, &key.public_key().to_pem())?;
    let written = sync_directory(parent(path)).and_then(|()| write_new(path, pem.as_str()));
    if let Err(error) = written {
        let _ = std::fs::remove_file(&public);
        return Err(error);
    }
    sync_directory(parent(path))?;
    Ok(key.public_key().clone())
}

/// The private keys of one use in the directory of a log or a witness.
#[derive(Debug)]
pub(crate) struct PrivateKeys {
    /// Where they were looked for.
    place: String,
    keys: Vec<SigningKey>,
    /// What is wrong with the files that have no key.
    damaged: Vec<Error>,
}

impl PrivateKeys {
    /// Reads every regular file whose name begins with `names` and ends with
    /// `.pem`. One that others can use is an error, whichever key it has. One
    /// that cannot be read matters only if a key is missing.
    pub(crate) fn read(directory: &Path, names: &str) -> Result<Self, Error> {
        let place = format!("{}/{names}*.pem", directory.display());
        let mut found = Self { place, keys: Vec::new(), damaged: Vec::new() };
        for file in directory.read_dir().map_err(Error::file(directory))? {
            let name = file.map_err(Error::file(directory))?.file_name();
            let bytes = name.as_encoded_bytes();
            if !bytes.starts_with(names.as_bytes()) || !bytes.ends_with(b".pem") {
                continue;
            }
            let path = directory.join(&name);
            // So that opening a pipe does not wait for somebody to write.
            let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = match rustix::fs::open(&path, flags, Mode::empty()) {
                Ok(file) => File::from(file),
                Err(error) => {
                    // One that is gone, or a link to nothing, is no key either.
                    found.damaged.push(Error::file(&path)(error.into()));
                    continue;
                }
            };
            if !file.metadata().map_err(Error::file(&path))?.is_file() {
                continue;
            }
            check_private(&file, &path)?;
            match read_pem(file).map_err(Error::file(&path)).and_then(|pem| to_key(&pem, &path)) {
                Ok(key) => found.keys.push(key),
                Err(error) => found.damaged.push(error),
            }
        }
        Ok(found)
    }

    /// Takes the private key that belongs to `public`.
    pub(crate) fn take(&mut self, public: &PublicKey) -> Result<SigningKey, Error> {
        if let Some(at) = self.keys.iter().position(|key| key.public_key() == public) {
            return Ok(self.keys.swap_remove(at));
        }
        let (id, kind) = (hex(&public.thumbprint()), public.key_type());
        let mut text =
            format!("the private key of {id}, {kind:?}, is missing: no file {} has it", self.place);
        for error in &self.damaged {
            text = format!("{text}; {error}");
        }
        Err(Error::new(text))
    }
}

/// Reads a private key, PKCS #8 in PEM, from a file that nobody but its owner
/// can read or write.
///
/// # Errors
///
/// [`Error`] if others can use the file, or if it has no such key.
pub fn read_private_key(path: &Path) -> Result<SigningKey, Error> {
    to_key(&read_private(path)?, path)
}

fn to_key(pem: &str, path: &Path) -> Result<SigningKey, Error> {
    let place = || path.display().to_string();
    SigningKey::from_pkcs8_pem(pem).map_err(|error| Error::from(error).within(&place()))
}

/// Reads a file that nobody but its owner can read or write.
pub(crate) fn read_private(path: &Path) -> Result<Zeroizing<String>, Error> {
    let file = File::open(path).map_err(Error::file(path))?;
    check_private(&file, path)?;
    read_pem(file).map_err(Error::file(path))
}

/// Refuses a file that others than its owner can read or write.
fn check_private(file: &File, path: &Path) -> Result<(), Error> {
    let mode = file.metadata().map_err(Error::file(path))?.permissions().mode();
    if mode & 0o077 != 0 {
        let place = path.display().to_string();
        let text = format!("others than its owner can use this private key: chmod 600 {place}");
        return Err(Error::new(text).within(&place));
    }
    Ok(())
}

fn read_pem(file: File) -> std::io::Result<Zeroizing<String>> {
    // As long as it can get, so that no copy of the key is left behind.
    let mut pem = Zeroizing::new(String::with_capacity(MAX_KEY_FILE_LEN));
    file.take(MAX_KEY_FILE_LEN as u64).read_to_string(&mut pem)?;
    Ok(pem)
}

/// The right to write to a log or to the state of a witness, which one process
/// has at a time. The system takes it back when the process ends, however that
/// happens.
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
        let text = "another process uses this directory. If that is the service, stop it first";
        Self::take_for(directory, text)
    }

    /// With what to say if another process has it.
    pub(crate) fn take_for(directory: &Path, taken: &str) -> Result<Self, Error> {
        let path: PathBuf = directory.join(LOCK);
        let mut options = OpenOptions::new();
        let options = options.write(true).create(true).truncate(false).mode(0o600);
        let file = options.open(&path).map_err(Error::file(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => {
                Err(Error::new(format!("{}: {taken}", directory.display())))
            }
            Err(TryLockError::Error(error)) => Err(Error::file(&path)(error)),
        }
    }
}
