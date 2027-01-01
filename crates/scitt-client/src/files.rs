// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The files that the command reads and writes. It never writes over one.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use scitt::certificate;
use scitt::key::PublicKey;
use scitt::signer::SigningKey;
use scitt::statement::HashAlgorithm;
use zeroize::Zeroizing;

use crate::digest::GivenDigest;
use crate::report::{Exit, Failure};

/// The longest file with keys or certificates that is read, in bytes. The
/// largest key set that `fetch-keys` takes has less than this in PEM.
const MAX_TEXT_LEN: usize = 8_388_608;

/// The longest private key file, in bytes. The library reads as much.
const MAX_PRIVATE_LEN: usize = 16_384;

pub(crate) fn failure(path: &Path, error: &io::Error) -> Failure {
    let word = if error.kind() == io::ErrorKind::AlreadyExists { "exists" } else { "file" };
    let message = if word == "exists" {
        format!("{} is there already, and no file is written over", path.display())
    } else {
        format!("{}: {error}", path.display())
    };
    Failure::new(Exit::File, word, message)
}

/// The bytes of a file, one more than `max_len` at most.
pub(crate) fn read(path: &Path, max_len: usize) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max_len as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| failure(path, &error))?;
    Ok(bytes)
}

/// The text of a file with keys or certificates.
pub(crate) fn read_text(path: &Path) -> Result<String, Failure> {
    let bytes = read(path, MAX_TEXT_LEN)?;
    let wrong = |rule| Failure::new(Exit::Input, "file", format!("{}: {rule}", path.display()));
    if bytes.len() > MAX_TEXT_LEN {
        return Err(wrong("the file is too long"));
    }
    String::from_utf8(bytes).map_err(|_| wrong("the file is not a text"))
}

/// The public keys of a file: one or more PEM blocks.
pub(crate) fn read_public_keys(path: &Path) -> Result<Vec<PublicKey>, Failure> {
    const END: &str = "-----END PUBLIC KEY-----";
    let text = read_text(path)?;
    let wrong = |error| Failure::input(&path.display().to_string(), error);
    let keys: Vec<PublicKey> = text
        .trim()
        .split_inclusive(END)
        .map(PublicKey::from_pem)
        .collect::<Result<_, _>>()
        .map_err(wrong)?;
    if keys.is_empty() {
        let message = format!("{} has no public key", path.display());
        return Err(Failure::new(Exit::Input, "key", message));
    }
    Ok(keys)
}

/// The one public key of a file.
pub(crate) fn read_public_key(path: &Path) -> Result<PublicKey, Failure> {
    PublicKey::from_pem(&read_text(path)?)
        .map_err(|error| Failure::input(&path.display().to_string(), error))
}

/// The certificates in a file, in DER: at least one.
pub(crate) fn read_certificates(path: &Path) -> Result<Vec<Vec<u8>>, Failure> {
    certificate::read_pem(&read_text(path)?)
        .map_err(|error| Failure::input(&path.display().to_string(), error))
}

/// The private key in a file that only its owner can use, for the option `--key`.
pub(crate) fn read_private_key(path: &Path) -> Result<SigningKey, Failure> {
    let mut file = File::open(path).map_err(|error| failure(path, &error))?;
    let mode = file.metadata().map_err(|error| failure(path, &error))?.permissions().mode();
    // Room for all of it from the start, so that no copy is left behind.
    let mut bytes = Zeroizing::new(vec![0; MAX_PRIVATE_LEN + 1]);
    let mut len = 0;
    while len < bytes.len() {
        match file.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failure(path, &error)),
        }
    }
    let text = std::str::from_utf8(&bytes[..len]).unwrap_or_default();
    // Everybody may read that one, so this comes before the mode.
    if PublicKey::from_pem(text).is_ok() {
        let message = format!("{} is a public key: --key takes the private one", path.display());
        return Err(Failure::new(Exit::Input, "key", message));
    }
    if mode & 0o077 != 0 {
        let message = format!(
            "{} can be used by others (mode {:03o}): run chmod 600 on it, and think about who may \
             have read it",
            path.display(),
            mode & 0o777
        );
        return Err(Failure::new(Exit::File, "key-permissions", message));
    }
    SigningKey::from_pkcs8_pem(text)
        .map_err(|error| Failure::input(&path.display().to_string(), error))
}

/// The digest of a file, which is read in pieces.
pub(crate) fn digest(path: &Path, hash: HashAlgorithm) -> Result<Vec<u8>, Failure> {
    let file = File::open(path).map_err(|error| failure(path, &error))?;
    digest_of(&file, path, hash, &|| false)
}

/// The digest of what is left to read of an open file, with its name for messages. It
/// stops as soon as `is_cancelled` says so.
pub(crate) fn digest_of(
    file: &File,
    path: &Path,
    hash: HashAlgorithm,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, Failure> {
    let mut hasher = hash.hasher();
    read_pieces(file, path, is_cancelled, |piece| hasher.update(piece))?;
    Ok(hasher.finish())
}

/// The SHA-256 of a regular file that nobody changes while it is read, and that is not
/// `own`.
pub(crate) fn settled_digest(path: &Path, own: &File) -> Result<[u8; 32], Failure> {
    let wrong = |error: io::Error| failure(path, &error);
    let refused = |rule| Failure::new(Exit::File, "file", format!("{}: {rule}", path.display()));
    // Opening a pipe would wait for somebody who writes to it.
    if !std::fs::metadata(path).map_err(wrong)?.is_file() {
        return Err(refused("this is not a file"));
    }
    let file = File::open(path).map_err(wrong)?;
    let state = || {
        let found = file.metadata().map_err(wrong)?;
        let times = (found.mtime(), found.mtime_nsec(), found.ctime(), found.ctime_nsec());
        Ok::<_, Failure>(((found.dev(), found.ino()), found.len(), times))
    };
    let before = state()?;
    let own = own.metadata().map_err(wrong)?;
    if before.0 == (own.dev(), own.ino()) {
        return Err(refused("this is the new list itself"));
    }
    let (mut hasher, mut len) = (HashAlgorithm::Sha256.hasher(), 0);
    read_pieces(&file, path, &|| false, |piece| {
        hasher.update(piece);
        len += piece.len() as u64;
    })?;
    if state()? != before || len != before.1 {
        return Err(refused("the file changed while it was read"));
    }
    let digest = hasher.finish().try_into();
    digest.map_err(|_| refused("its digest has a wrong length"))
}

/// The digests of a file under every hash that a statement can have.
pub(crate) fn digests(path: &Path) -> Result<Vec<GivenDigest>, Failure> {
    let file = File::open(path).map_err(|error| failure(path, &error))?;
    digests_of(&file, path, &|| false)
}

/// The same for an open file, as [`digest_of`]. The file is read once.
pub(crate) fn digests_of(
    file: &File,
    path: &Path,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Vec<GivenDigest>, Failure> {
    let hashes = [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];
    let mut running = hashes.map(HashAlgorithm::hasher);
    read_pieces(file, path, is_cancelled, |piece| {
        for hasher in &mut running {
            hasher.update(piece);
        }
    })?;
    let digests = hashes.into_iter().zip(running);
    Ok(digests.map(|(hash, hasher)| GivenDigest { hash, bytes: hasher.finish() }).collect())
}

fn read_pieces(
    mut file: &File,
    path: &Path,
    is_cancelled: &dyn Fn() -> bool,
    mut each: impl FnMut(&[u8]),
) -> Result<(), Failure> {
    let mut buffer = vec![0; 65_536];
    loop {
        if is_cancelled() {
            return Err(Failure::new(Exit::File, "cancelled", "the call was cancelled"));
        }
        match file.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(len) => each(&buffer[..len]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failure(path, &error)),
        }
    }
}

/// A new file. Dropped before [`keep`](Self::keep), it is removed again.
pub(crate) struct NewFile {
    path: PathBuf,
    file: File,
    done: bool,
}

impl NewFile {
    /// Makes a file that everybody may read whom the umask lets.
    pub(crate) fn create(path: &Path) -> Result<Self, Failure> {
        Self::with_mode(path, 0o666)
    }

    /// Makes a file that only its owner can read and write.
    pub(crate) fn create_private(path: &Path) -> Result<Self, Failure> {
        Self::with_mode(path, 0o600)
    }

    fn with_mode(path: &Path, mode: u32) -> Result<Self, Failure> {
        // This fails for a symbolic link too, wherever it leads.
        let file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path);
        let file = file.map_err(|error| failure(path, &error))?;
        Ok(Self { path: path.to_owned(), file, done: false })
    }

    /// Writes the whole content to the disk.
    pub(crate) fn write(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.file
            .write_all(bytes)
            .and_then(|()| self.file.sync_all())
            .map_err(|error| failure(&self.path, &error))
    }

    /// Leaves the file where it is, and its name on the disk.
    pub(crate) fn keep(mut self) -> Result<(), Failure> {
        self.sync_name()?;
        self.done = true;
        Ok(())
    }

    /// For content that is written piece by piece.
    pub(crate) const fn file(&self) -> &File {
        &self.file
    }

    /// Gives the whole file the name `path` in one step, if nothing has it yet.
    pub(crate) fn keep_as(self, path: &Path) -> Result<(), Failure> {
        self.file.sync_all().map_err(|error| failure(&self.path, &error))?;
        // This fails if the name is taken. Its own name goes when it is dropped.
        std::fs::hard_link(&self.path, path).map_err(|error| failure(path, &error))?;
        self.sync_name()
    }

    /// Puts the whole file in the place of `path` in one step.
    pub(crate) fn replace(mut self, path: &Path) -> Result<(), Failure> {
        self.file.sync_all().map_err(|error| failure(&self.path, &error))?;
        std::fs::rename(&self.path, path).map_err(|error| failure(path, &error))?;
        self.done = true;
        self.sync_name()
    }

    /// [`keep`](Self::keep) for two files. If it fails, neither stays.
    pub(crate) fn keep_both(mut self, mut other: Self) -> Result<(), Failure> {
        self.sync_name()?;
        other.sync_name()?;
        self.done = true;
        other.done = true;
        Ok(())
    }

    fn sync_name(&self) -> Result<(), Failure> {
        let directory = match self.path.parent() {
            Some(parent) if parent != Path::new("") => parent,
            _ => Path::new("."),
        };
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| failure(directory, &error))
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.done {
            // This command made it. The error that led here is the one to tell.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
