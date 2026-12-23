// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The keys that sign the checkpoints of the log.

use std::path::Path;

use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt::tree::Hash;

use crate::{Error, files};

/// Signs each state of the log with ML-DSA-44, the ML-DSA that the C2SP formats
/// have. It can also have a classical key with Ed25519, for readers that know
/// nothing else.
#[derive(Debug)]
pub(crate) struct Signer {
    origin: String,
    keys: Vec<(KeyLine, SigningKey)>,
}

impl Signer {
    /// New keys for the log `origin`.
    pub(crate) fn generate(origin: &str, with_classical: bool) -> Result<Self, Error> {
        let mut keys = vec![SigningKey::generate(KeyType::MlDsa44)?];
        if with_classical {
            keys.push(SigningKey::generate(KeyType::Ed25519)?);
        }
        Self::new(origin, keys)
    }

    fn new(origin: &str, keys: Vec<SigningKey>) -> Result<Self, Error> {
        let line = |key: SigningKey| {
            let kind = match key.public_key().key_type() {
                KeyType::Ed25519 => SignatureType::Ed25519,
                _ => SignatureType::MlDsa44Cosignature,
            };
            Ok((KeyLine::new(origin, kind, key.public_key().clone())?, key))
        };
        let keys = keys.into_iter().map(line).collect::<Result<_, Error>>()?;
        Ok(Self { origin: origin.to_owned(), keys })
    }

    /// The public keys with the name of the log.
    pub(crate) fn lines(&self) -> Vec<KeyLine> {
        self.keys.iter().map(|(line, _)| line.clone()).collect()
    }

    /// The signed checkpoint of a tree.
    pub(crate) fn sign(&self, size: u64, root: Hash, time: u64) -> Result<String, Error> {
        let checkpoint = Checkpoint::new(&self.origin, size, root)?;
        let mut signed = SignedCheckpoint::new(checkpoint);
        for (line, key) in &self.keys {
            let signature = key.sign(&signed.checkpoint().to_be_signed(line, time))?;
            signed.add_signature(line, time, &signature)?;
        }
        Ok(signed.to_string())
    }

    /// Writes the keys into the directory of a new log.
    pub(crate) fn write(&self, directory: &Path) -> Result<(), Error> {
        for ((_, key), name) in self.keys.iter().zip(files::CHECKPOINT_KEYS) {
            files::write_new(&directory.join(name), key.to_pkcs8_pem()?.as_str())?;
        }
        let mut lines: Vec<String> = self.lines().iter().map(ToString::to_string).collect();
        // For a line feed after the last line too.
        lines.push(String::new());
        files::write_new(&directory.join(files::CHECKPOINT_PUBLIC_KEYS), &lines.join("\n"))
    }

    /// Reads the keys that belong to `lines`, which are those of the log.
    pub(crate) fn read(directory: &Path, origin: &str, lines: &[KeyLine]) -> Result<Self, Error> {
        let names = files::CHECKPOINT_KEYS.iter().take(lines.len());
        let keys = names.map(|name| files::read_private_key(&directory.join(name)));
        let signer = Self::new(origin, keys.collect::<Result<_, _>>()?)?;
        if signer.lines() != lines {
            return Err(Error::new("the log names other checkpoint keys than those in the files"));
        }
        Ok(signer)
    }
}

/// Checks a checkpoint of the log with these keys. Every key must have signed
/// it. Returns its size and root.
pub(crate) fn verify(note: &[u8], keys: &[KeyLine]) -> Result<(u64, Hash), Error> {
    let verified = SignedCheckpoint::read(note)?.verify(keys, &[])?;
    if verified.log_keys().len() != keys.len() {
        return Err(Error::new("a key of the log did not sign the checkpoint"));
    }
    Ok((verified.checkpoint().size(), *verified.checkpoint().root()))
}
