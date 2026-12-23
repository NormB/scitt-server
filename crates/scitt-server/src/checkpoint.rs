// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The keys that sign checkpoints: those of the log, or those of a witness.

use std::path::Path;

use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt::tree::Hash;

use crate::files::PrivateKeys;
use crate::{Error, files};

/// Who signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Log,
    Witness,
}

impl Role {
    /// How a classical key signs. ML-DSA-44 has one way for both.
    const fn classical_type(self) -> SignatureType {
        match self {
            Self::Log => SignatureType::Ed25519,
            Self::Witness => SignatureType::Ed25519Cosignature,
        }
    }

    /// The files of new private keys, and how the names of all begin.
    pub(crate) const fn files(self) -> ([&'static str; 2], &'static str) {
        match self {
            Self::Log => (files::CHECKPOINT_KEYS, files::CHECKPOINT_KEY_NAMES),
            Self::Witness => {
                ([files::WITNESS_KEY, files::CLASSICAL_WITNESS_KEY], files::WITNESS_KEY_NAMES)
            }
        }
    }
}

/// Signs each state of a log with ML-DSA-44, the ML-DSA that the C2SP formats
/// have. It can also have a classical key with Ed25519, for readers that know
/// nothing else.
#[derive(Debug)]
pub(crate) struct Signer {
    role: Role,
    /// The origin of the log, or the name of the witness.
    name: String,
    keys: Vec<(KeyLine, SigningKey)>,
}

impl Signer {
    /// New keys for the log or the witness `name`.
    pub(crate) fn generate(role: Role, name: &str, with_classical: bool) -> Result<Self, Error> {
        let mut keys = vec![SigningKey::generate(KeyType::MlDsa44)?];
        if with_classical {
            keys.push(SigningKey::generate(KeyType::Ed25519)?);
        }
        Self::new(role, name, keys)
    }

    pub(crate) fn new(role: Role, name: &str, keys: Vec<SigningKey>) -> Result<Self, Error> {
        let line = |key: SigningKey| {
            let kind = match key.public_key().key_type() {
                KeyType::Ed25519 => role.classical_type(),
                _ => SignatureType::MlDsa44Cosignature,
            };
            Ok((KeyLine::new(name, kind, key.public_key().clone())?, key))
        };
        let keys = keys.into_iter().map(line).collect::<Result<_, Error>>()?;
        Ok(Self { role, name: name.to_owned(), keys })
    }

    /// The public keys with the name of the log or the witness.
    pub(crate) fn lines(&self) -> Vec<KeyLine> {
        self.keys.iter().map(|(line, _)| line.clone()).collect()
    }

    /// The signature of the key `line` over `message`.
    pub(crate) fn sign_with(&self, line: &KeyLine, message: &[u8]) -> Result<Vec<u8>, Error> {
        let (_, key) = self
            .keys
            .iter()
            .find(|(own, _)| own == line)
            .ok_or_else(|| Error::new("there is no private key for a key line"))?;
        Ok(key.sign(message)?)
    }

    /// The signed checkpoint of a tree of the log.
    pub(crate) fn sign(&self, size: u64, root: Hash, time: u64) -> Result<String, Error> {
        let checkpoint = Checkpoint::new(&self.name, size, root)?;
        let mut signed = SignedCheckpoint::new(checkpoint);
        for (line, key) in &self.keys {
            let signature = key.sign(&signed.checkpoint().to_be_signed(line, time))?;
            signed.add_signature(line, time, &signature)?;
        }
        Ok(signed.to_string())
    }

    /// Writes the private keys into a new directory.
    pub(crate) fn write(&self, directory: &Path) -> Result<(), Error> {
        for ((_, key), name) in self.keys.iter().zip(self.role.files().0) {
            files::write_new(&directory.join(name), key.to_pkcs8_pem()?.as_str())?;
        }
        Ok(())
    }

    /// Reads the private keys that belong to `lines`, which are those of the
    /// log or the witness, and that of a line which is `leaving`, if it is still
    /// there.
    pub(crate) fn read(
        role: Role,
        directory: &Path,
        name: &str,
        lines: &[KeyLine],
        leaving: Option<&KeyLine>,
    ) -> Result<Self, Error> {
        let mut found = PrivateKeys::read(directory, role.files().1)?;
        let mut key = |line: &KeyLine| Ok((line.clone(), found.take(line.key())?));
        let mut keys = lines.iter().map(&mut key).collect::<Result<Vec<_>, Error>>()?;
        keys.extend(leaving.and_then(|line| key(line).ok()));
        Ok(Self { role, name: name.to_owned(), keys })
    }
}

/// The stored checkpoint without the signatures of witnesses: the lines in the
/// name of the log are its own ([`verify_stored`]).
pub(crate) fn of_log_alone(note: &SignedCheckpoint) -> Result<SignedCheckpoint, Error> {
    let text = note.to_string();
    let wrong = || Error::new("a stored checkpoint has no signature");
    let (body, lines) = text.rsplit_once("\n\n").ok_or_else(wrong)?;
    let start = format!("\u{2014} {} ", note.checkpoint().origin());
    let own = lines.split_inclusive('\n').filter(|line| line.starts_with(&start));
    let text = format!("{body}\n\n{}", own.collect::<String>());
    Ok(SignedCheckpoint::read(text.as_bytes())?)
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

/// Whether this key signed the checkpoint.
pub(crate) fn is_signed_by(note: &[u8], key: &KeyLine) -> Result<bool, Error> {
    Ok(SignedCheckpoint::read(note)?.verify(std::slice::from_ref(key), &[]).is_ok())
}

/// [`verify`] for a checkpoint that the log stores. In the name of the log only
/// `keys` may have signed it, and the key that is `leaving` with the statement
/// that this checkpoint is the first to cover.
pub(crate) fn verify_stored(
    note: &[u8],
    keys: &[KeyLine],
    leaving: Option<&KeyLine>,
) -> Result<(u64, Hash), Error> {
    let stated = verify(note, keys)?;
    let by_leaving = leaving.map_or(Ok(false), |key| is_signed_by(note, key))?;
    let start = format!("\u{2014} {} ", keys.first().map_or("", KeyLine::name));
    let lines = note.split(|byte| *byte == b'\n');
    let own = lines.filter(|line| line.starts_with(start.as_bytes())).count();
    if own != keys.len() + usize::from(by_leaving) {
        return Err(Error::new("a key that the log does not have at this size signed it too"));
    }
    Ok(stated)
}
