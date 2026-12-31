// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The record of the service about its own log, so that a start need not read
//! every entry.
//!
//! The newest checkpoint signs the tree and nothing else in the database. What a
//! start believes besides, such as the list of the statements of the service, is
//! in this record. It has a MAC under a key that comes from the private key for
//! checkpoints, and each commit writes it again. Nobody outside can check it, and
//! nobody has to: it is no signature, and says nothing about the log to others.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::{Connection, OptionalExtension as _, params};
use rustls::crypto::tls13::{Hkdf, OkmBlock};
use scitt::signer::SigningKey;
use scitt::tree::Hash;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::reader::State;
use crate::store::hash_of as sha256;
use crate::{Error, store, tls};

/// The version of the record. A start that finds another one reads every entry.
const VERSION: u32 = 1;
const LABEL: &[u8] = b"scitt-server: state of a log";

/// A private key for ML-DSA-44 in PKCS #8, as the seed alone (RFC 9881 section 6):
/// what comes before the 32 bytes of the seed.
const SEED_FORM: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x11, 0x04, 0x22, 0x80, 0x20,
];
const SEED_LEN: usize = 32;

/// The key of the MAC. It is erased when it is dropped.
pub(crate) struct Seal {
    hkdf: &'static dyn Hkdf,
    key: OkmBlock,
}

impl std::fmt::Debug for Seal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Seal").finish_non_exhaustive()
    }
}

impl Seal {
    /// The key for the log `name`, from the private key for its checkpoints.
    /// `None` if that is not here as a seed.
    pub(crate) fn new(key: &SigningKey, name: &str) -> Result<Option<Self>, Error> {
        let pem = key.to_pkcs8_pem()?;
        let pem = pem.as_str();
        let mut text = Zeroizing::new(String::with_capacity(pem.len()));
        pem.lines().filter(|line| !line.starts_with('-')).for_each(|line| text.push_str(line));
        // The same key gives the same bytes, in whatever form its file has it.
        let der = STANDARD.decode(text.as_bytes()).map(Zeroizing::new);
        let der = der.map_err(|_| Error::new("a private key cannot be written as PEM"))?;
        let seed = der.strip_prefix(SEED_FORM.as_slice()).filter(|seed| seed.len() == SEED_LEN);
        Ok(seed.map(|seed| {
            let hkdf = tls::hkdf();
            let expander = hkdf.extract_from_secret(None, seed);
            Self { hkdf, key: expander.expand_block(&[LABEL, &[0], name.as_bytes()]) }
        }))
    }

    fn tag(&self, record: &[u8]) -> Vec<u8> {
        self.hkdf.hmac_sign(&self.key, record).as_ref().to_vec()
    }

    /// Takes the same time wherever a wrong tag differs.
    fn fits(&self, record: &[u8], tag: &[u8]) -> bool {
        let own = self.tag(record);
        let differs =
            own.iter().zip(tag).fold(0, |all, (a, b)| std::hint::black_box(all | (a ^ b)));
        own.len() == tag.len() && differs == 0
    }
}

/// How far the check of the entries is that a start does not read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Progress {
    /// The tiles of level 0 before this one are still to be compared. `None` if
    /// everything was. The tiles above and the older lines of the anchor file come
    /// last.
    pub(crate) left: Option<u64>,
    /// When it began, in seconds since 1970, and how often the log was opened
    /// since.
    pub(crate) since: u64,
    pub(crate) starts: u32,
    /// When everything was compared last, or 0.
    pub(crate) complete: u64,
    /// The service writes down when its clock was good (SRV-314). 0.4.0 and older
    /// ones did not. It is here and not in [`Record`] because those read a record
    /// with it all the same, and leave it out again.
    #[serde(default)]
    pub(crate) knows_clock: bool,
}

/// What a start believes. All fields but the last three can be read from the
/// tables too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    version: u32,
    name: String,
    size: u64,
    root: Hash,
    /// The time of the newest entry, which is not in the tree.
    time: u64,
    url: String,
    anchor: String,
    /// The statements of the service: a digest of their numbers and hashes.
    own: Hash,
    /// The sizes in the table `restored`.
    restored: Hash,
    /// The rows of the table `cosigned`.
    cosigned: Hash,
    quorum: Option<u64>,
    /// The size of the newest checkpoint that the service itself saw signed by enough
    /// of the witnesses that the policy then asked for. No table has it: whoever has
    /// the keys of former witnesses could sign for them, with any date.
    witnessed: Option<u64>,
    /// The entries with a classical signature.
    classical: u64,
    progress: Progress,
}

/// A digest that a new number can be added to without the older ones.
fn chain(before: &Hash, number: u64, hash: &Hash) -> Hash {
    let mut all = [0; 72];
    all[..32].copy_from_slice(before);
    all[32..40].copy_from_slice(&number.to_be_bytes());
    all[40..].copy_from_slice(hash);
    sha256(&all)
}

/// The record in memory, for a log that is open for writing.
#[derive(Debug)]
pub(crate) struct Kept {
    seal: Option<Seal>,
    record: Record,
    /// The rows of the table `cosigned`, few and short.
    cosigned: BTreeMap<String, u64>,
}

/// What a start knows about the log from the record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Known {
    /// The tables are as the service left them.
    Record,
    /// Nothing, for this reason. Then every entry has to be compared.
    Nothing(String),
}

impl Kept {
    /// Reads the tables of the log `name`, and compares them with its record.
    ///
    /// # Errors
    ///
    /// [`Error`] if a table is not as the service left it, and comparing the
    /// entries would not show that.
    pub(crate) fn read(
        db: &Connection,
        seal: Option<Seal>,
        name: &str,
        state: State,
        time: u64,
    ) -> Result<(Self, Known), Error> {
        let (url, anchor) = db.query_row("SELECT url, anchor FROM log", [], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut own = [0; 32];
        let sql = "SELECT number, statement FROM entry
            WHERE number IN (SELECT number FROM own) ORDER BY number";
        let mut query = db.prepare(sql)?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let statement = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
            own = chain(&own, row.get(0)?, &sha256(statement));
        }
        let (cosigned, quorum) = store::cosigned(db)?;
        let mut restored = [0; 32];
        let mut stored = None;
        if store::has_format_7(db)? {
            let mut query = db.prepare("SELECT size FROM restored ORDER BY size")?;
            for size in query.query_map([], |row| row.get(0))? {
                restored = chain(&restored, size?, &[0; 32]);
            }
            let row = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?));
            let found = db.query_row("SELECT record, tag FROM state", [], row).optional()?;
            stored = found;
        }
        let record = Record {
            version: VERSION,
            name: name.to_owned(),
            size: state.size,
            root: state.root,
            time,
            url,
            anchor,
            own,
            restored,
            cosigned: digest(&cosigned),
            quorum,
            witnessed: None,
            classical: 0,
            progress: Progress::default(),
        };
        let mut kept = Self { seal, record, cosigned };
        let known = kept.compare(stored)?;
        Ok((kept, known))
    }

    fn compare(&mut self, stored: Option<(Vec<u8>, Vec<u8>)>) -> Result<Known, Error> {
        let nothing = |why: &str| Ok(Known::Nothing(why.to_owned()));
        let Some(seal) = &self.seal else {
            return nothing(
                "the private key for checkpoints is not here as a seed, so the service cannot \
                 keep a record of its log. Each start takes this long",
            );
        };
        let Some((bytes, tag)) = stored else {
            return nothing(
                "the log has no record of an earlier check. A backup has none, nor has a log of 0.1.0",
            );
        };
        if !seal.fits(&bytes, &tag) {
            return nothing("this service did not write the record of the log");
        }
        let Ok(stored) = serde_json::from_slice::<Record>(&bytes) else {
            return nothing("another version of scitt-server wrote the record of the log");
        };
        let now = &self.record;
        if (stored.version, &stored.name, stored.size, stored.root)
            != (now.version, &now.name, now.size, now.root)
        {
            return nothing("the record is for another state of the log");
        }
        if stored.own != now.own {
            return nothing("the statements of the service are not those of the record");
        }
        let backup = "Put a backup of the log in the place of this one";
        let same = [
            ("time of the newest entry", stored.time == now.time, backup),
            ("list of restored checkpoints", stored.restored == now.restored, backup),
            (
                "address of the service",
                stored.url == now.url,
                "Put the old one back. No command can give a log another address yet",
            ),
            (
                "path of the anchor file",
                stored.anchor == now.anchor,
                "Put the old one back, and name an anchor file at another place with --anchor",
            ),
        ];
        if let Some((what, _, advice)) = same.iter().find(|(_, is_same, _)| !is_same) {
            let text = format!("somebody else changed the {what} in the database. {advice}");
            return Err(Error::new(text));
        }
        if (stored.cosigned, stored.quorum) != (now.cosigned, now.quorum) {
            // Each row is compared with the signatures under its checkpoint.
            eprintln!(
                "WITNESS TABLE: somebody else changed what the database says about the signatures \
                 of witnesses. Rows that no signature confirms are ignored."
            );
        }
        self.record.witnessed = stored.witnessed;
        (self.record.classical, self.record.progress) = (stored.classical, stored.progress);
        Ok(Known::Record)
    }

    /// Whether this service can keep a record.
    pub(crate) const fn has_key(&self) -> bool {
        self.seal.is_some()
    }

    pub(crate) const fn progress(&self) -> Progress {
        self.record.progress
    }

    pub(crate) const fn set_progress(&mut self, progress: Progress) {
        self.record.progress = progress;
    }

    pub(crate) const fn classical(&self) -> u64 {
        self.record.classical
    }

    pub(crate) const fn set_classical(&mut self, entries: u64) {
        self.record.classical = entries;
    }

    /// The log has grown: the newest entry is of `time`, and `classical` of the
    /// new ones have such a signature.
    pub(crate) fn grow(&mut self, State { size, root }: State, time: u64, classical: u64) {
        (self.record.size, self.record.root, self.record.time) = (size, root, time);
        self.record.classical += classical;
    }

    /// The service made this entry itself.
    pub(crate) fn add_own(&mut self, number: u64, id: &Hash) {
        self.record.own = chain(&self.record.own, number, id);
    }

    /// The new rows of the table `cosigned`, and that of `quorum`.
    pub(crate) fn cosign<'a>(
        &mut self,
        rows: impl IntoIterator<Item = (&'a String, &'a u64)>,
        quorum: Option<u64>,
    ) {
        self.cosigned.extend(rows.into_iter().map(|(key, size)| (key.clone(), *size)));
        self.record.cosigned = digest(&self.cosigned);
        self.record.quorum = quorum.or(self.record.quorum);
        self.saw_quorum(quorum);
    }

    /// Enough of the witnesses of now have signed the checkpoint of `size` entries.
    /// It is written down with the next commit.
    pub(crate) fn saw_quorum(&mut self, size: Option<u64>) {
        self.record.witnessed = self.record.witnessed.max(size);
    }

    /// The newest checkpoint that had a quorum when the service saw it. `None` also
    /// if this start has no record of that.
    pub(crate) const fn witnessed(&self) -> Option<u64> {
        self.record.witnessed
    }

    /// Writes the record, in the transaction of what it says.
    pub(crate) fn write(&self, db: &Connection) -> Result<(), Error> {
        let Some(seal) = &self.seal else { return Ok(()) };
        let record = serde_json::to_vec(&self.record);
        let record = record.map_err(|error| Error::new(format!("the record: {error}")))?;
        let sql = "INSERT OR REPLACE INTO state (only, record, tag) VALUES (1, ?1, ?2)";
        db.execute(sql, params![record, seal.tag(&record)])?;
        Ok(())
    }
}

fn digest(rows: &BTreeMap<String, u64>) -> Hash {
    rows.iter().fold([0; 32], |all, (key, size)| chain(&all, *size, &sha256(key.as_bytes())))
}

#[cfg(test)]
mod tests {
    use scitt::key::KeyType;

    use super::*;

    #[test]
    fn the_mac_is_that_of_one_key_and_one_log() {
        let key = SigningKey::generate(KeyType::MlDsa44).expect("a key");
        let seal = |key: &SigningKey, log: &str| {
            Seal::new(key, log).expect("PEM").expect("a seed").tag(b"record")
        };
        let own = seal(&key, "https://log.example");
        let pem = key.to_pkcs8_pem().expect("PEM");
        let same = SigningKey::from_pkcs8_pem(pem.as_str()).expect("the key");
        assert_eq!(seal(&same, "https://log.example"), own, "read again");
        assert_ne!(seal(&key, "https://other.example"), own);
        let other = SigningKey::generate(KeyType::MlDsa44).expect("a key");
        assert_ne!(seal(&other, "https://log.example"), own);
        let classical = SigningKey::generate(KeyType::Ed25519).expect("a key");
        assert!(Seal::new(&classical, "https://log.example").expect("PEM").is_none());
    }

    /// The first vector of RFC 4231, and the first of RFC 5869.
    #[test]
    fn hmac_and_hkdf_are_those_of_the_standards() {
        let hkdf = tls::hkdf();
        let tag = hkdf.hmac_sign(&OkmBlock::new(&[0x0b; 20]), b"Hi There");
        let expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(hex::encode(tag.as_ref()), expected);
        let salt = hex::decode("000102030405060708090a0b0c").expect("hex");
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").expect("hex");
        let key = hkdf.extract_from_secret(Some(&salt), &[0x0b; 22]).expand_block(&[&info]);
        let expected = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf";
        assert_eq!(hex::encode(key.as_ref()), expected);
    }
}
