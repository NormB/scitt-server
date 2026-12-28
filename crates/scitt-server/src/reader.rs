// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Reads of the log beside the one writer.
//!
//! A reader sees in the database what is committed, and that can be more than
//! what may leave the process: the line in the anchor file comes after the
//! commit (SRV-304). So the writer says here which state is published, and each
//! read is held to it. Entries and full tiles never change, and a tile that is
//! not full only gets longer, so a read at an older size stays right while the
//! log grows.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use rusqlite::Connection;
use scitt::checkpoint::SignedCheckpoint;
use scitt::log_proof::LogProof;
use scitt::receipt::InclusionProof;
use scitt::statement;
use scitt::tree::{Hash, leaf_hash, verify_inclusion};

use crate::Error;
use crate::store::{self, Entry, EntryProof};
use crate::tiles::{self, HASHES, Nodes, Request};

/// The connections that are kept for the next reads.
const IDLE_CONNECTIONS: usize = 64;

/// The size and the root of a checkpoint that is out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) size: u64,
    pub(crate) root: Hash,
}

/// The states that are out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct States {
    pub(crate) newest: State,
    /// The newest that enough witnesses have signed, or `newest` if nobody asks
    /// for them.
    pub(crate) witnessed: Option<State>,
    /// The newest for which receipts are given if they wait for witnesses. It can
    /// be ahead of `witnessed`: new witnesses take no receipt back.
    pub(crate) released: Option<State>,
}

/// What the writer tells the readers.
#[derive(Debug)]
pub(crate) struct Published {
    states: RwLock<States>,
    failure: OnceLock<Error>,
}

impl Published {
    pub(crate) const fn new(state: State) -> Self {
        let states = States { newest: state, witnessed: Some(state), released: Some(state) };
        Self { states: RwLock::new(states), failure: OnceLock::new() }
    }

    pub(crate) fn set(&self, states: States) -> Result<(), Error> {
        *self.states.write().map_err(|_| store::poisoned())? = states;
        Ok(())
    }

    /// The newest state, or why nobody can rely on the log any more.
    pub(crate) fn get(&self) -> Result<State, Error> {
        Ok(self.states()?.newest)
    }

    /// The state for the receipt of the entry at `index`: the newest that enough
    /// witnesses have signed, if that has the entry, or the newest of all.
    pub(crate) fn covering(&self, index: u64) -> Result<State, Error> {
        let States { newest, witnessed, .. } = self.states()?;
        Ok(witnessed.filter(|state| state.size > index).unwrap_or(newest))
    }

    /// The newest state for which receipts are given if they wait for witnesses, if
    /// it has the entry at `index`.
    pub(crate) fn released(&self, index: u64) -> Result<Option<State>, Error> {
        Ok(self.states()?.released.filter(|state| state.size > index))
    }

    fn states(&self) -> Result<States, Error> {
        if let Some(error) = self.failure.get() {
            return Err(error.clone());
        }
        Ok(*self.states.read().map_err(|_| store::poisoned())?)
    }

    /// Ends all use of the log. The first reason stays.
    pub(crate) fn fail(&self, error: Error) {
        let _ = self.failure.set(error);
    }

    pub(crate) fn failure(&self) -> Option<&Error> {
        self.failure.get()
    }
}

/// Connections to the database that only read, one for each read at a time.
#[derive(Debug)]
pub(crate) struct Readers {
    database: PathBuf,
    idle: Mutex<Vec<Connection>>,
    nodes: Nodes,
    published: Arc<Published>,
    /// No receipt is given for a state that not enough witnesses have signed.
    after_quorum: bool,
}

impl Readers {
    pub(crate) fn new(database: &Path, published: Arc<Published>, after_quorum: bool) -> Self {
        Self {
            database: database.to_owned(),
            idle: Mutex::default(),
            nodes: Nodes::default(),
            published,
            after_quorum,
        }
    }

    pub(crate) const fn after_quorum(&self) -> bool {
        self.after_quorum
    }

    /// The state for a receipt of the entry at `index`; `None` if the receipt has
    /// to wait for witnesses.
    pub(crate) fn state_for(&self, index: u64) -> Result<Option<State>, Error> {
        if self.after_quorum {
            self.published.released(index)
        } else {
            self.published.covering(index).map(Some)
        }
    }

    /// How many entries wait for witnesses before they get a receipt, and the time
    /// of the oldest of them.
    pub(crate) fn waiting(&self) -> Result<(u64, Option<u64>), Error> {
        let first = self.published.states()?.released.map_or(0, |state| state.size);
        self.with(|db, state| {
            let sql = "SELECT time FROM entry WHERE number = ?1";
            let count = state.size.saturating_sub(first);
            let time = (count > 0).then(|| db.query_row(sql, [first], |row| row.get(0)));
            Ok((count, time.transpose()?))
        })
    }

    pub(crate) const fn published(&self) -> &Arc<Published> {
        &self.published
    }

    /// Runs `read` with a connection of its own and the newest state.
    fn with<T>(
        &self,
        read: impl FnOnce(&Connection, State) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let state = self.published.get()?;
        let idle = || store::lock(&self.idle);
        let kept = idle()?.pop();
        let db = kept.map_or_else(|| store::open_to_read(&self.database), Ok)?;
        let found = read(&db, state)?;
        let mut idle = idle()?;
        if idle.len() < IDLE_CONNECTIONS {
            idle.push(db);
        }
        Ok(found)
    }

    /// The entry with this identifier.
    pub(crate) fn find(&self, id: &Hash) -> Result<Option<Entry>, Error> {
        self.with(|db, state| Ok(store::find(db, id)?.filter(|entry| entry.index < state.size)))
    }

    /// The entry with this identifier, and its proof in the tree that
    /// [`state_for`](Self::state_for) gives, if there is one.
    pub(crate) fn find_with_proof(
        &self,
        id: &Hash,
    ) -> Result<Option<(Entry, Option<InclusionProof>)>, Error> {
        self.with(|db, state| {
            let found = store::find(db, id)?.filter(|entry| entry.index < state.size);
            let prove = |entry: Entry| {
                let state = self.state_for(entry.index)?;
                let prove = |state| proof((&self.nodes, db), state, entry.index, id);
                let proof = state.map(prove).transpose()?;
                Ok((entry, proof))
            };
            found.map(prove).transpose()
        })
    }

    /// The proof of the entry `id` at `index` in the tree of `state`, which is
    /// published.
    pub(crate) fn proof(
        &self,
        state: State,
        index: u64,
        id: &Hash,
    ) -> Result<InclusionProof, Error> {
        self.with(|db, _| proof((&self.nodes, db), state, index, id))
    }

    /// Whether enough witnesses have signed the newest checkpoint.
    pub(crate) fn has_quorum(&self) -> Result<bool, Error> {
        let States { newest, witnessed, .. } = self.published.states()?;
        Ok(witnessed == Some(newest))
    }

    /// The newest checkpoint that enough witnesses have signed, if there is one.
    pub(crate) fn witnessed_checkpoint(&self) -> Result<Option<Vec<u8>>, Error> {
        let Some(state) = self.published.states()?.witnessed else { return Ok(None) };
        self.with(|db, _| store::checkpoint_of(db, Some(state.size)))
    }

    /// The proof file of the entry `id`, for the newest checkpoint that enough
    /// witnesses have signed.
    pub(crate) fn log_proof(&self, id: &Hash) -> Result<EntryProof, Error> {
        self.with(|db, state| {
            let entry = store::find(db, id)?.filter(|entry| entry.index < state.size);
            let Some(entry) = entry else { return Ok(EntryProof::NoEntry) };
            let covers = |state: &State| state.size > entry.index;
            let Some(state) = self.published.states()?.witnessed.filter(covers) else {
                return Ok(EntryProof::NotYet);
            };
            let size = state.size;
            let Some(note) = store::checkpoint_of(db, Some(size))? else {
                let what = format!("the checkpoint of size {size} is missing");
                return Ok(EntryProof::Damaged(what));
            };
            let path = proof((&self.nodes, db), state, entry.index, id)?;
            let proof = SignedCheckpoint::read(&note).and_then(|note| LogProof::new(path, note));
            Ok(match proof {
                Ok(proof) => EntryProof::Found(Box::new(proof)),
                Err(error) => {
                    EntryProof::Damaged(format!("the checkpoint of size {size}: {error}"))
                }
            })
        })
    }

    /// The checkpoint of this size, or the newest.
    pub(crate) fn checkpoint(&self, size: Option<u64>) -> Result<Option<Vec<u8>>, Error> {
        self.with(|db, state| {
            let size = size.unwrap_or(state.size);
            if size > state.size { Ok(None) } else { store::checkpoint_of(db, Some(size)) }
        })
    }

    pub(crate) fn tile(&self, request: &Request) -> Result<Option<Vec<u8>>, Error> {
        self.with(
            |db, state| {
                if request.is_within(state.size) { request.load(db) } else { Ok(None) }
            },
        )
    }

    /// The statements from 256 * `number` on, up to 256: an array of CBOR with
    /// their times. And whether they are so many. They are copied once, from the
    /// database, because an answer can be long, and hashed: they have to give the
    /// tile of these entries.
    pub(crate) fn statements(&self, number: u64) -> Result<Option<(Vec<u8>, bool)>, Error> {
        self.with(|db, state| {
            let first = number.saturating_mul(HASHES);
            let count = state.size.saturating_sub(first).min(HASHES);
            if count == 0 {
                return Ok(None);
            }
            let sql = "SELECT time, statement FROM entry
                WHERE number >= ?1 AND number < ?2 ORDER BY number";
            let mut query = db.prepare(sql)?;
            let mut rows = query.query([first, first + count])?;
            let (mut found, mut bytes) = (0, Vec::new());
            let mut hashes = Vec::with_capacity(32 * 256);
            cbor_head(&mut bytes, ARRAY, count);
            while let Some(row) = rows.next()? {
                let statement = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
                if found == 0 {
                    bytes.reserve(expected_len(statement.len(), count));
                }
                hashes.extend_from_slice(&leaf_hash(&store::hash_of(statement)));
                add_statement(&mut bytes, row.get(0)?, statement);
                found += 1;
            }
            if found != count {
                return Err(Error::new(format!("entries are missing after entry {first}")));
            }
            // It can be longer by now.
            let tile = tiles::load(db, (0, number))?;
            if tile.is_none_or(|tile| tile.get(..hashes.len()) != Some(&hashes)) {
                let text = format!("the statements after entry {first} do not give their tile");
                return Err(Error::new(text));
            }
            Ok(Some((bytes, count == HASHES)))
        })
    }
}

/// The memory to reserve for `count` statements, of which the first has `first`
/// bytes. Those of an issuer are about as long as each other. A longer one is of
/// the service itself, and says nothing about the next ones.
fn expected_len(first: usize, count: u64) -> usize {
    let alike = if first > statement::MAX_LEN { 1 } else { count };
    usize::try_from((first as u64 + 32) * alike).unwrap_or(0)
}

/// Major types of CBOR.
const NUMBER: u8 = 0;
const BYTES: u8 = 2;
const ARRAY: u8 = 4;

/// A file with up to 256 statements, as [`Readers::statements`] gives it.
pub(crate) fn statements_file(entries: &[Entry]) -> Vec<u8> {
    let mut bytes = Vec::new();
    cbor_head(&mut bytes, ARRAY, entries.len() as u64);
    for entry in entries {
        add_statement(&mut bytes, entry.time, &entry.statement);
    }
    bytes
}

fn add_statement(bytes: &mut Vec<u8>, time: u64, statement: &[u8]) {
    cbor_head(bytes, ARRAY, 2);
    cbor_head(bytes, NUMBER, time);
    cbor_head(bytes, BYTES, statement.len() as u64);
    bytes.extend_from_slice(statement);
}

/// The head of a value in CBOR, in its shortest form (RFC 8949 section 3).
fn cbor_head(bytes: &mut Vec<u8>, major: u8, number: u64) {
    let major = major << 5;
    let all = number.to_be_bytes();
    let (info, skip) = match number {
        0..24 => return bytes.push(major | all[7]),
        24..0x100 => (24, 7),
        0x100..0x1_0000 => (25, 6),
        0x1_0000..0x1_0000_0000 => (26, 4),
        _ => (27, 0),
    };
    bytes.push(major | info);
    bytes.extend_from_slice(&all[skip..]);
}

/// A proof that leads to the published root. A start does not read all tiles of
/// a long log, so a tile that a disk changed is found here, before a receipt is
/// signed.
fn proof(
    (nodes, db): (&Nodes, &Connection),
    state: State,
    index: u64,
    id: &Hash,
) -> Result<InclusionProof, Error> {
    let path = nodes.path(db, state.size, index)?;
    verify_inclusion(&leaf_hash(id), index, state.size, &path, &state.root)
        .map_err(|error| Error::new(format!("the tiles do not prove entry {index}: {error}")))?;
    Ok(InclusionProof::new(index, state.size, path))
}

#[cfg(test)]
mod tests {
    use ciborium::Value;
    use scitt::key::{Algorithm, KeyType};
    use scitt::signer::SigningKey;
    use scitt::statement::{Draft, HashAlgorithm};

    use super::*;
    use crate::{Service, Setup, init};

    /// The first entry is the policy, which can be much longer than the others.
    #[test]
    fn a_long_policy_reserves_no_memory_for_others_like_it() {
        let name = format!("scitt-server-long-policy-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).expect("a directory");
        let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let issuers = (0..40).map(|number| format!("urn:issuer:{number}"));
        let setup = issuers.fold(Setup::new("https://log.example"), |setup, issuer| {
            setup.issuer(&issuer, key.public_key().clone())
        });
        init(&directory.join("log"), &setup).expect("a log");
        let service = Service::open(&directory.join("log")).expect("the log");
        for number in 0..6 {
            let subject = format!("urn:example:{number}");
            let digest = HashAlgorithm::Sha256.digest(b"content");
            let draft =
                Draft::hash_envelope("urn:issuer:0", &subject, HashAlgorithm::Sha256, &digest);
            let draft = draft.expect("a statement").key(key.public_key());
            let unsigned = draft.prepare(Algorithm::MlDsa65).expect("a statement");
            let statement = unsigned.sign(&key).expect("a signature");
            service.register(&statement).expect("it is registered");
        }
        let (bytes, _) = service.statements(0).expect("the log").expect("statements");
        assert!(bytes.len() > statement::MAX_LEN, "the policy is long: {}", bytes.len());
        let reserved = bytes.capacity();
        assert!(reserved <= 2 * bytes.len(), "{reserved} for {} bytes", bytes.len());
        drop(service);
        std::fs::remove_dir_all(&directory).expect("the directory");
    }

    #[test]
    fn the_heads_of_cbor_are_those_of_ciborium() {
        for bits in 0..64 {
            for number in [(1 << bits) - 1, 1 << bits, 23, 24, 255, 256, 65_535, u64::MAX] {
                let (mut own, mut other) = (Vec::new(), Vec::new());
                cbor_head(&mut own, NUMBER, number);
                ciborium::into_writer(&Value::from(number), &mut other).expect("a vector");
                assert_eq!(own, other, "{number}");
            }
        }
    }
}
