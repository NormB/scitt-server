// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::collections::BTreeMap;
use std::path::Path;

use scitt::checkpoint::{KeyLine, SignedCheckpoint};
use scitt::statement::Statement;
use scitt::tree::{Hash, leaf_hash};

use crate::policy::{self, Rules};
use crate::store::Entry;
use crate::tiles::Check;
use crate::{Error, ErrorKind, checkpoint, files, store};

/// A log in which every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub(crate) size: u64,
    pub(crate) root: Hash,
    pub(crate) name: String,
    pub(crate) checkpoints: u64,
    pub(crate) classical: BTreeMap<String, u64>,
    pub(crate) newest: Option<NewestCheckpoint>,
}

/// What the newest checkpoint of a log says beside its size and its root.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NewestCheckpoint {
    /// When the log signed it, in seconds since 1970. What came later is not known.
    pub time: u64,
    /// The witnesses of the policy that signed it, each with its time.
    pub witnesses: Vec<(String, u64)>,
    /// Whether they are enough for the quorum of the policy, `None` if it asks for
    /// none. Witnesses sign after the log: the newest checkpoint can be without
    /// their signatures for a while.
    pub has_quorum: Option<bool>,
}

impl Verified {
    /// The number of entries.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The root of the tree.
    #[must_use]
    pub const fn root(&self) -> &Hash {
        &self.root
    }

    /// The name of the log.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The issuers that signed entries with a classical algorithm, without
    /// ML-DSA, each with the number of these entries.
    pub fn classical(&self) -> impl Iterator<Item = (&str, u64)> {
        self.classical.iter().map(|(issuer, entries)| (issuer.as_str(), *entries))
    }

    /// The newest checkpoint, from [`verify_public`](crate::verify_public) only.
    #[must_use]
    pub const fn newest(&self) -> Option<&NewestCheckpoint> {
        self.newest.as_ref()
    }

    /// The number of checkpoints that the log has, each signed and of the
    /// right root.
    #[must_use]
    pub const fn checkpoints(&self) -> u64 {
        self.checkpoints
    }
}

/// Checks the whole log in `directory` without a network and without a key
/// file: that the entries are complete and in order, that each identifier is
/// that of its statement, that the policy in force lets each statement in with a
/// valid signature, that the tree has the stored tiles and every checkpoint, and
/// that the signatures of the witnesses on them verify.
///
/// `known` has checkpoints that somebody kept: a user, or a copy of the log.
/// The log must continue each of them. Without one, this does not show that
/// the log is the one that others saw: whoever has the file and the keys can
/// write another whole log. The time of an entry is not in the tree, so a
/// changed one is not found.
///
/// The service can run meanwhile. The check covers what was in the log at its
/// start.
///
/// # Errors
///
/// [`Error`] with the first entry that is wrong, or if the log cannot be read.
/// [`ErrorKind::Fork`] and [`ErrorKind::EntriesLost`] if the log does not
/// continue a known checkpoint that it signed.
pub fn verify(directory: &Path, known: &[Vec<u8>]) -> Result<Verified, Error> {
    let mut db = store::open_to_read(&directory.join(files::DATABASE))?;
    // One transaction, so that a service that runs changes nothing meanwhile.
    let db = db.transaction()?;
    let damage: String = db.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    if damage != "ok" {
        return Err(Error::new(format!("the database is damaged: {damage}")));
    }

    let mut roots = Roots { check: Check::new(&db), checkpoints: 0, known: BTreeMap::new() };
    let mut first: Option<Vec<u8>> = None;
    let mut rules: Option<Rules> = None;
    let mut own = vec![0, 1];
    let mut classical = BTreeMap::new();
    store::read_all(&db, |entry| {
        let index = roots.check.size();
        let place = format!("entry {index}");
        let (id, statement) = check_entry(index, &entry).map_err(|e| e.within(&place))?;
        if entry.classical {
            *classical.entry(statement.issuer().to_owned()).or_default() += 1;
        }
        let mut mark = policy::is_classical(&statement, None);
        if let Some(rules) = &mut rules {
            if rules.policy.is_own(&statement) {
                rules
                    .next(&statement, || Ok((index, roots.check.root())))
                    .map_err(|error| error.within(&place))?;
                own.push(index);
            } else {
                let judged = rules.policy.judge(&statement, entry.time);
                mark = judged.map_err(|error| error.within(&place))?;
            }
        }
        if entry.classical != mark {
            let error = Error::new("the mark for a classical signature is wrong");
            return Err(error.within(&place));
        }
        roots.check.push(&leaf_hash(&id))?;
        match (&rules, &first) {
            (Some(rules), _) => {
                let leaving = rules.leaving.as_ref().filter(|_| own.last() == Some(&index));
                roots.compare(&db, rules, leaving)
            }
            (None, None) => {
                first = Some(entry.statement);
                Ok(())
            }
            (None, Some(first)) => {
                let found = Rules::first(first, &entry.statement)?;
                // The key with ML-DSA-44 signed every checkpoint. A classical one
                // can have come or gone since.
                let key = &found.keys.checkpoint[..1];
                for note in known {
                    let (size, root) = checkpoint::verify(note, key)
                        .map_err(|error| error.within("a checkpoint that was given"))?;
                    if roots.known.insert(size, root).is_some_and(|other| other != root) {
                        return Err(fork(size));
                    }
                }
                roots.compare(&db, &found, None)?;
                rules = Some(found);
                Ok(())
            }
        }
    })?;
    let rules = rules.ok_or_else(|| Error::new("the log has no policy and keys"))?;
    roots.finish(&db)?;
    if store::own_numbers(&db)? != own {
        return Err(Error::new("the list of the statements of the service is wrong"));
    }
    store::check_cosigned(&db, &rules.keys.checkpoint[0])?;
    Ok(Verified {
        size: roots.check.size(),
        root: roots.check.root(),
        name: rules.policy.name().to_owned(),
        checkpoints: roots.checkpoints,
        classical,
        newest: None,
    })
}

/// Checks the form of one entry. Returns its identifier and its statement.
fn check_entry(index: u64, entry: &Entry) -> Result<(Hash, Statement), Error> {
    if entry.index != index {
        return Err(Error::new("it is missing"));
    }
    let statement = store::read_stored(&entry.statement)?;
    let (id, form) = policy::registered(&statement);
    if form != entry.statement {
        return Err(Error::new("the statement is not in its registered form"));
    }
    if id != entry.id {
        return Err(Error::new("the identifier is not that of the statement"));
    }
    Ok((id, statement))
}

/// The tree as it grows, compared with the checkpoints.
struct Roots<'a> {
    check: Check<'a>,
    checkpoints: u64,
    /// The checkpoints that somebody kept, and that are not reached yet.
    known: BTreeMap<u64, Hash>,
}

fn fork(size: u64) -> Error {
    let text = format!("FORK: the log signed another tree of {size} entries than this one");
    Error::of(ErrorKind::Fork, text)
}

impl Roots<'_> {
    fn compare(
        &mut self,
        db: &rusqlite::Connection,
        rules: &Rules,
        leaving: Option<&KeyLine>,
    ) -> Result<(), Error> {
        let keys = &rules.keys.checkpoint;
        let now = (self.check.size(), self.check.root());
        if let Some(note) = store::checkpoint_of(db, Some(now.0))? {
            let place = format!("checkpoint {}", now.0);
            let stated = checkpoint::verify_stored(&note, keys, leaving);
            let stated = stated.map_err(|error| error.within(&place))?;
            if stated != now {
                return Err(Error::new("the entries give another root").within(&place));
            }
            let witnesses = rules.policy.witness_keys();
            if !witnesses.is_empty() {
                let signed = SignedCheckpoint::read(&note)?.verify(&keys[..1], witnesses);
                signed.map_err(|_| {
                    Error::new("the signature of a witness does not verify").within(&place)
                })?;
            }
            self.checkpoints += 1;
        }
        match self.known.remove(&now.0) {
            Some(root) if root != now.1 => Err(fork(now.0)),
            _ => Ok(()),
        }
    }

    fn finish(&self, db: &rusqlite::Connection) -> Result<(), Error> {
        self.check.finish()?;
        let size = self.check.size();
        if store::checkpoint_of(db, Some(size))?.is_none() {
            return Err(Error::new(format!("the log has {size} entries and no checkpoint of it")));
        }
        let all: u64 = db.query_row("SELECT count(*) FROM checkpoint", [], |row| row.get(0))?;
        if all != self.checkpoints {
            return Err(Error::new("the log has checkpoints of sizes that it does not have"));
        }
        if let Some((known, _)) = self.known.last_key_value() {
            let text = format!(
                "the log has {size} entries, and a checkpoint that was given has {known}: \
                 entries are lost"
            );
            return Err(Error::of(ErrorKind::EntriesLost, text));
        }
        Ok(())
    }
}
