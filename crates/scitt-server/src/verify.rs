// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::collections::BTreeMap;
use std::path::Path;
use std::thread::ScopedJoinHandle;

use rusqlite::{Connection, Statement as Query};
use scitt::checkpoint::{KeyLine, SignedCheckpoint};
use scitt::statement::Statement;
use scitt::tree::{Hash, MAX_SIZE, leaf_hash};

use crate::clock::Ahead;
use crate::policy::{self, Rules};
use crate::store::Entry;
use crate::tiles::Check;
use crate::{Error, ErrorKind, checkpoint, files, service, store};

/// The most entries that are checked at once, and about the most bytes.
const PART_LEN: u64 = 8192;
const MAX_PART_BYTES: usize = 32 << 20;

/// A log in which every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub(crate) size: u64,
    pub(crate) root: Hash,
    pub(crate) name: String,
    pub(crate) checkpoints: u64,
    pub(crate) classical: BTreeMap<String, u64>,
    pub(crate) newest: Option<NewestCheckpoint>,
    /// The first entry that is ahead of the clock, and how many there are.
    pub(crate) ahead: Option<(u64, u64)>,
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

    /// The number of the first entry whose time is more than an hour ahead of the
    /// clock of this machine, and how many there are. The log is not damaged then:
    /// that clock is wrong, or the one of the log was.
    #[must_use]
    pub const fn ahead_of_clock(&self) -> Option<(u64, u64)> {
        self.ahead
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
    let database = directory.join(files::DATABASE);
    let mut db = store::open_to_read(&database)?;
    // One transaction, so that a service that runs changes nothing meanwhile.
    let db = db.transaction()?;
    let pages = store::open_to_read(&database)?;
    let interrupt = pages.get_interrupt_handle();
    std::thread::scope(|scope| {
        let pages = scope.spawn(move || check_pages(&pages));
        let verified = check_entries(&db, known);
        if verified.is_err() {
            interrupt.interrupt();
        }
        let pages = pages.join().unwrap_or_else(|_| Err(store::poisoned()));
        verified.and_then(|verified| pages.map(|()| verified))
    })
}

/// Lets SQLite look for damage in the whole file.
fn check_pages(db: &Connection) -> Result<(), Error> {
    let damage: String = db.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    if damage == "ok" {
        return Ok(());
    }
    Err(Error::new(format!("the database is damaged: {damage}")))
}

fn check_entries(db: &Connection, known: &[Vec<u8>]) -> Result<Verified, Error> {
    let mut parts = Parts::new(db)?;
    let mut roots = Roots { check: Check::new(db), checkpoints: 0, known: BTreeMap::new() };
    let mut start = |index| {
        let part = parts.next()?.filter(|part| part.is_own);
        part.ok_or_else(|| Error::new("the log has no policy and keys").within(index))
    };
    let (first, second) = (start("entry 0")?, start("entry 1")?);
    let [policy, keys] = [&first, &second].map(|part| &part.entries[0]);
    for entry in [policy, keys] {
        let index = roots.check.size();
        let checked = check_own(index, entry);
        let (id, _) = checked.map_err(|error| error.within(&format!("entry {index}")))?;
        roots.check.push(&leaf_hash(&id))?;
    }
    let mut rules = Rules::first(&policy.statement, &keys.statement)?;
    // The key with ML-DSA-44 signed every checkpoint. A classical one can have
    // come or gone since.
    let key = &rules.keys.checkpoint[..1];
    for note in known {
        let (size, root) = checkpoint::verify(note, key)
            .map_err(|error| error.within("a checkpoint that was given"))?;
        if roots.known.insert(size, root).is_some_and(|other| other != root) {
            return Err(fork(size));
        }
    }
    let signed = second.notes.first().map(|(size, note)| read_note(*size, note, &rules, None));
    roots.compare(signed.transpose()?)?;

    let mut classical = BTreeMap::new();
    let mut ahead = Ahead::of(service::now()?);
    for entry in [policy, keys] {
        ahead.add(entry.index, entry.time);
    }
    let mut next = parts.next()?;
    while let Some(part) = next {
        for entry in &part.entries {
            ahead.add(entry.index, entry.time);
        }
        if part.is_own {
            let entry = &part.entries[0];
            let index = roots.check.size();
            let place = format!("entry {index}");
            let mut take = || {
                let (id, statement) = check_own(index, entry)?;
                if !rules.policy.is_own(&statement) {
                    return Err(wrong_list());
                }
                rules.next(index, &statement, || Ok((index, roots.check.root())))?;
                Ok(id)
            };
            let id = take().map_err(|error| error.within(&place))?;
            roots.check.push(&leaf_hash(&id))?;
            let leaving = rules.leaving.as_ref();
            let signed = part.notes.first();
            let signed = signed.map(|(size, note)| read_note(*size, note, &rules, leaving));
            roots.compare(signed.transpose()?)?;
            next = parts.next()?;
            continue;
        }
        // The next part is read while this one is checked.
        let (checked, following) = std::thread::scope(|scope| {
            let share = part.entries.len().div_ceil(threads());
            let (rules, notes) = (&rules, part.notes.as_slice());
            let shares = part.entries.chunks(share).zip((part.first..).step_by(share));
            let workers: Vec<_> = shares
                .map(|(entries, first)| {
                    scope.spawn(move || check_share(first, entries, notes, rules))
                })
                .collect();
            let following = parts.next();
            let checked = workers.into_iter().map(ScopedJoinHandle::join);
            (checked.collect::<Result<Vec<_>, _>>().map_err(|_| store::poisoned()), following)
        });
        for entry in checked?.into_iter().flatten() {
            let Checked { id, classical_issuer, signed } = entry?;
            if let Some(issuer) = classical_issuer {
                *classical.entry(issuer).or_default() += 1;
            }
            roots.check.push(&leaf_hash(&id))?;
            roots.compare(signed.transpose()?)?;
        }
        next = following?;
    }
    roots.finish(db)?;
    store::check_cosigned(db, &rules)?;
    Ok(Verified {
        size: roots.check.size(),
        root: roots.check.root(),
        name: rules.policy.name().to_owned(),
        checkpoints: roots.checkpoints,
        classical,
        newest: None,
        ahead: ahead.found,
    })
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn wrong_list() -> Error {
    Error::new("the list of the statements of the service is wrong")
}

/// Entries that one policy decides about, or one statement of the service.
struct Part {
    first: u64,
    entries: Vec<Entry>,
    /// The checkpoints of the sizes that the log has after one of the entries.
    notes: Vec<(u64, Vec<u8>)>,
    is_own: bool,
}

/// Reads a log in parts.
struct Parts<'a> {
    entries: Query<'a>,
    notes: Query<'a>,
    /// The statements of the service that are still to come, the last one first.
    own: Vec<u64>,
    next: u64,
}

impl<'a> Parts<'a> {
    fn new(db: &'a Connection) -> Result<Self, Error> {
        let mut own = store::own_numbers(db)?;
        own.reverse();
        let entries = "SELECT number, id, time, statement, classical FROM entry
            WHERE number >= ?1 AND number < ?2 ORDER BY number";
        let notes =
            "SELECT size, note FROM checkpoint WHERE size > ?1 AND size <= ?2 ORDER BY size";
        Ok(Self { entries: db.prepare(entries)?, notes: db.prepare(notes)?, own, next: 0 })
    }

    fn next(&mut self) -> Result<Option<Part>, Error> {
        let first = self.next;
        let own = self.own.last().copied();
        let is_own = own == Some(first);
        let end = if is_own { first + 1 } else { own.unwrap_or(u64::MAX).min(first + PART_LEN) };
        let (mut entries, mut bytes) = (Vec::new(), 0);
        let mut rows = self.entries.query([first, end.min(MAX_SIZE)])?;
        while bytes < MAX_PART_BYTES
            && let Some(row) = rows.next()?
        {
            let entry = store::entry(row)?;
            bytes += entry.statement.len();
            entries.push(entry);
        }
        drop(rows);
        if entries.is_empty() {
            // The end, or an entry that is gone. The next one says which.
            let mut rows = self.entries.query([first, MAX_SIZE])?;
            let Some(row) = rows.next()? else {
                return if self.own.is_empty() { Ok(None) } else { Err(wrong_list()) };
            };
            entries.push(store::entry(row)?);
        }
        if is_own {
            self.own.pop();
        }
        self.next = first + entries.len() as u64;
        let notes =
            self.notes.query_map([first, self.next], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let notes = notes.collect::<Result<_, _>>()?;
        Ok(Some(Part { first, entries, notes, is_own }))
    }
}

/// An entry that the policy lets in, before it is compared with the tree.
struct Checked {
    id: Hash,
    /// The issuer, if it signed with a classical algorithm.
    classical_issuer: Option<String>,
    /// What the checkpoint says that was signed after this entry.
    signed: Option<Result<(u64, Hash), Error>>,
}

/// Checks entries that no statement of the service is among, from number `first`
/// on.
fn check_share(
    first: u64,
    entries: &[Entry],
    notes: &[(u64, Vec<u8>)],
    rules: &Rules,
) -> Vec<Result<Checked, Error>> {
    let check = |(index, entry): (u64, &Entry)| {
        let (id, statement) = check_entry(index, entry)?;
        if rules.policy.is_own(&statement) {
            return Err(wrong_list());
        }
        check_mark(entry, rules.policy.judge(&statement, entry.time)?)?;
        let note = notes.binary_search_by_key(&(index + 1), |(size, _)| *size);
        let signed = note.ok().map(|at| read_note(index + 1, &notes[at].1, rules, None));
        let classical_issuer = entry.classical.then(|| statement.issuer().to_owned());
        Ok(Checked { id, classical_issuer, signed })
    };
    let numbered = (first..).zip(entries);
    let place = |index| move |error: Error| error.within(&format!("entry {index}"));
    numbered.map(|(index, entry)| check((index, entry)).map_err(place(index))).collect()
}

/// Checks the signatures of the stored checkpoint of `size` entries, with those
/// of the witnesses.
fn read_note(
    size: u64,
    note: &[u8],
    rules: &Rules,
    leaving: Option<&KeyLine>,
) -> Result<(u64, Hash), Error> {
    let place = format!("checkpoint {size}");
    let keys = &rules.keys.checkpoint;
    let stated = checkpoint::verify_stored(note, keys, leaving);
    let stated = stated.map_err(|error| error.within(&place))?;
    if stated.0 != size {
        let text = "it is for another size than the one it is stored for";
        return Err(Error::new(text).within(&place));
    }
    let witnesses = rules.policy.witness_keys();
    if !witnesses.is_empty() {
        let signed = SignedCheckpoint::read(note)?.verify(&keys[..1], witnesses);
        signed
            .map_err(|_| Error::new("the signature of a witness does not verify").within(&place))?;
    }
    Ok(stated)
}

/// The same of a statement of the service itself.
fn check_own(index: u64, entry: &Entry) -> Result<(Hash, Statement), Error> {
    let (id, statement) = check_entry(index, entry)?;
    check_mark(entry, policy::is_classical(&statement, None))?;
    Ok((id, statement))
}

/// Whether the entry says rightly if its signature is a classical one.
fn check_mark(entry: &Entry, is_classical: bool) -> Result<(), Error> {
    if entry.classical == is_classical {
        return Ok(());
    }
    Err(Error::new("the mark for a classical signature is wrong"))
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
    /// Compares the tree as it is now with what a checkpoint says, if there is
    /// one of this size, and with one that somebody kept.
    fn compare(&mut self, signed: Option<(u64, Hash)>) -> Result<(), Error> {
        let size = self.check.size();
        let known = self.known.remove(&size);
        if signed.is_none() && known.is_none() {
            return Ok(());
        }
        let root = self.check.root();
        if let Some(signed) = signed {
            if signed != (size, root) {
                let error = Error::new("the entries give another root");
                return Err(error.within(&format!("checkpoint {size}")));
            }
            self.checkpoints += 1;
        }
        if known.is_some_and(|known| known != root) { Err(fork(size)) } else { Ok(()) }
    }

    fn finish(&self, db: &Connection) -> Result<(), Error> {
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
