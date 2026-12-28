// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The decisions of a log, made again from what is public. The entries come in
//! parts of any length, in order.

use std::collections::BTreeMap;
use std::iter::Peekable;

use scitt::checkpoint::{Cosignature, KeyLine, SignedCheckpoint};
use scitt::statement::Statement;
use scitt::tree::{Frontier, Hash, leaf_hash};

use super::Signed;
use super::copy::digest_of;
use crate::anchor::Anchor;
use crate::checkpoint;
use crate::policy::{self, Rules};
use crate::store::{self, Entry};
use crate::{Error, ErrorKind};

/// An entry as everybody can read it.
#[derive(Debug)]
pub(crate) struct Public {
    pub(crate) time: u64,
    pub(crate) statement: Vec<u8>,
}

/// An entry that the rules before it let in.
#[derive(Debug)]
pub(crate) struct Checked {
    pub(crate) entry: Entry,
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) digest: Option<Vec<u8>>,
    /// The service itself made it.
    pub(crate) is_own: bool,
}

/// Roots that somebody kept, each with its size, in the order of the sizes.
type Roots = Box<dyn Iterator<Item = Result<(u64, Hash), Error>>>;

/// What others know of the log. The entries have to give these roots.
#[derive(Default)]
pub(crate) struct Known {
    all: Vec<Peekable<Roots>>,
    /// The largest size among those that are done.
    newest: u64,
}

impl Known {
    /// The checkpoints that a user gave.
    pub(crate) fn given(roots: BTreeMap<u64, Hash>) -> Self {
        let mut known = Self::default();
        known.add(roots.into_iter().map(Ok));
        known
    }

    pub(crate) fn add(
        &mut self,
        roots: impl Iterator<Item = Result<(u64, Hash), Error>> + 'static,
    ) {
        let roots: Roots = Box::new(roots);
        self.all.push(roots.peekable());
    }

    /// The lines of an anchor file. Returns the last one.
    pub(crate) fn add_anchor(&mut self, anchor: &Anchor) -> Result<Option<(u64, Hash)>, Error> {
        // A log writes its sizes in order. What a witness showed comes between
        // them at any size, and is not much.
        let (mut newest, mut last) = (0, None);
        let mut others = BTreeMap::new();
        for line in anchor.roots()? {
            let (size, root) = line?;
            if size > newest {
                newest = size;
            } else if others.insert(size, root).is_some_and(|other| other != root) {
                return Err(fork(size));
            }
            last = Some((size, root));
        }
        self.add(others.into_iter().map(Ok));
        let mut newest = 0;
        self.add(anchor.roots()?.filter(move |line| match line {
            Ok((size, _)) if *size <= newest => false,
            Ok((size, _)) => {
                newest = *size;
                true
            }
            Err(_) => true,
        }));
        Ok(last)
    }

    /// Compares the roots of all sizes up to `size`. `root_of` gives that of
    /// the log.
    pub(crate) fn compare(
        &mut self,
        size: u64,
        mut root_of: impl FnMut(u64) -> Result<Hash, Error>,
    ) -> Result<(), Error> {
        for roots in &mut self.all {
            while let Some(next) =
                roots.next_if(|next| next.as_ref().is_ok_and(|(known, _)| *known <= size))
            {
                let (known, root) = next?;
                self.newest = self.newest.max(known);
                if root_of(known)? != root {
                    return Err(fork(known));
                }
            }
            if let Some(Err(error)) = roots.next_if(Result::is_err) {
                return Err(error);
            }
        }
        Ok(())
    }

    /// The largest size that somebody knows.
    pub(crate) fn largest(mut self) -> Result<u64, Error> {
        for roots in self.all {
            for next in roots {
                self.newest = self.newest.max(next?.0);
            }
        }
        Ok(self.newest)
    }
}

/// A log up to an entry, as far as the next ones depend on it.
pub(crate) struct Replay {
    /// Entries 0 and 1 make the first ones.
    rules: Option<Rules>,
    tree: Frontier,
    last_time: u64,
    /// The service itself made the last entry.
    last_is_own: bool,
    known: Known,
}

impl Replay {
    /// Before the first entry.
    pub(crate) fn new() -> Self {
        Self {
            rules: None,
            tree: Frontier::new(),
            last_time: 0,
            last_is_own: false,
            known: Known::default(),
        }
    }

    /// After entries that were checked before.
    pub(crate) fn after(rules: Rules, tree: Frontier, last_time: u64, last_is_own: bool) -> Self {
        Self { rules: Some(rules), tree, last_time, last_is_own, known: Known::default() }
    }

    /// Compares the tree with these roots as it grows. Those of the sizes up to
    /// the one that it has now were compared before.
    pub(crate) fn with(mut self, known: Known) -> Self {
        self.known = known;
        self
    }

    pub(crate) fn into_known(self) -> Known {
        self.known
    }

    pub(crate) const fn size(&self) -> u64 {
        self.tree.size()
    }

    pub(crate) fn root(&self) -> Hash {
        self.tree.root()
    }

    pub(crate) const fn rules(&self) -> Option<&Rules> {
        self.rules.as_ref()
    }

    /// Checks the next entries. The error names the first that is wrong.
    pub(crate) fn take(&mut self, entries: &[Public]) -> Result<Vec<Checked>, Error> {
        let first = self.size();
        let read = |(at, entry): (usize, &Public)| read(first + at as u64, entry);
        let read = parallel(entries, read)?;
        let place = |at: usize| format!("entry {}", first + at as u64);
        // What comes after a wrong entry is of no interest, but an earlier one
        // can be wrong for another reason.
        let good = read.iter().position(Result::is_err).unwrap_or(read.len());
        let mut wrong = None;
        let mut statements = Vec::with_capacity(good);
        for (at, found) in read.into_iter().enumerate().take(good + 1) {
            match found {
                Ok(found) => statements.push(found),
                Err(error) => wrong = Some(error.within(&place(at))),
            }
        }

        let mut at = 0;
        if first == 0
            && let [one, two, ..] = statements.as_slice()
        {
            self.rules = Some(Rules::first(&one.entry.statement, &two.entry.statement)?);
            for found in [one, two] {
                self.go_on(&found.entry).map_err(|error| error.within(&place(at)))?;
                at += 1;
            }
        }
        let mut own = Vec::new();
        while at < good {
            let Some(rules) = &mut self.rules else {
                return Err(wrong.unwrap_or_else(|| Error::new("the log has no policy and keys")));
            };
            let rest = &statements[at..];
            let next_own = rest.iter().position(|found| rules.policy.is_own(&found.statement));
            let run = &rest[..next_own.unwrap_or(rest.len())];
            // The time of the entry counts: its certificates can have expired since.
            let judge =
                |(_, found): (usize, &Read)| rules.policy.judge(&found.statement, found.entry.time);
            for judged in parallel(run, judge)? {
                let entry = &mut statements[at].entry;
                let after = &mut (&mut self.tree, &mut self.last_time, &mut self.known);
                let judged = judged.and_then(|classical| {
                    entry.classical = classical;
                    go_on(after, entry)
                });
                judged.map_err(|error| error.within(&place(at)))?;
                at += 1;
            }
            if next_own.is_some() {
                let found = &statements[at];
                let state = || Ok((self.tree.size(), self.tree.root()));
                rules
                    .next(self.tree.size(), &found.statement, state)
                    .map_err(|error| error.within(&place(at)))?;
                self.go_on(&found.entry).map_err(|error| error.within(&place(at)))?;
                own.push(at);
                at += 1;
            }
        }
        if let Some(error) = wrong {
            return Err(error);
        }
        let checked = statements.into_iter().enumerate();
        let checked = checked.map(|(at, found)| Checked {
            issuer: found.statement.issuer().to_owned(),
            subject: found.statement.subject().to_owned(),
            digest: digest_of(&found.statement).map(<[u8]>::to_vec),
            is_own: first + (at as u64) < 2 || own.binary_search(&at).is_ok(),
            entry: found.entry,
        });
        let checked: Vec<Checked> = checked.collect();
        if let Some(last) = checked.last() {
            self.last_is_own = last.is_own;
        }
        Ok(checked)
    }

    /// Checks all signatures on the checkpoint of the entries so far as a start of
    /// the service does (SRV-308): the log signed it with each of its keys, and a
    /// line of a witness of the policy is good.
    pub(crate) fn check_note(&self, signed: &Signed) -> Result<CheckedNote, Error> {
        let rules = self.rules.as_ref();
        let rules = rules.ok_or_else(|| Error::new("the log has no policy and keys"))?;
        let keys = &rules.keys.checkpoint;
        let leaving = rules.leaving.as_ref().filter(|_| self.last_is_own);
        let place = format!("the checkpoint of {} entries", signed.size);
        checkpoint::verify_stored(&signed.note, keys, leaving)
            .map_err(|error| error.within(&place))?;
        let log = keys.get(..1).unwrap_or_default();
        let verified = SignedCheckpoint::read(&signed.note)
            .and_then(|note| note.verify(log, rules.policy.witness_keys()))
            .map_err(|error| Error::from(error).within(&place))?;
        let policy = rules.policy.witnesses();
        let is_needed = !policy.is_enough(|_| false);
        Ok(CheckedNote {
            has_quorum: is_needed.then(|| policy.witnessed(&verified).is_some()),
            cosignatures: verified.cosignatures().to_vec(),
        })
    }

    /// Whether another note of the same checkpoint can take the place of `old`: it
    /// is good, and no signature is lost.
    pub(crate) fn is_better(&self, new: &Signed, old: &Signed) -> bool {
        self.check_note(new).is_ok_and(|new| {
            self.check_note(old).is_ok_and(|old| {
                let has = |key: &KeyLine| new.cosignatures.iter().any(|one| one.witness == *key);
                old.cosignatures.iter().all(|one| has(&one.witness))
            })
        })
    }

    fn go_on(&mut self, entry: &Entry) -> Result<(), Error> {
        go_on(&mut (&mut self.tree, &mut self.last_time, &mut self.known), entry)
    }

    /// Whether these are all entries of the tree that a checkpoint signs.
    pub(crate) fn is_at(&self, size: u64, root: &Hash, time: u64) -> Result<(), Error> {
        if (self.size(), &self.root()) != (size, root) {
            return Err(Error::new(format!(
                "the entries do not give the root of the checkpoint of {size} entries"
            )));
        }
        if self.last_time > time {
            let text = "it is said to be from a time after that of the checkpoint";
            return Err(Error::new(text).within(&format!("entry {}", size.saturating_sub(1))));
        }
        Ok(())
    }
}

/// Adds an entry to the tree. The parts are apart from the rules, which are in
/// use meanwhile.
fn go_on(
    (tree, last_time, known): &mut (&mut Frontier, &mut u64, &mut Known),
    entry: &Entry,
) -> Result<(), Error> {
    if entry.time < **last_time {
        return Err(Error::new("it is said to be from a time before that of the entry before it"));
    }
    **last_time = entry.time;
    tree.push(&leaf_hash(&entry.id))?;
    known.compare(tree.size(), |_| Ok(tree.root()))
}

/// The signatures of witnesses of the policy on a checkpoint.
pub(crate) struct CheckedNote {
    pub(crate) cosignatures: Vec<Cosignature>,
    /// Whether they are enough, `None` if the policy asks for none.
    pub(crate) has_quorum: Option<bool>,
}

struct Read {
    entry: Entry,
    statement: Statement,
}

fn read(index: u64, entry: &Public) -> Result<Read, Error> {
    let statement = store::read_stored(&entry.statement)?;
    let (id, form) = policy::registered(&statement);
    if form != entry.statement {
        return Err(Error::new("the statement is not in its registered form"));
    }
    // For an entry of an issuer the policy says more: see `Policy::judge`.
    let classical = policy::is_classical(&statement, None);
    Ok(Read { entry: Entry { index, id, time: entry.time, statement: form, classical }, statement })
}

/// Fewer items than this are not worth a thread.
const MIN_SHARE: usize = 8;

/// `work` for each item with its place, on all processors. The results have the
/// order of the items.
fn parallel<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn((usize, &T)) -> R + Sync,
) -> Result<Vec<R>, Error> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let share = items.len().div_ceil(threads).max(MIN_SHARE);
    if items.len() <= share {
        return Ok(items.iter().enumerate().map(work).collect());
    }
    let work = &work;
    std::thread::scope(|scope| {
        let shares = items.chunks(share).zip((0..).step_by(share));
        let workers: Vec<_> = shares
            .map(|(items, first)| {
                scope.spawn(move || (first..).zip(items).map(work).collect::<Vec<R>>())
            })
            .collect();
        let mut all = Vec::with_capacity(items.len());
        for worker in workers {
            all.extend(worker.join().map_err(|_| Error::new("a check ended without a result"))?);
        }
        Ok(all)
    })
}

/// Two trees of one size that the log signed.
pub(crate) fn fork(size: u64) -> Error {
    let text = format!("FORK: the log signed two different trees of {size} entries");
    Error::of(ErrorKind::Fork, text)
}
