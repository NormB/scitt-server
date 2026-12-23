// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
use std::path::Path;

use scitt::checkpoint::KeyLine;

use super::copy::{self, Copy};
use super::replay::{Checked, fork};
use super::search::{Found, claims_after};
use super::source::{Source, Split};
use super::{PublicLog, Signed, find_fork, part, replay_to};
use crate::{Error, ErrorKind};

/// About how much is written in one transaction. A run that is killed asks for
/// that much again.
const MAX_ENTRIES: usize = 8192;
const MAX_BYTES: usize = 32 << 20;

/// The new entries that [`follow`] reports.
#[derive(Debug, Clone, Default)]
pub struct Watch {
    issuers: Vec<String>,
    subjects: Vec<String>,
}

impl Watch {
    /// Reports what is logged in the name of this issuer.
    #[must_use]
    pub fn issuer(mut self, name: &str) -> Self {
        self.issuers.push(name.to_owned());
        self
    }

    /// Reports entries about this subject. With `*` at its end it stands for
    /// all subjects that begin so.
    #[must_use]
    pub fn subject(mut self, subject: &str) -> Self {
        self.subjects.push(subject.to_owned());
        self
    }

    const fn is_empty(&self) -> bool {
        self.issuers.is_empty() && self.subjects.is_empty()
    }

    fn fits(&self, found: &Found) -> bool {
        let is_about = |subject: &String| match subject.strip_suffix('*') {
            Some(start) => found.subject.starts_with(start),
            None => found.subject == *subject,
        };
        self.issuers.contains(&found.issuer) || self.subjects.iter().any(is_about)
    }
}

/// A copy that has all entries of the newest checkpoint of its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    before: u64,
    size: u64,
    reported: u64,
    key_is_given: bool,
}

impl Followed {
    /// The size of the copy before.
    #[must_use]
    pub const fn before(&self) -> u64 {
        self.before
    }

    /// The size of the copy now.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Whether somebody gave the checkpoint key of the log, in this run or in one
    /// before. If not, it is what the log itself says.
    #[must_use]
    pub const fn key_is_given(&self) -> bool {
        self.key_is_given
    }

    /// The number of entries that were reported.
    #[must_use]
    pub const fn reported(&self) -> u64 {
        self.reported
    }
}

/// Brings the copy in `directory` to the newest checkpoint of a log, or makes
/// one. Every decision of the operator is made again on the way, as
/// [`verify_public`](super::verify_public) does.
///
/// `report` gets the new entries that `watch` names, in their order, after
/// all of them are checked and stored. If the process is killed before it has
/// had them, the next run gives them to it again.
///
/// A run that was killed goes on where it was. Other processes can read the copy
/// meanwhile.
///
/// # Errors
///
/// [`ErrorKind::Fork`] if the log signed another tree than the one of the copy.
/// Both checkpoints stay in the copy, and no later run goes on.
/// [`ErrorKind::EntriesLost`] if the log shows an older state than the copy has.
/// [`Error`] if an entry is wrong, or if the log cannot be read. In all cases
/// the copy stays at the last checkpoint that it reached.
pub fn follow(
    log: &PublicLog,
    directory: &Path,
    watch: &Watch,
    mut report: impl FnMut(&Found) -> std::io::Result<()>,
) -> Result<Followed, Error> {
    let source = log.open()?;
    let mut copy = Copy::open(directory)?;
    let key = if let Some(key) = copy.key()? {
        if log.key.as_ref().is_some_and(|given| *given != key) {
            return Err(Error::new("the directory has the copy of a log with another key"));
        }
        key
    } else {
        let key = log.key(&source)?;
        copy.set_key(&key)?;
        key
    };
    if copy.has_fork()? {
        return Err(Error::of(ErrorKind::Fork, copy::FORKED));
    }
    let key_is_given = copy.key_is_given(log.has_key())?;
    let newest = Signed::read(source.checkpoint()?, &key)?;
    let ours = copy.newest(&key)?;
    let before = ours.as_ref().map_or(0, |ours| ours.size);
    if let Some(ours) = &ours {
        compare(&source, &copy, ours, &newest)?;
    }
    if newest.size > before {
        extend(&source, &mut copy, before, &newest, &key)?;
    } else if let Some(ours) = ours.filter(|ours| ours.note != newest.note)
        && copy.held()? == newest.size
        && copy.replay()?.is_better(&newest, &ours)
    {
        copy.replace(&newest)?;
    }

    let reported = copy.reported()?;
    let mut count = 0;
    if !watch.is_empty() && reported < newest.size {
        claims_after(copy.db(), reported, newest.size, |found| {
            if watch.fits(found) {
                count += 1;
                report(found).map_err(|error| Error::new(format!("the output: {error}")))?;
            }
            Ok(())
        })?;
    }
    copy.set_reported(newest.size)?;
    Ok(Followed { before, size: newest.size, reported: count, key_is_given })
}

/// Says whether the log that shows `newest` is still the one of the copy.
fn compare(source: &Source, copy: &Copy, ours: &Signed, newest: &Signed) -> Result<(), Error> {
    let keep = |size, split: Option<&Split>| {
        copy.keep_fork(ours, newest, split)?;
        let text = "The copy keeps both checkpoints: show them to those who rely on the log";
        Err(Error::of(ErrorKind::Fork, format!("{}. {text}", fork(size))))
    };
    if newest.size <= ours.size {
        if copy.tree(newest.size).root()? != newest.root {
            return keep(newest.size, None);
        }
        if newest.size < ours.size {
            return Err(Error::of(
                ErrorKind::EntriesLost,
                format!(
                    "the log shows a checkpoint of {} entries, and the copy has {}. Either the \
                     log lost entries, or something on the way answers with an older state",
                    newest.size, ours.size
                ),
            ));
        }
        return Ok(());
    }
    // Before anything is read that a fork could have changed.
    match find_fork(source, (ours.size, ours.root), newest)? {
        Some(split) => keep(ours.size, Some(&split)),
        None => Ok(()),
    }
}

/// Adds the entries up to `newest` to a copy with a checkpoint of `before`
/// entries.
fn extend(
    source: &Source,
    copy: &mut Copy,
    before: u64,
    newest: &Signed,
    key: &KeyLine,
) -> Result<(), Error> {
    let held = copy.held()?;
    if held > before {
        // From a run that did not end. It was under another checkpoint, or
        // under none.
        let is_good = held <= newest.size
            && find_fork(source, (held, copy.tree(held).root()?), newest)?.is_none();
        if !is_good {
            copy.cut(before)?;
        }
    }
    let mut replay = copy.replay()?;
    let (mut waiting, mut bytes): (Vec<Checked>, usize) = (Vec::new(), 0);
    replay_to(source, &mut replay, newest, key, None, |entries| {
        bytes += entries.iter().map(|entry| entry.entry.statement.len()).sum::<usize>();
        waiting.extend(entries);
        if waiting.len() >= part(MAX_ENTRIES) || bytes >= MAX_BYTES {
            copy.add(&waiting)?;
            waiting.clear();
            bytes = 0;
        }
        Ok(())
    })?;
    copy.add(&waiting)?;
    copy.finish(newest)
}
