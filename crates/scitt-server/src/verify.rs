// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::path::Path;

use scitt::statement::Statement;
use scitt::tree::{Frontier, Hash, leaf_hash};

use crate::policy::{self, Policy};
use crate::{Error, files, store};

/// A log in which every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    size: u64,
    root: Hash,
    name: String,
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
}

/// Checks the whole log in `directory` without a network and without a key
/// file: that the entries are complete and in order, that each identifier is
/// that of its statement, that the policy lets each statement in with a valid
/// signature, and that the tree has the stored size and root.
///
/// The service can run meanwhile. The check covers what was in the log at its
/// start.
///
/// The time of an entry is not in the tree, so a changed one is not found. Nor
/// does this show that the log is the one that others saw: whoever can write
/// the file can write another whole log.
///
/// # Errors
///
/// [`Error`] with the first entry that is wrong, or if the log cannot be read.
pub fn verify(directory: &Path) -> Result<Verified, Error> {
    let mut tree = Frontier::new();
    let mut first: Option<Vec<u8>> = None;
    let mut policy: Option<Policy> = None;
    let (size, root) = store::read_all(&directory.join(files::DATABASE), |entry| {
        let index = tree.size();
        let wrong = |text: &str| Error::new(text).within(&format!("entry {index}"));
        if entry.index != index {
            return Err(wrong("it is missing"));
        }
        let statement = Statement::read(&entry.statement).map_err(|e| wrong(&e.to_string()))?;
        let (id, form) = policy::registered(&statement);
        if form != entry.statement {
            return Err(wrong("the statement is not in its registered form"));
        }
        if id != entry.id {
            return Err(wrong("the identifier is not that of the statement"));
        }
        match (&policy, &first) {
            (Some(policy), _) => policy.check(&statement).map_err(|e| wrong(&e.to_string()))?,
            (None, None) => first = Some(entry.statement),
            (None, Some(first)) => policy = Some(policy::read_first(first, &entry.statement)?.0),
        }
        tree.push(&leaf_hash(&id))?;
        Ok(())
    })?;
    let policy = policy.ok_or_else(|| Error::new("the log has no policy and keys"))?;
    if tree.size() != size {
        return Err(Error::new(format!("the log has {} entries and states {size}", tree.size())));
    }
    if tree.root() != root {
        return Err(Error::new("the entries do not give the root that the log states"));
    }
    Ok(Verified { size, root, name: policy.name().to_owned() })
}
