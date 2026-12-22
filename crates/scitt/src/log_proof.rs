// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! One file that shows that an entry is in a log and that witnesses saw the
//! log: [tlog-proof](https://c2sp.org/tlog-proof).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::checkpoint::{SignedCheckpoint, note, read_hash, read_number, read_text};
use crate::policy::{Policy, WitnessedCheckpoint};
use crate::receipt::InclusionProof;
use crate::{Category, Error};

const FIRST_LINE: &str = "c2sp.org/tlog-proof@v1";

/// An inclusion proof with a signed checkpoint, **not** checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogProof {
    extra: Option<Vec<u8>>,
    proof: InclusionProof,
    checkpoint: SignedCheckpoint,
}

/// What a [`LogProof`] shows once it is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProvenEntry {
    /// The checkpoint that has the entry.
    pub checkpoint: WitnessedCheckpoint,
    /// The index of the entry. `None` if the path would also hold for another
    /// index, which happens only when the log has equal subtrees.
    pub leaf_index: Option<u64>,
}

impl LogProof {
    /// A proof file from its parts. `proof` is for the tree of `checkpoint`.
    ///
    /// # Errors
    ///
    /// [`Category::Proof`] if the proof is for a tree of another size, or if
    /// its path has not the length for its position.
    pub fn new(proof: InclusionProof, checkpoint: SignedCheckpoint) -> Result<Self, Error> {
        if proof.tree_size != checkpoint.checkpoint().size() {
            let rule = "the proof is for another tree than the checkpoint";
            return Err(Error::new(Category::Proof, rule));
        }
        // The length of a path does not depend on the entry.
        proof.root(&[])?;
        Ok(Self { extra: None, proof, checkpoint })
    }

    /// Adds data for the application that checks the proof. **Nobody signs
    /// it.**
    #[must_use]
    pub fn with_extra(mut self, extra: Vec<u8>) -> Self {
        self.extra = Some(extra);
        self
    }

    /// Reads a proof file. Nothing is checked but its form.
    ///
    /// # Errors
    ///
    /// [`Category::Note`] or [`Category::Limit`], and [`Category::Proof`] if
    /// the path has not the length for its position.
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        let text = read_text(text)?;
        let (head, checkpoint) =
            text.split_once("\n\n").ok_or(note("the proof has no checkpoint"))?;
        let mut lines = head.split('\n').peekable();
        if lines.next() != Some(FIRST_LINE) {
            return Err(note("the first line is not that of a proof"));
        }
        let extra = lines.next_if(|line| line.starts_with("extra "));
        let extra = extra.map(|line| STANDARD.decode(&line["extra ".len()..])).transpose();
        let extra = extra.map_err(|_| note("the extra data is not in base64"))?;
        let index = lines.next().and_then(|line| read_number(line.strip_prefix("index ")?));
        let leaf_index = index.ok_or(note("the proof has no index"))?;
        let path = lines.map(read_hash).collect::<Option<Vec<_>>>();
        let path = path.ok_or(note("a line of the path is not a hash in base64"))?;
        let checkpoint = SignedCheckpoint::read(checkpoint.as_bytes())?;
        let proof = InclusionProof::new(leaf_index, checkpoint.checkpoint().size(), path);
        Ok(Self { extra, ..Self::new(proof, checkpoint)? })
    }

    /// The checkpoint. It is not checked.
    #[must_use]
    pub const fn checkpoint(&self) -> &SignedCheckpoint {
        &self.checkpoint
    }

    /// The data that the file has for its application. **Nobody signed it.**
    #[must_use]
    pub fn unverified_extra(&self) -> Option<&[u8]> {
        self.extra.as_deref()
    }

    /// Checks that `entry` is in a tree that a log and enough witnesses of
    /// `policy` signed.
    ///
    /// # Errors
    ///
    /// Those of [`Policy::verify`]; [`Category::Quorum`] if the witnesses are
    /// not enough; [`Category::Proof`] if the path does not lead from the
    /// entry to the root.
    pub fn verify(&self, entry: &[u8], policy: &Policy) -> Result<ProvenEntry, Error> {
        let verified = policy.verify(&self.checkpoint)?;
        let checkpoint = policy
            .witnessed(&verified)
            .ok_or(Error::new(Category::Quorum, "too few witnesses signed the checkpoint"))?;
        let (root, one_index) = self.proof.root(entry)?;
        if root != *verified.checkpoint().root() {
            return Err(Error::new(Category::Proof, "the path does not lead to the root"));
        }
        Ok(ProvenEntry { checkpoint, leaf_index: one_index.then_some(self.proof.leaf_index) })
    }
}

/// The text of the file.
impl fmt::Display for LogProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{FIRST_LINE}")?;
        if let Some(extra) = &self.extra {
            writeln!(f, "extra {}", STANDARD.encode(extra))?;
        }
        writeln!(f, "index {}", self.proof.leaf_index)?;
        self.proof.path.iter().try_for_each(|hash| writeln!(f, "{}", STANDARD.encode(hash)))?;
        write!(f, "\n{}", self.checkpoint)
    }
}
