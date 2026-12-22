// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The SHA-256 Merkle tree of
//! [RFC 9162 section 2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1).
//!
//! A tree is built over entries, which are byte strings. Every function here
//! takes **leaf hashes**, the result of [`leaf_hash`], never the entries. An
//! entry can have any length; which bytes it consists of is the log's rule.
//!
//! # What a proof does not show
//!
//! A path that leads to the right root shows that the leaf is under that
//! root. It does not show the index or the tree size: the same path can lead
//! to the same root for another size, and for another index with it
//! ([erratum 9316 of RFC 9942](https://www.rfc-editor.org/errata/eid9316)).
//! Both are known only when the size comes from the same signed source as the
//! root.

use std::error::Error;
use std::fmt;

use crate::crypto::sha256;

/// A SHA-256 value: a leaf hash, a node hash or a tree root.
pub type Hash = [u8; 32];

/// The root of a tree without entries: the SHA-256 of nothing.
pub const EMPTY_ROOT: Hash = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// The most entries a tree can have: 2^63 - 1. An inclusion path has then at
/// most 63 hashes.
pub const MAX_SIZE: u64 = i64::MAX as u64;

/// Why a proof cannot be made or does not hold, or why the state of a tree is
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TreeError {
    /// The leaf index is not below the tree size.
    IndexOutOfRange,
    /// A tree size is over [`MAX_SIZE`].
    SizeTooLarge,
    /// The older tree of a consistency proof is larger than the newer one.
    SizesOutOfOrder,
    /// The path ends below the root.
    PathTooShort,
    /// The path goes on past the root.
    PathTooLong,
    /// The path leads to another root than the one given. For a consistency
    /// proof this is the root of the newer tree.
    RootMismatch,
    /// The path of a consistency proof leads to another root of the older
    /// tree than the one given.
    OlderRootMismatch,
    /// The number of hashes is not the one that belongs to the size.
    WrongHashCount,
    /// A hash that the proof needs is not there.
    MissingHash,
    /// An entry is too long for a [`tile`](crate::tile).
    EntryTooLong,
}

impl TreeError {
    /// What is wrong, in words.
    pub(crate) const fn rule(self) -> &'static str {
        match self {
            Self::IndexOutOfRange => "the leaf index is not below the tree size",
            Self::SizeTooLarge => "a tree has at most 2^63 - 1 entries",
            Self::SizesOutOfOrder => "the older tree is larger than the newer one",
            Self::PathTooShort => "the proof path ends below the root",
            Self::PathTooLong => "the proof path goes on past the root",
            Self::RootMismatch => "the proof leads to another root",
            Self::OlderRootMismatch => "the proof leads to another root of the older tree",
            Self::WrongHashCount => "the number of hashes does not fit the tree size",
            Self::MissingHash => "a hash that the proof needs is missing",
            Self::EntryTooLong => "an entry of a tile has at most 65,535 bytes",
        }
    }
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.rule())
    }
}

impl Error for TreeError {}

/// The hash of a leaf: `SHA-256(0x00 || entry)`.
#[must_use]
pub fn leaf_hash(entry: &[u8]) -> Hash {
    sha256(&[&[0x00], entry])
}

/// The hash of an inner node: `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[0x01], left, right])
}

/// The state needed to add entries to a tree: its size and the roots of its
/// complete subtrees, one for each 1 bit of the size.
///
/// ```
/// use scitt::tree::{Frontier, leaf_hash};
///
/// let mut tree = Frontier::new();
/// tree.push(&leaf_hash(b"first"))?;
/// tree.push(&leaf_hash(b"second"))?;
///
/// // Saved, loaded and continued.
/// let mut loaded = Frontier::from_parts(tree.size(), tree.subtree_roots().to_vec())?;
/// assert_eq!(loaded.root(), tree.root());
/// loaded.push(&leaf_hash(b"third"))?;
/// # Ok::<(), scitt::tree::TreeError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Frontier {
    size: u64,
    /// The largest subtree first.
    roots: Vec<Hash>,
}

impl Frontier {
    /// A tree without entries.
    #[must_use]
    pub const fn new() -> Self {
        Self { size: 0, roots: Vec::new() }
    }

    /// The state that [`size`](Self::size) and
    /// [`subtree_roots`](Self::subtree_roots) returned earlier.
    ///
    /// Nothing here can tell whether the hashes are the right ones: compare
    /// [`root`](Self::root) with a root that was signed.
    ///
    /// # Errors
    ///
    /// [`TreeError::SizeTooLarge`], and [`TreeError::WrongHashCount`] if there
    /// is not one hash for each 1 bit of `size`.
    pub fn from_parts(size: u64, subtree_roots: Vec<Hash>) -> Result<Self, TreeError> {
        if size > MAX_SIZE {
            return Err(TreeError::SizeTooLarge);
        }
        if subtree_roots.len() != size.count_ones() as usize {
            return Err(TreeError::WrongHashCount);
        }
        Ok(Self { size, roots: subtree_roots })
    }

    /// The number of entries.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The roots of the complete subtrees, the largest subtree first.
    #[must_use]
    pub fn subtree_roots(&self) -> &[Hash] {
        &self.roots
    }

    /// Adds an entry by its leaf hash.
    ///
    /// # Errors
    ///
    /// [`TreeError::SizeTooLarge`] if the tree has [`MAX_SIZE`] entries.
    pub fn push(&mut self, leaf_hash: &Hash) -> Result<(), TreeError> {
        if self.size >= MAX_SIZE {
            return Err(TreeError::SizeTooLarge);
        }
        let mut hash = *leaf_hash;
        // The new leaf completes a subtree for each 1 bit at the end of the
        // size.
        for _ in 0..self.size.trailing_ones() {
            if let Some(left) = self.roots.pop() {
                hash = node_hash(&left, &hash);
            }
        }
        self.roots.push(hash);
        self.size += 1;
        Ok(())
    }

    /// The root of the tree.
    #[must_use]
    pub fn root(&self) -> Hash {
        let smallest_first = self.roots.iter().rev().copied();
        smallest_first.reduce(|right, left| node_hash(&left, &right)).unwrap_or(EMPTY_ROOT)
    }
}

/// A complete subtree: the 2^`level` leaves from leaf `index` * 2^`level` on.
/// At level 0 it is a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Subtree {
    /// The height of the subtree, at most 62.
    pub level: u32,
    /// The number of complete subtrees of this level to the left of it.
    pub index: u64,
}

/// Hashes of complete subtrees computed from all leaf hashes of a tree, for
/// [`root`], [`inclusion_proof`] and [`consistency_proof`].
///
/// Every hash is computed again when it is asked for. A log with many entries
/// stores the hashes of its subtrees and looks them up instead.
///
/// The function it returns fails with [`TreeError::MissingHash`] for a
/// subtree that is not within the leaves.
pub fn from_leaves(leaf_hashes: &[Hash]) -> impl Fn(Subtree) -> Result<Hash, TreeError> {
    |subtree| {
        let width = 1_usize.checked_shl(subtree.level).ok_or(TreeError::MissingHash)?;
        let index = usize::try_from(subtree.index).map_err(|_| TreeError::MissingHash)?;
        let start = index.checked_mul(width).ok_or(TreeError::MissingHash)?;
        let end = start.checked_add(width).ok_or(TreeError::MissingHash)?;
        let mut state = Frontier::new();
        for leaf in leaf_hashes.get(start..end).ok_or(TreeError::MissingHash)? {
            state.push(leaf)?;
        }
        Ok(state.root())
    }
}

/// The root over the `width` leaves from leaf `start` on. `width` is not 0,
/// and `start` is a multiple of a power of two that is at least `width`.
fn range_root<E>(
    start: u64,
    width: u64,
    hash_of: &mut impl FnMut(Subtree) -> Result<Hash, E>,
) -> Result<Hash, E> {
    // The range is one complete subtree for each 1 bit of its width, the
    // largest first. This goes through them from the last to the first.
    let mut left = width;
    let mut take = || {
        let level = left.trailing_zeros();
        let index = (start + left - 1) >> level;
        left &= left - 1;
        (hash_of(Subtree { level, index }), left != 0)
    };
    let (hash, mut more) = take();
    let mut root = hash?;
    while more {
        let hash;
        (hash, more) = take();
        root = node_hash(&hash?, &root);
    }
    Ok(root)
}

/// The number of leaves in the left subtree of a tree with `size` leaves: the
/// largest power of two below `size`, which is at least 2.
const fn left_size(size: u64) -> u64 {
    1 << (size - 1).ilog2()
}

/// The root of a tree with `tree_size` entries, `MTH` in RFC 9162.
///
/// `hash_of` returns the hash of a complete subtree. It is asked for the
/// subtrees that are needed and for no others.
///
/// ```
/// use scitt::tree::{self, TreeError};
///
/// let leaves = [b"first", b"other", b"third"].map(|entry| tree::leaf_hash(entry));
/// let root = tree::root(3, tree::from_leaves(&leaves))?;
/// # Ok::<(), TreeError>(())
/// ```
///
/// # Errors
///
/// [`TreeError::SizeTooLarge`], and any error of `hash_of`.
pub fn root<E: From<TreeError>>(
    tree_size: u64,
    mut hash_of: impl FnMut(Subtree) -> Result<Hash, E>,
) -> Result<Hash, E> {
    if tree_size > MAX_SIZE {
        return Err(TreeError::SizeTooLarge.into());
    }
    if tree_size == 0 {
        return Ok(EMPTY_ROOT);
    }
    range_root(0, tree_size, &mut hash_of)
}

/// The inclusion proof of the leaf at `leaf_index`, `PATH` in RFC 9162: the
/// hashes from the leaf's neighbour up to the child of the root. It is empty
/// for a tree with one leaf.
///
/// `hash_of` returns the hash of a complete subtree. It is asked for the
/// subtrees that are needed and for no others.
///
/// # Errors
///
/// [`TreeError::IndexOutOfRange`] if there is no such leaf,
/// [`TreeError::SizeTooLarge`], and any error of `hash_of`.
pub fn inclusion_proof<E: From<TreeError>>(
    leaf_index: u64,
    tree_size: u64,
    mut hash_of: impl FnMut(Subtree) -> Result<Hash, E>,
) -> Result<Vec<Hash>, E> {
    if tree_size > MAX_SIZE {
        return Err(TreeError::SizeTooLarge.into());
    }
    if leaf_index >= tree_size {
        return Err(TreeError::IndexOutOfRange.into());
    }
    let mut path = Vec::new();
    let (mut start, mut width) = (0, tree_size);
    while width > 1 {
        let left = left_size(width);
        let middle = start + left;
        if leaf_index < middle {
            path.push(range_root(middle, width - left, &mut hash_of)?);
            width = left;
        } else {
            path.push(range_root(start, left, &mut hash_of)?);
            start = middle;
            width -= left;
        }
    }
    path.reverse();
    Ok(path)
}

/// The proof that the tree with `older_size` entries is the start of the tree
/// with `newer_size` entries, `PROOF` in RFC 9162. It is empty when the older
/// tree has no entries or both are the same tree.
///
/// `hash_of` returns the hash of a complete subtree. It is asked for the
/// subtrees that are needed and for no others.
///
/// # Errors
///
/// [`TreeError::SizesOutOfOrder`], [`TreeError::SizeTooLarge`], and any error
/// of `hash_of`.
pub fn consistency_proof<E: From<TreeError>>(
    older_size: u64,
    newer_size: u64,
    mut hash_of: impl FnMut(Subtree) -> Result<Hash, E>,
) -> Result<Vec<Hash>, E> {
    check_sizes(older_size, newer_size)?;
    let mut path = Vec::new();
    if older_size == 0 {
        return Ok(path);
    }
    let (mut start, mut width) = (0, newer_size);
    while older_size < start + width {
        let left = left_size(width);
        let middle = start + left;
        if older_size <= middle {
            path.push(range_root(middle, width - left, &mut hash_of)?);
            width = left;
        } else {
            path.push(range_root(start, left, &mut hash_of)?);
            start = middle;
            width -= left;
        }
    }
    // The verifier has the older root, so the path leaves it out.
    if start != 0 {
        path.push(range_root(start, width, &mut hash_of)?);
    }
    path.reverse();
    Ok(path)
}

/// Refuses sizes that no consistency proof can have.
fn check_sizes(older_size: u64, newer_size: u64) -> Result<(), TreeError> {
    if newer_size > MAX_SIZE {
        return Err(TreeError::SizeTooLarge);
    }
    if older_size > newer_size {
        return Err(TreeError::SizesOutOfOrder);
    }
    Ok(())
}

/// The root that an inclusion proof leads to, by the algorithm of
/// [RFC 9162 section 2.1.3.2](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.3.2).
///
/// A receipt signs this root and does not carry it. The result means nothing
/// until it is compared with a root from a trusted source or its signature is
/// checked.
///
/// # Errors
///
/// [`TreeError::IndexOutOfRange`], [`TreeError::SizeTooLarge`], and
/// [`TreeError::PathTooShort`] or [`TreeError::PathTooLong`] if the path has
/// not the length that this index and size need.
pub fn root_from_inclusion(
    leaf_hash: &Hash,
    leaf_index: u64,
    tree_size: u64,
    path: &[Hash],
) -> Result<Hash, TreeError> {
    follow(leaf_hash, leaf_index, tree_size, path).map(|(root, _)| root)
}

/// [`root_from_inclusion`], and whether the path holds for this index only, in
/// a tree of this size.
///
/// Each index has its own order of left and right turns. If a path leads to
/// one root by two of them, then at the turn nearest the root where they
/// differ `node_hash(p, a) == node_hash(b, p)`, so `a == p` unless SHA-256
/// collides. Without a step at which the hash computed is the one given there
/// is no second order.
pub(crate) fn follow(
    leaf_hash: &Hash,
    leaf_index: u64,
    tree_size: u64,
    path: &[Hash],
) -> Result<(Hash, bool), TreeError> {
    if tree_size > MAX_SIZE {
        return Err(TreeError::SizeTooLarge);
    }
    if leaf_index >= tree_size {
        return Err(TreeError::IndexOutOfRange);
    }
    let mut node = leaf_index;
    let mut last = tree_size - 1;
    let mut hash = *leaf_hash;
    let mut one_index = true;
    for sibling in path {
        if last == 0 {
            return Err(TreeError::PathTooLong);
        }
        one_index &= hash != *sibling;
        if climb(&mut node, &mut last) {
            hash = node_hash(sibling, &hash);
        } else {
            hash = node_hash(&hash, sibling);
        }
    }
    if last != 0 {
        return Err(TreeError::PathTooShort);
    }
    Ok((hash, one_index))
}

/// Moves `node`, and `last`, the last node of its level, up to the level of
/// the parent that the next hash of a path makes. True if that hash is the
/// left child. `last` is not 0: there is no parent above the root.
fn climb(node: &mut u64, last: &mut u64) -> bool {
    let is_right = *node & 1 == 1 || node == last;
    if is_right && *node & 1 == 0 {
        // The last node of a level with an odd number of nodes moves up
        // unchanged until it is a right child.
        let levels = node.trailing_zeros();
        *node >>= levels;
        *last >>= levels;
    }
    *node >>= 1;
    *last >>= 1;
    is_right
}

/// Checks that `leaf_hash` is under `root`.
///
/// See the [module documentation](self) for what this says about
/// `leaf_index` and `tree_size`.
///
/// # Errors
///
/// Those of [`root_from_inclusion`], and [`TreeError::RootMismatch`].
pub fn verify_inclusion(
    leaf_hash: &Hash,
    leaf_index: u64,
    tree_size: u64,
    path: &[Hash],
    root: &Hash,
) -> Result<(), TreeError> {
    if root_from_inclusion(leaf_hash, leaf_index, tree_size, path)? == *root {
        Ok(())
    } else {
        Err(TreeError::RootMismatch)
    }
}

/// Checks that the tree with `newer_root` starts with all entries of the tree
/// with `older_root`, in the same order, by the algorithm of
/// [RFC 9162 section 2.1.4.2](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4.2).
///
/// Two equal sizes need an empty path and equal roots. Every tree extends the
/// empty one, so an `older_size` of 0 needs an empty path and [`EMPTY_ROOT`],
/// and nothing is then shown about `newer_root`.
///
/// # Errors
///
/// [`TreeError::SizesOutOfOrder`], [`TreeError::SizeTooLarge`],
/// [`TreeError::PathTooShort`] or [`TreeError::PathTooLong`] if sizes and path
/// do not fit together. [`TreeError::OlderRootMismatch`] or
/// [`TreeError::RootMismatch`] if the path leads to another root.
pub fn verify_consistency(
    older_size: u64,
    newer_size: u64,
    path: &[Hash],
    older_root: &Hash,
    newer_root: &Hash,
) -> Result<(), TreeError> {
    check_sizes(older_size, newer_size)?;
    if older_size == 0 || older_size == newer_size {
        if !path.is_empty() {
            return Err(TreeError::PathTooLong);
        }
        if older_size == 0 && *older_root != EMPTY_ROOT {
            return Err(TreeError::OlderRootMismatch);
        }
        if older_size == newer_size && older_root != newer_root {
            return Err(TreeError::RootMismatch);
        }
        return Ok(());
    }
    // An older tree whose size is a power of two is itself a node of the
    // newer tree, and the path leaves its root out.
    let (first, rest) = if older_size.is_power_of_two() {
        (older_root, path)
    } else {
        path.split_first().ok_or(TreeError::PathTooShort)?
    };
    let mut node = older_size - 1;
    let mut last = newer_size - 1;
    let levels = node.trailing_ones();
    node >>= levels;
    last >>= levels;
    let mut older = *first;
    let mut newer = *first;
    for sibling in rest {
        if last == 0 {
            return Err(TreeError::PathTooLong);
        }
        if climb(&mut node, &mut last) {
            older = node_hash(sibling, &older);
            newer = node_hash(sibling, &newer);
        } else {
            newer = node_hash(&newer, sibling);
        }
    }
    if last != 0 {
        return Err(TreeError::PathTooShort);
    }
    if older != *older_root {
        return Err(TreeError::OlderRootMismatch);
    }
    if newer != *newer_root {
        return Err(TreeError::RootMismatch);
    }
    Ok(())
}
