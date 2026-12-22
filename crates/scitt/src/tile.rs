// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The files in which a log serves its tree and its entries, 256 at a time:
//! [tlog-tiles](https://c2sp.org/tlog-tiles@v1.0.0).

use crate::tree::{MAX_SIZE, TreeError};

/// The number of hashes or entries in a full tile.
pub const WIDTH: u16 = 256;

/// The longest entry in a bundle, in bytes.
pub const MAX_ENTRY_LEN: usize = 65_535;

/// What a tile holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Content {
    /// Hashes of complete subtrees with 256^level entries. At level 0 they are
    /// leaf hashes.
    Hashes {
        /// The level, 0 to 7.
        level: u8,
    },
    /// The entries themselves.
    Entries,
}

/// One tile of a tree of a given size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tile {
    content: Content,
    index: u64,
    width: u16,
}

impl Tile {
    /// The tile number `index` of its kind in a tree with `tree_size` entries;
    /// `None` if that tree does not have it.
    #[must_use]
    pub fn new(content: Content, index: u64, tree_size: u64) -> Option<Self> {
        let level = match content {
            Content::Hashes { level } => u32::from(level),
            Content::Entries => 0,
        };
        let hashes = tree_size.checked_shr(8 * level)?;
        let left = hashes.checked_sub(index.checked_mul(u64::from(WIDTH))?)?;
        let width = u16::try_from(left).map_or(WIDTH, |left| left.min(WIDTH));
        (width != 0 && tree_size <= MAX_SIZE).then_some(Self { content, index, width })
    }

    /// The number of hashes or entries in it: 256 for a full tile, fewer for
    /// the last one.
    #[must_use]
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// The path below the URL of the log, for example `tile/0/x001/067.p/8`.
    #[must_use]
    pub fn path(&self) -> String {
        let mut index = format!("{:03}", self.index % 1000);
        let mut rest = self.index / 1000;
        while rest != 0 {
            index = format!("x{:03}/{index}", rest % 1000);
            rest /= 1000;
        }
        let kind = match self.content {
            Content::Hashes { level } => level.to_string(),
            Content::Entries => "entries".to_owned(),
        };
        let partial =
            if self.width == WIDTH { String::new() } else { format!(".p/{}", self.width) };
        format!("tile/{kind}/{index}{partial}")
    }
}

/// The content of a tile with entries: before each entry its length in two
/// bytes.
///
/// # Errors
///
/// [`TreeError::EntryTooLong`] if an entry is over [`MAX_ENTRY_LEN`].
pub fn encode_entries<'a>(
    entries: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, TreeError> {
    let mut out = Vec::new();
    for entry in entries {
        let len = u16::try_from(entry.len()).map_err(|_| TreeError::EntryTooLong)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(entry);
    }
    Ok(out)
}
