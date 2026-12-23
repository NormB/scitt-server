// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The tree of the log as the tiles of
//! [tlog-tiles](https://c2sp.org/tlog-tiles@v1.0.0), which are also what the
//! database holds: 256 hashes in a row, and on the next level the root of each
//! full tile.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension as _, params};
use scitt::tile::{Content, Tile, WIDTH};
use scitt::tree::{self, Frontier, Hash, Subtree, node_hash};

use crate::Error;
use crate::store::lock;

pub(crate) const TABLE: &str = "
    CREATE TABLE tile (
        level INTEGER NOT NULL,
        number INTEGER NOT NULL,
        hashes BLOB NOT NULL,
        PRIMARY KEY (level, number)
    ) STRICT;
";

pub(crate) const HASHES: u64 = WIDTH as u64;

/// Level and number of a tile with hashes.
pub(crate) type Name = (u8, u64);

pub(crate) fn load(db: &Connection, (level, number): Name) -> Result<Option<Vec<u8>>, Error> {
    let sql = "SELECT hashes FROM tile WHERE level = ?1 AND number = ?2";
    Ok(db.query_row(sql, [u64::from(level), number], |row| row.get(0)).optional()?)
}

pub(crate) fn root_of(hashes: &[Hash]) -> Result<Hash, Error> {
    let mut tree = Frontier::new();
    hashes.iter().try_for_each(|hash| tree.push(hash))?;
    Ok(tree.root())
}

/// The tree at one size, which can grow. It keeps the tiles that it has read
/// and changed.
#[derive(Debug)]
pub(crate) struct Tree<'a> {
    db: &'a Connection,
    size: u64,
    tiles: BTreeMap<Name, Vec<Hash>>,
    changed: Vec<Name>,
}

impl<'a> Tree<'a> {
    pub(crate) const fn new(db: &'a Connection, size: u64) -> Self {
        Self { db, size, tiles: BTreeMap::new(), changed: Vec::new() }
    }

    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// A tile, which is empty if the database does not have it.
    fn tile(&mut self, name: Name) -> Result<&mut Vec<Hash>, Error> {
        use std::collections::btree_map::Entry;
        Ok(match self.tiles.entry(name) {
            Entry::Occupied(found) => found.into_mut(),
            Entry::Vacant(place) => {
                let bytes = load(self.db, name)?.unwrap_or_default();
                place.insert(bytes.as_chunks().0.to_vec())
            }
        })
    }

    /// Adds a leaf.
    pub(crate) fn push(&mut self, leaf: Hash) -> Result<(), Error> {
        let (mut hash, mut count) = (leaf, self.size);
        for level in 0..=7 {
            let name = (level, count / HASHES);
            let tile = self.tile(name)?;
            if tile.len() as u64 != count % HASHES {
                return Err(Error::new("a tile of the tree has the wrong length"));
            }
            tile.push(hash);
            let full = tile.len() as u64 == HASHES;
            if full {
                hash = root_of(tile)?;
            }
            if self.changed.last() != Some(&name) && !self.changed.contains(&name) {
                self.changed.push(name);
            }
            if !full {
                break;
            }
            count /= HASHES;
        }
        self.size += 1;
        Ok(())
    }

    /// Writes the tiles that changed.
    pub(crate) fn save(&self) -> Result<(), Error> {
        let sql = "INSERT INTO tile (level, number, hashes) VALUES (?1, ?2, ?3)
            ON CONFLICT (level, number) DO UPDATE SET hashes = excluded.hashes";
        for name in &self.changed {
            let hashes = self.tiles.get(name).map(|tile| tile.concat());
            self.db.execute(sql, params![name.0, name.1, hashes])?;
        }
        Ok(())
    }

    fn hash_of(&mut self, subtree: Subtree) -> Result<Hash, Error> {
        let missing = || Error::new("a tile of the tree is missing");
        let level = u8::try_from(subtree.level / 8).map_err(|_| missing())?;
        let width = 1_u64 << (subtree.level % 8);
        let first = subtree.index.checked_mul(width).ok_or_else(missing)?;
        let tile = self.tile((level, first / HASHES))?;
        let hashes = tile.iter().skip(usize::try_from(first % HASHES).map_err(|_| missing())?);
        let hashes: Vec<Hash> =
            hashes.take(usize::try_from(width).map_err(|_| missing())?).copied().collect();
        if hashes.len() as u64 != width {
            return Err(missing());
        }
        root_of(&hashes)
    }

    pub(crate) fn root(&mut self) -> Result<Hash, Error> {
        tree::root(self.size, |subtree| self.hash_of(subtree))
    }

    /// The state from which the tree can grow without its tiles.
    pub(crate) fn frontier(&mut self) -> Result<Frontier, Error> {
        let mut roots = Vec::new();
        tree::root(self.size, |subtree| {
            let hash = self.hash_of(subtree)?;
            roots.push(hash);
            Ok::<_, Error>(hash)
        })?;
        // It asks for the smallest subtree first.
        roots.reverse();
        Ok(Frontier::from_parts(self.size, roots)?)
    }

    /// The proof that this tree starts with its first `older` entries.
    pub(crate) fn consistency(&mut self, older: u64) -> Result<Vec<Hash>, Error> {
        tree::consistency_proof(older, self.size, |subtree| self.hash_of(subtree))
    }
}

/// The most tiles in each half of [`Nodes`]. One takes 16 KB, so both have at
/// most 32 MB.
const KEPT_TILES: usize = 1024;

/// A tile, and its width in the tree that asks. A tile that is not full gets
/// longer, and is another one then.
type Key = (Name, u64);

/// The hashes of all complete subtrees in one tile: those of its leaves, of
/// their pairs, and so on. It is empty until somebody has computed them.
type Subtrees = Arc<Mutex<Vec<Vec<Hash>>>>;

/// The proofs of entries. To compute one takes 255 hashes for each of its tiles,
/// and most proofs share their tiles with others: the upper ones always, the
/// lowest if the entries are new. So the hashes are kept.
#[derive(Debug, Default)]
pub(crate) struct Nodes {
    /// Those used lately, and those before them, which are dropped next.
    kept: Mutex<(HashMap<Key, Subtrees>, HashMap<Key, Subtrees>)>,
}

impl Nodes {
    fn subtrees(&self, key: Key) -> Result<Subtrees, Error> {
        let mut kept = lock(&self.kept)?;
        let (new, old) = &mut *kept;
        if let Some(found) = new.get(&key) {
            return Ok(Arc::clone(found));
        }
        let found = old.remove(&key).unwrap_or_default();
        if new.len() == KEPT_TILES {
            *old = std::mem::take(new);
        }
        new.insert(key, Arc::clone(&found));
        Ok(found)
    }

    fn hash_of(&self, db: &Connection, size: u64, subtree: Subtree) -> Result<Hash, Error> {
        let missing = || Error::new("a tile of the tree is missing");
        let level = u8::try_from(subtree.level / 8).map_err(|_| missing())?;
        let layer = subtree.level % 8;
        let number = subtree.index >> (8 - layer);
        let leaves = size.checked_shr(8 * u32::from(level)).unwrap_or(0);
        let width = leaves.saturating_sub(number.saturating_mul(HASHES)).min(HASHES);
        let subtrees = self.subtrees(((level, number), width))?;
        // Others who need the same tile wait, and do not compute it too.
        let mut layers = lock(&subtrees)?;
        if layers.is_empty() {
            let bytes = load(db, (level, number))?.unwrap_or_default();
            let hashes: &[Hash] = bytes.as_chunks().0;
            let hashes = usize::try_from(width).ok().and_then(|width| hashes.get(..width));
            let mut layer = hashes.ok_or_else(missing)?.to_vec();
            while !layer.is_empty() {
                let pairs = layer.as_chunks().0.iter();
                let above = pairs.map(|[left, right]| node_hash(left, right)).collect();
                layers.push(std::mem::replace(&mut layer, above));
            }
        }
        let at = usize::try_from(subtree.index % (HASHES >> layer)).map_err(|_| missing())?;
        let hash = layers.get(layer as usize).and_then(|layer| layer.get(at));
        hash.copied().ok_or_else(missing)
    }

    /// The inclusion proof of the entry at `index` in the tree of `size` entries.
    pub(crate) fn path(&self, db: &Connection, size: u64, index: u64) -> Result<Vec<Hash>, Error> {
        tree::inclusion_proof(index, size, |subtree| self.hash_of(db, size, subtree))
    }
}

/// Computes the tree again from its leaves, and compares each tile of the
/// database with what it must be.
#[derive(Debug)]
pub(crate) struct Check<'a> {
    db: &'a Connection,
    tree: Frontier,
    /// The last tile of each level, which is not full.
    last: Vec<(u64, Vec<Hash>)>,
    tiles: u64,
}

impl<'a> Check<'a> {
    pub(crate) const fn new(db: &'a Connection) -> Self {
        Self { db, tree: Frontier::new(), last: Vec::new(), tiles: 0 }
    }

    pub(crate) const fn size(&self) -> u64 {
        self.tree.size()
    }

    pub(crate) fn root(&self) -> Hash {
        self.tree.root()
    }

    pub(crate) fn push(&mut self, leaf: &Hash) -> Result<(), Error> {
        self.tree.push(leaf)?;
        let mut hash = *leaf;
        for level in 0..=7_u8 {
            let at = usize::from(level);
            if at == self.last.len() {
                self.last.push((0, Vec::new()));
            }
            let (number, tile) = &mut self.last[at];
            tile.push(hash);
            if tile.len() as u64 != HASHES {
                break;
            }
            hash = root_of(tile)?;
            compare(self.db, (level, *number), tile)?;
            self.tiles += 1;
            *number += 1;
            tile.clear();
        }
        Ok(())
    }

    /// Compares the tiles that are not full, and looks for others.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        let mut expected = self.tiles;
        for (level, (number, tile)) in (0..).zip(&self.last) {
            if !tile.is_empty() {
                compare(self.db, (level, *number), tile)?;
                expected += 1;
            }
        }
        let sql = "SELECT count(*) FROM tile";
        let found: u64 = self.db.query_row(sql, [], |row| row.get(0))?;
        if found != expected {
            return Err(Error::new("the database has tiles that do not belong to the tree"));
        }
        Ok(())
    }
}

/// Takes away what the tree of `size` entries does not have.
pub(crate) fn cut(db: &Connection, size: u64) -> Result<(), Error> {
    for level in 0..=7_u8 {
        let hashes = size >> (8 * u32::from(level));
        let last = hashes / HASHES;
        let sql = "DELETE FROM tile WHERE level = ?1 AND (number > ?2 OR (number = ?2 AND ?3 = 0))";
        db.execute(sql, params![level, last, hashes % HASHES])?;
        let sql = "UPDATE tile SET hashes = substr(hashes, 1, ?3) WHERE level = ?1 AND number = ?2";
        db.execute(sql, params![level, last, 32 * (hashes % HASHES)])?;
    }
    Ok(())
}

fn compare(db: &Connection, name: Name, expected: &[Hash]) -> Result<(), Error> {
    if load(db, name)?.is_none_or(|found| found != expected.as_flattened()) {
        let (level, number) = name;
        return Err(Error::new(format!("tile {number} of level {level} is wrong")));
    }
    Ok(())
}

/// A tile that a reader asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Request {
    content: Content,
    number: u64,
    width: u16,
}

impl Request {
    /// Reads the path after `tile/`, for example `0/x001/067.p/8`.
    pub(crate) fn read(path: &str) -> Option<Self> {
        let (kind, rest) = path.split_once('/')?;
        let (content, level) = if kind == "entries" {
            (Content::Entries, 0)
        } else {
            let level: u8 = kind.parse().ok()?;
            (Content::Hashes { level }, level)
        };
        let (number, width) = match rest.split_once(".p/") {
            Some((number, width)) => (number, width.parse().ok().filter(|width| *width < WIDTH)?),
            None => (rest, WIDTH),
        };
        let number = number.split('/').try_fold(0_u64, |number, part| {
            let part: u64 = part.strip_prefix('x').unwrap_or(part).parse().ok()?;
            number.checked_mul(1000)?.checked_add(part)
        })?;
        // The library writes the one right form: compare with that.
        let hashes = number.checked_mul(HASHES)?.checked_add(width.into())?;
        let size = hashes.checked_mul(HASHES.checked_pow(level.into())?)?;
        let tile = Tile::new(content, number, size)?;
        (tile.path().strip_prefix("tile/") == Some(path)).then_some(Self { content, number, width })
    }

    /// Whether a log of `size` entries has the tile in this width.
    pub(crate) fn is_within(&self, size: u64) -> bool {
        let level = match self.content {
            Content::Hashes { level } => level,
            _ => 0,
        };
        // `read` has computed the same without an overflow.
        (self.number * HASHES + u64::from(self.width)) * HASHES.pow(level.into()) <= size
    }

    /// The content of the tile, `None` if the database does not have it.
    pub(crate) fn load(&self, db: &Connection) -> Result<Option<Vec<u8>>, Error> {
        let width = usize::from(self.width);
        if let Content::Hashes { level } = self.content {
            let hashes = load(db, (level, self.number))?;
            return Ok(hashes.and_then(|hashes| Some(hashes.get(..32 * width)?.to_vec())));
        }
        let first = self.number * HASHES;
        let sql = "SELECT id FROM entry WHERE number >= ?1 AND number < ?2 ORDER BY number";
        let mut query = db.prepare(sql)?;
        let ids = query.query_map([first, first + u64::from(self.width)], |row| row.get(0))?;
        let ids: Vec<Hash> = ids.collect::<Result<_, _>>()?;
        if ids.len() != width {
            return Ok(None);
        }
        Ok(Some(scitt::tile::encode_entries(ids.iter().map(Hash::as_slice))?))
    }
}

#[cfg(test)]
mod tests {
    use scitt::tree::{leaf_hash, verify_consistency, verify_inclusion};

    use super::*;

    #[test]
    fn the_tree_is_that_of_the_library() {
        let db = Connection::open_in_memory().expect("a database");
        db.execute_batch(TABLE).expect("a table");
        let leaf = |index: u64| leaf_hash(&index.to_be_bytes());
        let mut expected = Frontier::new();
        let mut size = 0;
        let nodes = Nodes::default();
        // Batches of many lengths, over the 65,536 entries of two full levels.
        for batch in [1_u64, 1, 2, 3, 248, 1, 1, 255, 7000, 58_020, 3, 1, 1, 600] {
            let mut tree = Tree::new(&db, size);
            for index in size..size + batch {
                tree.push(leaf(index)).expect("a leaf");
                expected.push(&leaf(index)).expect("a leaf");
            }
            tree.save().expect("the tiles");
            size += batch;
            assert_eq!(tree.root().as_ref(), Ok(&expected.root()), "{size} entries");
            let mut tree = Tree::new(&db, size);
            assert_eq!(tree.root().as_ref(), Ok(&expected.root()), "{size} entries, loaded");
            for index in (0..size).step_by(997).chain([size - 1]) {
                let path = nodes.path(&db, size, index).expect("a proof");
                let result = verify_inclusion(&leaf(index), index, size, &path, &expected.root());
                assert_eq!(result, Ok(()), "{index} of {size}");
            }
            for older in (1..size).step_by(997).chain([size - 1, size]) {
                let path = tree.consistency(older).expect("a proof");
                let before = Tree::new(&db, older).root().expect("the older root");
                let result = verify_consistency(older, size, &path, &before, &expected.root());
                assert_eq!(result, Ok(()), "from {older} to {size}");
            }
        }
        let mut check = Check::new(&db);
        (0..size).for_each(|index| check.push(&leaf(index)).expect("the right tile"));
        assert_eq!((check.size(), check.root()), (size, expected.root()), "computed again");
        assert_eq!(check.finish(), Ok(()), "the last tiles");
    }

    #[test]
    fn only_the_right_path_names_a_tile() {
        for (path, content, number, width) in [
            ("0/000", Content::Hashes { level: 0 }, 0, 256),
            ("0/x001/067.p/8", Content::Hashes { level: 0 }, 1067, 8),
            ("1/x001/x234/067", Content::Hashes { level: 1 }, 1_234_067, 256),
            ("entries/x001/000.p/255", Content::Entries, 1000, 255),
        ] {
            assert_eq!(Request::read(path), Some(Request { content, number, width }), "{path}");
        }
        for path in [
            "",
            "0",
            "0/",
            "0/0",
            "0/0000",
            "0/x000/001",
            "0/001/002",
            "0/x001",
            "0/001.p/0",
            "0/001.p/256",
            "0/001.p/08",
            "0/001.p/+8",
            "0/001.p/",
            "00/001",
            "+0/001",
            "8/000",
            "x/000",
            "entries/1",
            "0/x999/x999/x999/x999/x999/x999/999",
            "0/../000",
        ] {
            assert_eq!(Request::read(path), None, "{path}");
        }
    }
}
