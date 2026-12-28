// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Where the public data of a log comes from: a service, an export, or a copy.
//! What comes is checked by whoever asks, always in the same way.

use std::collections::VecDeque;
use std::collections::btree_map::{BTreeMap, Entry};
use std::fmt;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use scitt::tile::{Content, Tile};
use scitt::tree::{Frontier, Hash, node_hash};
use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::http::{Answer, Service};
use super::replay::Public;
use super::{LOG, Network};
use crate::outgoing::Address;
use crate::tiles::{self, HASHES, root_of};
use crate::{Error, files, store};

/// The most bytes in 256 statements. Those of issuers have at most 48 KiB each.
pub(crate) const MAX_BUNDLE_LEN: usize = 64 << 20;
/// The most bytes in a tile: 256 hashes, each with its length in the kind for
/// entries.
const MAX_TILE_LEN: usize = 34 * 256;
/// How many bundles are asked for at once.
const AT_ONCE: usize = 8;

#[derive(Debug)]
pub(crate) enum Source {
    Service(Service),
    /// The directory `tlog/1` of an export.
    Files(PathBuf),
    /// The database of a log or of a copy.
    Database(Connection),
}

/// 256 entries, or the last ones, and the tiles of level 0 that they are in.
#[derive(Debug)]
pub(crate) struct Bundle {
    pub(crate) entries: Vec<Public>,
    /// The tile with their hashes and the one with their identifiers, if they
    /// were asked for.
    pub(crate) tiles: Option<[Vec<u8>; 2]>,
}

impl Source {
    /// `from` is the address of a service, or a directory.
    pub(crate) fn open(from: &str, network: &Network) -> Result<Self, Error> {
        if from.contains("://") {
            let url = format!("{}/{LOG}", from.trim_end_matches('/'));
            let place = if Address::read(&url).is_ok() { from } else { "the address of the log" };
            let service = Service::new(&url, network);
            return service.map(Self::Service).map_err(|error| error.within(place));
        }
        let directory = Path::new(from);
        let copy = directory.join(files::COPY);
        if files::is_file(&copy)? {
            return super::copy::open_to_read(&copy).map(Self::Database);
        }
        let export = directory.join(LOG);
        if export.is_dir() {
            return Ok(Self::Files(export));
        }
        if files::is_file(&directory.join(files::DATABASE))? {
            return Err(Error::new(format!(
                "{from} is the directory of a log. Checks of it need --data in place of --from"
            )));
        }
        Err(Error::new(format!("{from} is neither the address of a log nor a copy or an export")))
    }

    /// The newest checkpoint.
    pub(crate) fn checkpoint(&self) -> Result<Vec<u8>, Error> {
        let found = match self {
            Self::Service(service) => {
                let get = |path| service.get(path, scitt::checkpoint::MAX_LEN);
                match get("checkpoint/newest")? {
                    Some(found) => Some(found),
                    None => get("checkpoint")?,
                }
            }
            Self::Files(directory) => {
                read_file(directory, "checkpoint", scitt::checkpoint::MAX_LEN)?
            }
            Self::Database(db) => store::checkpoint_of(db, None)?,
        };
        found.ok_or_else(|| Error::new("there is no checkpoint yet"))
    }

    /// The bundles of the entries from number `first` on, up to `size`. `first`
    /// can be in the middle of a bundle.
    pub(crate) const fn bundles(&self, first: u64, size: u64, with_tiles: bool) -> Bundles<'_> {
        Bundles {
            source: self,
            next: first,
            size,
            with_tiles,
            waiting: VecDeque::new(),
            asked: first,
        }
    }

    /// The tile with this content in a tree of `size` entries, cut to its width
    /// there.
    pub(crate) fn tile(&self, content: Content, number: u64, size: u64) -> Result<Vec<u8>, Error> {
        let get = |path: &str| match self {
            Self::Service(service) => service.get(path, MAX_TILE_LEN),
            Self::Files(directory) => read_file(directory, path, MAX_TILE_LEN),
            Self::Database(_) => Ok(None),
        };
        let tile = Tile::new(content, number, size);
        let tile = tile.ok_or_else(|| Error::new("the tree has no such tile"))?;
        let found = match self {
            Self::Database(db) => load(db, content, number, u64::from(tile.width()))?,
            // Nobody has to keep the shorter one when the full one is there.
            _ => match get(&tile.path())? {
                None => {
                    let full = Tile::new(content, number, scitt::tree::MAX_SIZE);
                    full.map_or(Ok(None), |full| get(&full.path()))?
                }
                found => found,
            },
        };
        let each = if matches!(content, Content::Entries) { 34 } else { 32 };
        let missing = || Error::new(format!("{} is missing", tile.path()));
        let mut found = found.ok_or_else(missing)?;
        let len = each * usize::from(tile.width());
        if found.len() < len {
            return Err(Error::new(format!("{} is too short", tile.path())));
        }
        found.truncate(len);
        Ok(found)
    }

    /// The tile with these hashes in a tree of `size` entries.
    pub(crate) fn hashes(&self, level: u8, number: u64, size: u64) -> Result<Vec<u8>, Error> {
        self.tile(Content::Hashes { level }, number, size)
    }

    /// The tree with `size` entries, as its tiles give it.
    pub(crate) const fn tree(&self, size: u64) -> SourceTree<'_> {
        SourceTree { source: self, size, tiles: BTreeMap::new() }
    }
}

/// The hashes that stand for two sizes of one tree: the roots of the largest
/// complete subtrees that do not go over the older end, from left to right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Split {
    /// Those before the older end.
    older: Vec<Hash>,
    /// The others.
    newer: Vec<Hash>,
    /// The root that all of them give.
    pub(crate) root: Hash,
    /// The root that those before the older end give.
    pub(crate) older_root: Hash,
}

impl Split {
    /// All hashes one after the other, as evidence.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        [self.older.as_flattened(), self.newer.as_flattened()].concat()
    }
}

/// A tree of a source. It keeps the tiles that it has asked for.
pub(crate) struct SourceTree<'a> {
    source: &'a Source,
    size: u64,
    tiles: BTreeMap<(u8, u64), Vec<u8>>,
}

impl SourceTree<'_> {
    /// Both roots from the same hashes. Whoever signed the newer root has signed
    /// the older one with it, whoever sent the hashes.
    pub(crate) fn split(&mut self, older: u64) -> Result<Split, Error> {
        let (mut left, mut right) = (Vec::new(), Vec::new());
        let root = self.collect(0, self.size, older, &mut left, &mut right)?;
        let older_root = Frontier::from_parts(older, left.clone())?.root();
        Ok(Split { older: left, newer: right, root, older_root })
    }

    /// The root over `width` entries from `start` on.
    fn collect(
        &mut self,
        start: u64,
        width: u64,
        older: u64,
        left: &mut Vec<Hash>,
        right: &mut Vec<Hash>,
    ) -> Result<Hash, Error> {
        let end = start + width;
        if width.is_power_of_two() && (end <= older || start >= older) {
            let hash = self.hash_of(start, width)?;
            if end <= older {
                left.push(hash);
            } else {
                right.push(hash);
            }
            return Ok(hash);
        }
        let half = 1 << (width - 1).ilog2();
        let one = self.collect(start, half, older, left, right)?;
        let other = self.collect(start + half, width - half, older, left, right)?;
        Ok(node_hash(&one, &other))
    }

    /// The root of a complete subtree.
    fn hash_of(&mut self, start: u64, width: u64) -> Result<Hash, Error> {
        let wrong = || Error::new("the tree has no such tile");
        let height = width.trailing_zeros();
        let level = u8::try_from(height / 8).map_err(|_| wrong())?;
        let first = start >> (8 * u32::from(level));
        let name = (level, first / HASHES);
        let tile = match self.tiles.entry(name) {
            Entry::Occupied(found) => found.into_mut(),
            Entry::Vacant(place) => place.insert(self.source.hashes(level, name.1, self.size)?),
        };
        let at = usize::try_from(first % HASHES).map_err(|_| wrong())?;
        root_of(tile.as_chunks().0.get(at..at + (1 << (height % 8))).ok_or_else(wrong)?)
    }
}

fn load(
    db: &Connection,
    content: Content,
    number: u64,
    width: u64,
) -> Result<Option<Vec<u8>>, Error> {
    if let Content::Hashes { level } = content {
        return tiles::load(db, (level, number));
    }
    let first = number * HASHES;
    let mut query =
        db.prepare("SELECT id FROM entry WHERE number >= ?1 AND number < ?2 ORDER BY number")?;
    let ids = query.query_map([first, first + width], |row| row.get(0))?;
    let ids: Vec<Hash> = ids.collect::<Result<_, _>>()?;
    Ok(Some(scitt::tile::encode_entries(ids.iter().map(Hash::as_slice))?))
}

/// Entries in order, asked for before they are needed.
pub(crate) struct Bundles<'a> {
    source: &'a Source,
    /// The next entry that is wanted.
    next: u64,
    size: u64,
    with_tiles: bool,
    /// What a service was asked for.
    waiting: VecDeque<[Option<Answer>; 3]>,
    /// The entries up to this one are asked for.
    asked: u64,
}

impl Bundles<'_> {
    /// The next entries, `None` after the last.
    pub(crate) fn next(&mut self) -> Result<Option<Bundle>, Error> {
        if self.next >= self.size {
            return Ok(None);
        }
        let number = self.next / HASHES;
        let end = ((number + 1) * HASHES).min(self.size);
        let bundle = match self.source {
            Source::Service(service) => {
                self.ask(service);
                let [statements, hashes, ids] =
                    self.waiting.pop_front().unwrap_or([const { None }; 3]);
                let statements = statements.map(|answer| service.wait(answer)).transpose()?;
                let entries = read_statements(statements.flatten(), number)?;
                let tiles = match (hashes, ids) {
                    (Some(hashes), Some(ids)) => {
                        let tile = |answer, content| -> Result<Vec<u8>, Error> {
                            match service.wait(answer)? {
                                Some(found) => Ok(found),
                                None => self.source.tile(content, number, self.size),
                            }
                        };
                        Some([
                            tile(hashes, Content::Hashes { level: 0 })?,
                            tile(ids, Content::Entries)?,
                        ])
                    }
                    _ => None,
                };
                Bundle { entries, tiles }
            }
            source => Bundle { entries: source.entries(number)?, tiles: self.tiles(number)? },
        };
        let Bundle { mut entries, tiles } = bundle;
        // A log that has grown since answers with more.
        let first = number * HASHES;
        if (entries.len() as u64) < end - first {
            let missing = first + entries.len() as u64;
            return Err(Error::new(format!("entry {missing} is missing")));
        }
        entries.truncate(usize::try_from(end - first).unwrap_or(usize::MAX));
        entries.drain(..usize::try_from(self.next - first).unwrap_or(usize::MAX));
        self.next = end;
        Ok(Some(Bundle { entries, tiles }))
    }

    fn tiles(&self, number: u64) -> Result<Option<[Vec<u8>; 2]>, Error> {
        let tile = |content| self.source.tile(content, number, self.size);
        let both = || Ok([tile(Content::Hashes { level: 0 })?, tile(Content::Entries)?]);
        self.with_tiles.then(both).transpose()
    }

    /// Keeps some requests on their way.
    fn ask(&mut self, service: &Service) {
        while self.waiting.len() < AT_ONCE && self.asked < self.size {
            let number = self.asked / HASHES;
            let tile = |content| {
                let tile = Tile::new(content, number, self.size).filter(|_| self.with_tiles);
                tile.map(|tile| service.ask(&tile.path(), MAX_TILE_LEN))
            };
            let statements = service.ask(&format!("statements/{number}"), MAX_BUNDLE_LEN);
            let answers =
                [Some(statements), tile(Content::Hashes { level: 0 }), tile(Content::Entries)];
            self.waiting.push_back(answers);
            self.asked = (number + 1) * HASHES;
        }
    }
}

impl Source {
    /// The entries of a bundle of an export or a database.
    fn entries(&self, number: u64) -> Result<Vec<Public>, Error> {
        match self {
            Self::Database(db) => {
                let first = number * HASHES;
                let sql = "SELECT time, statement FROM entry
                    WHERE number >= ?1 AND number < ?2 ORDER BY number";
                let mut query = db.prepare(sql)?;
                let row = |row: &rusqlite::Row<'_>| {
                    Ok(Public { time: row.get(0)?, statement: row.get(1)? })
                };
                let found = query.query_map([first, first + HASHES], row)?;
                Ok(found.collect::<Result<_, _>>()?)
            }
            Self::Files(directory) => {
                let path = format!("statements/{number}");
                read_statements(read_file(directory, &path, MAX_BUNDLE_LEN)?, number)
            }
            Self::Service(_) => Err(Error::new("a service is asked for several bundles at once")),
        }
    }
}

/// The array of SRV-432: for each entry its time and its statement.
fn read_statements(bytes: Option<Vec<u8>>, number: u64) -> Result<Vec<Public>, Error> {
    let place = format!("statements/{number}");
    let bytes = bytes.ok_or_else(|| Error::new(format!("{place} is missing")))?;
    let mut rest = bytes.as_slice();
    let read = ciborium::from_reader(&mut rest);
    let Ok(Statements(found)) = read.map_err(|_: ciborium::de::Error<_>| ()) else {
        return Err(wrong_statements(&place));
    };
    if !rest.is_empty() {
        return Err(wrong_statements(&place));
    }
    let entry = |(index, (time, statement)): (u64, (u64, Option<Vec<u8>>))| {
        let removed = "its statement was removed, and this version knows no statement of a service \
                       that removes one";
        let statement =
            statement.ok_or_else(|| Error::new(removed).within(&format!("entry {index}")))?;
        Ok(Public { time, statement })
    };
    (number * HASHES..).zip(found).map(entry).collect()
}

fn wrong_statements(place: &str) -> Error {
    Error::new(format!("{place} is not a list of statements with their times"))
}

/// At most 256 pairs. Nothing else is kept in memory while they are read, whatever
/// is in the file.
struct Statements(Vec<(u64, Option<Vec<u8>>)>);

impl<'de> Deserialize<'de> for Statements {
    fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        struct List;
        impl<'de> Visitor<'de> for List {
            type Value = Statements;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("at most 256 entries")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Statements, A::Error> {
                let mut found = Vec::new();
                while let Some(Pair(time, statement)) = list.next_element()? {
                    if found.len() as u64 == HASHES {
                        return Err(A::Error::invalid_length(found.len() + 1, &self));
                    }
                    found.push((time, statement));
                }
                Ok(Statements(found))
            }
        }
        reader.deserialize_seq(List)
    }
}

struct Pair(u64, Option<Vec<u8>>);

impl<'de> Deserialize<'de> for Pair {
    fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        struct Parts;
        impl<'de> Visitor<'de> for Parts {
            type Value = Pair;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a time and a statement")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut pair: A) -> Result<Pair, A::Error> {
                let missing = |at| A::Error::invalid_length(at, &"two members");
                let time = pair.next_element()?.ok_or_else(|| missing(0))?;
                let Body(statement) = pair.next_element()?.ok_or_else(|| missing(1))?;
                match pair.next_element::<IgnoredAny>()? {
                    Some(_) => Err(missing(3)),
                    None => Ok(Pair(time, statement)),
                }
            }
        }
        reader.deserialize_seq(Parts)
    }
}

/// A statement, or `null` for one that was removed.
struct Body(Option<Vec<u8>>);

impl<'de> Deserialize<'de> for Body {
    fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl Visitor<'_> for Bytes {
            type Value = Body;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes or null")
            }

            fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Body, E> {
                Ok(Body(Some(bytes.to_vec())))
            }

            fn visit_byte_buf<E>(self, bytes: Vec<u8>) -> Result<Body, E> {
                Ok(Body(Some(bytes)))
            }

            fn visit_unit<E>(self) -> Result<Body, E> {
                Ok(Body(None))
            }

            fn visit_none<E>(self) -> Result<Body, E> {
                Ok(Body(None))
            }
        }
        reader.deserialize_any(Bytes)
    }
}

/// A file of an export, `None` if it is not there.
fn read_file(directory: &Path, name: &str, max_len: usize) -> Result<Option<Vec<u8>>, Error> {
    use std::io::Read as _;
    let path = directory.join(name);
    let file = match std::fs::File::open(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(Error::file(&path))?,
    };
    let mut bytes = Vec::new();
    file.take(max_len as u64 + 1).read_to_end(&mut bytes).map_err(Error::file(&path))?;
    if bytes.len() > max_len {
        return Err(Error::new(format!("{}: the file is too long", path.display())));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SRV-724: a list that is too long is refused at its first entry too many, and
    /// nothing but numbers and byte strings is kept.
    #[test]
    fn a_bundle_has_at_most_256_pairs() {
        let list = |entries: usize, entry: &[u8]| {
            let mut bytes = vec![0x9a];
            bytes.extend(u32::try_from(entries).expect("a number").to_be_bytes());
            bytes.extend(entry.repeat(entries));
            read_statements(Some(bytes), 0)
        };
        let pair = [0x82, 0x01, 0x41, 0x61];
        assert_eq!(list(256, &pair).expect("a full one").len(), 256);
        let removed = list(1, &[0x82, 0x01, 0xf6]).expect_err("null").to_string();
        assert!(removed.contains("removed"), "{removed}");
        for (what, entries, entry) in [
            ("one more", 257, &pair[..]),
            ("numbers", 1_000_000, &[0x01]),
            ("lists in lists", 1, &[0x82, 0x01, 0x82, 0x01, 0x01]),
            ("three members", 1, &[0x83, 0x01, 0x41, 0x61, 0x01]),
            ("one member", 1, &[0x81, 0x01]),
            ("no number", 1, &[0x82, 0x20, 0x41, 0x61]),
            ("text", 1, &[0x82, 0x01, 0x61, 0x61]),
        ] {
            assert!(list(entries, entry).is_err(), "{what}");
        }
    }
}
