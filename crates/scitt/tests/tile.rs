// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Tiles against docs/vectors/tree.json.

mod common;

use common::{bytes, cases, text, vectors};
use scitt::statement::HashAlgorithm;
use scitt::tile::{Content, MAX_ENTRY_LEN, Tile, encode_entries};
use scitt::tree::{self, Hash, MAX_SIZE, TreeError};

fn content(level: &str) -> Content {
    level.parse().map_or(Content::Entries, |level| Content::Hashes { level })
}

#[test]
fn paths_are_those_of_the_vectors() {
    let file = vectors("tree.json");
    for case in cases(&file, "tile_paths") {
        let level = case["level"].as_u64().map_or("entries".to_owned(), |level| level.to_string());
        let index = case["index"].as_u64().expect("a number");
        let tile = Tile::new(content(&level), index, MAX_SIZE).expect("a full tile");
        assert_eq!(tile.path(), text(case, "path"), "the path");
        assert_eq!(tile.width(), 256, "a full tile");
    }
}

#[test]
fn the_tiles_of_1000_entries_are_those_of_the_vectors() {
    let entry = |n: u64| {
        let text = format!("scitt-server test vector entry {n}");
        HashAlgorithm::Sha256.digest(text.as_bytes())
    };
    let entries: Vec<Vec<u8>> = (0..1000).map(entry).collect();
    let leaves: Vec<Hash> = entries.iter().map(|entry| tree::leaf_hash(entry)).collect();
    let file = vectors("tree.json");
    for case in cases(&file, "tiles_at_size_1000") {
        let path = text(case, "path");
        let mut parts = path.split('/').skip(1);
        let level = parts.next().expect("a level");
        let index = parts.next().expect("an index").trim_end_matches(".p");
        let index: u64 = index.parse().expect("a small index");
        let tile = Tile::new(content(level), index, 1000).expect("a tile of this tree");
        assert_eq!(tile.path(), path, "the path");
        let range = index * 256..index * 256 + u64::from(tile.width());
        let bytes_of_tile = if let Content::Hashes { level } = content(level) {
            let width = 256_usize.pow(level.into());
            let hash = |n| {
                let start = usize::try_from(n).expect("small") * width;
                let leaves = &leaves[start..start + width];
                let root = tree::root(width as u64, tree::from_leaves(leaves));
                root.unwrap_or_else(|error: TreeError| panic!("{error}"))
            };
            range.flat_map(hash).collect()
        } else {
            let entries = range.map(|n| entries[usize::try_from(n).expect("small")].as_slice());
            encode_entries(entries).expect("short entries")
        };
        if case["data"].is_string() {
            assert_eq!(bytes_of_tile, bytes(case, "data"), "{path}: content");
        } else {
            let hash = HashAlgorithm::Sha256.digest(&bytes_of_tile);
            assert_eq!(hash, bytes(case, "sha256"), "{path}: hash of the content");
        }
    }
}

/// The example of tlog-tiles: a tree of 70,000 entries.
#[test]
fn a_tree_has_the_tiles_of_its_size() {
    let width =
        |level, index| Tile::new(Content::Hashes { level }, index, 70_000).map(|tile| tile.width());
    assert_eq!(width(0, 272), Some(256), "the last full tile of level 0");
    assert_eq!(width(0, 273), Some(112), "the partial one");
    assert_eq!(width(0, 274), None, "there are no more");
    assert_eq!([width(1, 0), width(1, 1), width(1, 2)], [Some(256), Some(17), None], "level 1");
    assert_eq!([width(2, 0), width(2, 1), width(3, 0)], [Some(1), None, None], "above");
    let full = |level, index| Tile::new(Content::Hashes { level }, index, 256);
    assert!(full(0, 1).is_none(), "an empty tile is no tile");
    assert_eq!(full(1, 0).map(|tile| tile.width()), Some(1), "256 entries have a level 1");
    assert!(Tile::new(Content::Hashes { level: 255 }, 0, MAX_SIZE).is_none(), "level 255");
    assert!(Tile::new(Content::Entries, u64::MAX, MAX_SIZE).is_none(), "a large index");
    assert!(Tile::new(Content::Entries, 0, MAX_SIZE + 1).is_none(), "a tree that cannot be");
}

#[test]
fn entries_have_their_length_before_them() {
    let long = vec![7; MAX_ENTRY_LEN + 1];
    let encoded = encode_entries([&b"ab"[..], b"", &long[1..]]).expect("entries that fit");
    assert_eq!(encoded[..8], *b"\x00\x02ab\x00\x00\xff\xff", "the lengths");
    assert_eq!(encoded.len(), 6 + 2 + MAX_ENTRY_LEN, "the longest entry");
    assert_eq!(encode_entries([&long[..]]), Err(TreeError::EntryTooLong), "a longer one");
}
