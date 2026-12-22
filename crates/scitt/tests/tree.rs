// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The Merkle tree against published values, and its proofs against changed
//! ones.
//!
//! The entries and hashes are the test values of Certificate Transparency's
//! tree, as published in
//! <https://github.com/transparency-dev/merkle/blob/6287513ca898db91fa5e4b151c7a4622714dac2c/testonly/constants.go>.
//! Which nodes a proof has comes from the example in RFC 9162 section 2.1.5.

use aws_lc_rs::digest;
use hex_literal::hex;
use proptest::prelude::*;
use scitt::tree::{self, Frontier, Hash, Subtree, TreeError};

/// The entries.
const ENTRIES: [&[u8]; 8] = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    b"\x50\x51\x52\x53\x54\x55\x56\x57",
    b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
];

/// Their leaf hashes.
const LEAVES: [Hash; 8] = [
    hex!("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"),
    hex!("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"),
    hex!("0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7"),
    hex!("07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7"),
    hex!("bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"),
    hex!("4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658"),
    hex!("b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f"),
    hex!("46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1"),
];

/// The root of the tree over the first n entries.
const ROOTS: [Hash; 9] = [
    hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    hex!("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"),
    hex!("fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"),
    hex!("aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77"),
    hex!("d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"),
    hex!("4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4"),
    hex!("76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef"),
    hex!("ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c"),
    hex!("5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"),
];

// The inner nodes, under their names in RFC 9162 section 2.1.5.
const G: Hash = ROOTS[2];
const H: Hash = hex!("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e");
const I: Hash = hex!("0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a");
const J: Hash = LEAVES[6];
const K: Hash = ROOTS[4];

fn root_of(leaves: &[Hash]) -> Result<Hash, TreeError> {
    tree::root(leaves.len() as u64, tree::from_leaves(leaves))
}

fn inclusion(leaves: &[Hash], index: u64) -> Result<Vec<Hash>, TreeError> {
    tree::inclusion_proof(index, leaves.len() as u64, tree::from_leaves(leaves))
}

fn consistency(leaves: &[Hash], older: u64) -> Result<Vec<Hash>, TreeError> {
    tree::consistency_proof(older, leaves.len() as u64, tree::from_leaves(leaves))
}

#[test]
fn leaves_and_roots_have_the_published_hashes() {
    assert_eq!(tree::EMPTY_ROOT, ROOTS[0], "the constant is the published empty root");
    for (entry, leaf) in ENTRIES.iter().zip(&LEAVES) {
        assert_eq!(tree::leaf_hash(entry), *leaf, "leaf hash of {entry:02x?}");
    }
    for (size, root) in ROOTS.iter().enumerate() {
        assert_eq!(root_of(&LEAVES[..size]), Ok(*root), "root of {size} entries");
    }
}

#[test]
fn inclusion_proofs_are_those_of_the_rfc_example() {
    let l = tree::node_hash(&I, &J);
    for (index, expected) in [
        (0, vec![LEAVES[1], H, l]),
        (3, vec![LEAVES[2], G, l]),
        (4, vec![LEAVES[5], J, K]),
        (6, vec![I, K]),
    ] {
        let path = inclusion(&LEAVES[..7], index);
        assert_eq!(path, Ok(expected), "path of d{index} in 7 entries");
    }
    assert_eq!(inclusion(&LEAVES[..1], 0), Ok(vec![]), "the only entry of a tree needs no path");
}

#[test]
fn consistency_proofs_are_those_of_the_rfc_example() {
    let l = tree::node_hash(&I, &J);
    let [_, _, c, d, ..] = LEAVES;
    for (older, expected) in [(3, vec![c, d, G, l]), (4, vec![l]), (6, vec![I, J, K])] {
        let path = consistency(&LEAVES[..7], older);
        assert_eq!(path, Ok(expected), "path from {older} to 7 entries");
    }
}

#[test]
fn an_impossible_proof_is_refused() {
    let hash = LEAVES[0];
    let limit = tree::MAX_SIZE;
    let include = |index, size, path: &[Hash]| {
        tree::root_from_inclusion(&hash, index, size, path).map(|_| ())
    };
    let extend = |older, newer, path: &[Hash]| {
        tree::verify_consistency(older, newer, path, &hash, &ROOTS[2])
    };
    let make = |index| inclusion(&LEAVES, index).map(|_| ());
    let make_from = |older| consistency(&LEAVES, older).map(|_| ());
    for (what, got, expected) in [
        ("make: index 8 of 8", make(8), TreeError::IndexOutOfRange),
        ("make: from 9 to 8", make_from(9), TreeError::SizesOutOfOrder),
        ("index 1 of 1", include(1, 1, &[]), TreeError::IndexOutOfRange),
        ("index 0 of 0", include(0, 0, &[]), TreeError::IndexOutOfRange),
        ("1 leaf, 1 hash", include(0, 1, &[hash]), TreeError::PathTooLong),
        ("2 leaves, no hash", include(0, 2, &[]), TreeError::PathTooShort),
        ("largest tree, no hash", include(limit - 1, limit, &[]), TreeError::PathTooShort),
        ("largest tree, 64 hashes", include(0, limit, &[hash; 64]), TreeError::PathTooLong),
        ("over the largest tree", include(0, limit + 1, &[]), TreeError::SizeTooLarge),
        ("from 2 to 1", extend(2, 1, &[]), TreeError::SizesOutOfOrder),
        ("over the largest tree, from 1", extend(1, limit + 1, &[]), TreeError::SizeTooLarge),
        ("from 1 to 1, 1 hash", extend(1, 1, &[hash]), TreeError::PathTooLong),
        ("from 1 to 1, other root", extend(1, 1, &[]), TreeError::RootMismatch),
        ("from 0 to 2, 1 hash", extend(0, 2, &[hash]), TreeError::PathTooLong),
        ("from 0 to 2, not the empty root", extend(0, 2, &[]), TreeError::OlderRootMismatch),
        ("from 3 to 4, no hash", extend(3, 4, &[]), TreeError::PathTooShort),
        ("from 4 to 8, no hash", extend(4, 8, &[]), TreeError::PathTooShort),
        ("from 1 to 2, 2 hashes", extend(1, 2, &[hash; 2]), TreeError::PathTooLong),
    ] {
        assert_eq!(got, Err(expected), "{what}");
    }
    assert_eq!(include(0, limit, &[hash; 63]), Ok(()), "63 hashes fit the largest tree");
}

#[test]
fn the_edges_of_consistency() {
    let extend = |older, newer, older_root, newer_root| {
        tree::verify_consistency(older, newer, &[], older_root, newer_root)
    };
    assert_eq!(extend(0, 3, &ROOTS[0], &ROOTS[3]), Ok(()), "every tree extends the empty one");
    assert_eq!(extend(3, 3, &ROOTS[3], &ROOTS[3]), Ok(()), "a tree extends itself");
    assert_eq!(consistency(&LEAVES, 0), Ok(vec![]), "from 0 to 8 there is nothing to prove");
    assert_eq!(consistency(&LEAVES, 8), Ok(vec![]), "from 8 to 8 there is nothing to prove");
}

/// The proofs of a log of the largest size ask for complete subtrees within
/// it, and for no more than one for each level.
#[test]
fn proofs_of_the_largest_tree_need_few_hashes() {
    let size = tree::MAX_SIZE;
    let mut asked = Vec::new();
    let mut hash_of = |subtree: Subtree| {
        let end = (subtree.index + 1).checked_mul(1 << subtree.level);
        assert!(end.is_some_and(|end| end <= size), "{subtree:?} is within the tree");
        asked.push(subtree);
        Ok::<_, TreeError>(LEAVES[0])
    };
    let path = tree::inclusion_proof(size - 1, size, &mut hash_of);
    assert_eq!(path.map(|path| path.len()), Ok(62), "the last leaf has no sibling at level 0");
    let path = tree::consistency_proof(size - 1, size, &mut hash_of);
    assert_eq!(path.map(|path| path.len()), Ok(63), "one hash for each 1 bit of the size");
    assert_eq!(tree::root(size, &mut hash_of).map(|_| ()), Ok(()), "the root can be computed");
    assert_eq!(asked.len(), 62 + 63 + 63, "each is one lookup for each hash used");
}

/// An error of the caller's storage comes back as it is.
#[test]
fn an_error_of_the_source_is_returned() {
    #[derive(Debug, PartialEq)]
    enum StoreError {
        Disk,
        Tree(TreeError),
    }
    impl From<TreeError> for StoreError {
        fn from(error: TreeError) -> Self {
            Self::Tree(error)
        }
    }
    let broken = |_| Err(StoreError::Disk);
    assert_eq!(tree::root(3, broken), Err(StoreError::Disk), "root");
    assert_eq!(tree::inclusion_proof(0, 3, broken), Err(StoreError::Disk), "inclusion");
    assert_eq!(tree::consistency_proof(1, 3, broken), Err(StoreError::Disk), "consistency");
    assert_eq!(
        tree::inclusion_proof(3, 3, broken),
        Err(StoreError::Tree(TreeError::IndexOutOfRange)),
        "an error of the tree"
    );
    assert_eq!(
        tree::root(4, tree::from_leaves(&LEAVES[..3])),
        Err(TreeError::MissingHash),
        "fewer leaves than the size says"
    );
}

#[test]
fn a_frontier_gives_every_root_and_can_be_loaded() {
    let leaves = leaves(1001);
    let mut state = Frontier::new();
    for (size, leaf) in leaves.iter().enumerate() {
        assert_eq!(state.size(), size as u64, "the size counts the entries");
        assert_eq!(state.root(), defined_root(&leaves[..size]), "root at size {size}");
        let loaded = Frontier::from_parts(state.size(), state.subtree_roots().to_vec());
        assert_eq!(loaded.as_ref(), Ok(&state), "saved and loaded at size {size}");
        assert_eq!(state.push(leaf), Ok(()), "entry {size} is added");
    }
}

#[test]
fn a_frontier_with_the_wrong_hashes_or_size_is_refused() {
    let load = |size, count| Frontier::from_parts(size, vec![LEAVES[0]; count]).map(|_| ());
    assert_eq!(load(5, 1), Err(TreeError::WrongHashCount), "5 needs 2 hashes, not 1");
    assert_eq!(load(5, 3), Err(TreeError::WrongHashCount), "5 needs 2 hashes, not 3");
    assert_eq!(load(u64::MAX, 64), Err(TreeError::SizeTooLarge), "over the largest tree");
    let mut full = Frontier::from_parts(tree::MAX_SIZE, vec![LEAVES[0]; 63]).expect("63 bits");
    assert_eq!(full.push(&LEAVES[1]), Err(TreeError::SizeTooLarge), "a full tree takes no entry");
}

/// Every value of docs/vectors/tree.json, which another program wrote.
#[test]
fn the_tree_has_the_values_of_the_project_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../docs/vectors/tree.json")).expect("JSON");
    let list = |name: &str| vectors[name].as_array().expect("a list").clone();
    let number = |case: &serde_json::Value, name: &str| case[name].as_u64().expect("a number");
    let hash = |text: &serde_json::Value| -> Hash {
        let bytes = hex::decode(text.as_str().expect("a text")).expect("hexadecimal");
        bytes.try_into().expect("32 bytes")
    };
    let path = |case: &serde_json::Value| -> Vec<Hash> {
        case["path"].as_array().expect("a list").iter().map(hash).collect()
    };
    let leaf = |index| {
        let entry = format!("scitt-server test vector entry {index}");
        tree::leaf_hash(digest::digest(&digest::SHA256, entry.as_bytes()).as_ref())
    };
    let leaves: Vec<Hash> = (0..1000).map(leaf).collect();
    for (leaf, expected) in leaves.iter().zip(list("leaves_first_4")) {
        assert_eq!(*leaf, hash(&expected), "leaf hash");
    }
    let of = |size: u64| &leaves[..usize::try_from(size).expect("a small tree")];
    let root = |size: u64| root_of(of(size)).expect("the leaves are there");
    for case in list("roots") {
        let size = number(&case, "size");
        assert_eq!(root(size), hash(&case["root"]), "root of {size}");
    }
    for case in list("inclusion") {
        let (size, index, path) = (number(&case, "size"), number(&case, "index"), path(&case));
        let leaf = leaves[usize::try_from(index).expect("a small tree")];
        assert_eq!(inclusion(of(size), index).as_ref(), Ok(&path), "path of {index} in {size}");
        let check = tree::verify_inclusion(&leaf, index, size, &path, &root(size));
        assert_eq!(check, Ok(()), "{index} in {size} verifies");
    }
    for case in list("consistency") {
        let (first, second) = (number(&case, "first"), number(&case, "second"));
        let path = path(&case);
        assert_eq!(consistency(of(second), first).as_ref(), Ok(&path), "from {first} to {second}");
        let check = tree::verify_consistency(first, second, &path, &root(first), &root(second));
        assert_eq!(check, Ok(()), "from {first} to {second} verifies");
    }
}

/// Erratum 9316 of RFC 9942: the root does not fix the tree size.
#[test]
fn a_path_can_hold_for_another_tree_size() {
    let path = inclusion(&LEAVES, 0).expect("entry 0 is in the tree");
    for size in 5..=8 {
        let got = tree::verify_inclusion(&LEAVES[0], 0, size, &path, &ROOTS[8]);
        assert_eq!(got, Ok(()), "the path of entry 0 of 8 also fits size {size}");
    }
}

/// `count` different leaf hashes.
fn leaves(count: usize) -> Vec<Hash> {
    (0..count).map(|n| tree::leaf_hash(&n.to_be_bytes())).collect()
}

/// RFC 9162's recursive definition of the root, as a second opinion.
fn defined_root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => tree::EMPTY_ROOT,
        [one] => *one,
        more => {
            let mut k = 1;
            while k * 2 < more.len() {
                k *= 2;
            }
            tree::node_hash(&defined_root(&more[..k]), &defined_root(&more[k..]))
        }
    }
}

fn flip(hash: &mut Hash, bit: usize) {
    hash[bit / 8] ^= 1 << (bit % 8);
}

proptest! {
    #[test]
    fn a_root_is_the_defined_one(count in 0_usize..300) {
        let leaves = leaves(count);
        prop_assert_eq!(root_of(&leaves), Ok(defined_root(&leaves)), "{} leaves", count);
    }

    #[test]
    fn an_inclusion_proof_holds_for_its_leaf_only(
        (size, index, other) in (1_usize..300).prop_flat_map(|n| (Just(n), 0..n, 0..n)),
        bit in 0_usize..256,
        pick in any::<prop::sample::Index>(),
    ) {
        let leaves = leaves(size);
        let root = defined_root(&leaves);
        let path = inclusion(&leaves, index as u64).expect("the index is in the tree");
        let check = |leaf: &Hash, index: usize, path: &[Hash], root: &Hash| {
            tree::verify_inclusion(leaf, index as u64, size as u64, path, root)
        };
        prop_assert_eq!(check(&leaves[index], index, &path, &root), Ok(()), "the proof holds");

        if other != index {
            prop_assert!(check(&leaves[index], other, &path, &root).is_err(), "another index");
            prop_assert!(check(&leaves[other], index, &path, &root).is_err(), "another leaf");
        }
        let mut changed = leaves[index];
        flip(&mut changed, bit);
        prop_assert_eq!(
            check(&changed, index, &path, &root), Err(TreeError::RootMismatch), "a changed leaf"
        );
        let mut changed = root;
        flip(&mut changed, bit);
        prop_assert_eq!(
            check(&leaves[index], index, &path, &changed), Err(TreeError::RootMismatch),
            "a changed root"
        );
        let mut longer = path.clone();
        longer.push(root);
        prop_assert_eq!(
            check(&leaves[index], index, &longer, &root), Err(TreeError::PathTooLong),
            "a longer path"
        );
        if !path.is_empty() {
            let at = pick.index(path.len());
            let mut changed = path.clone();
            flip(&mut changed[at], bit);
            prop_assert_eq!(
                check(&leaves[index], index, &changed, &root), Err(TreeError::RootMismatch),
                "a changed path"
            );
            let mut shorter = path;
            shorter.remove(at);
            prop_assert_eq!(
                check(&leaves[index], index, &shorter, &root), Err(TreeError::PathTooShort),
                "a shorter path"
            );
        }
    }

    #[test]
    fn a_consistency_proof_holds_for_its_trees_only(
        (newer, older) in (1_usize..300).prop_flat_map(|n| (Just(n), 1..=n)),
        bit in 0_usize..256,
        pick in any::<prop::sample::Index>(),
    ) {
        let mut leaves = leaves(newer);
        let (older_root, newer_root) = (defined_root(&leaves[..older]), defined_root(&leaves));
        let path = consistency(&leaves, older as u64).expect("the older tree is a start");
        let check = |path: &[Hash], older_root: &Hash, newer_root: &Hash| {
            tree::verify_consistency(older as u64, newer as u64, path, older_root, newer_root)
        };
        prop_assert_eq!(check(&path, &older_root, &newer_root), Ok(()), "the proof holds");

        let mut changed = older_root;
        flip(&mut changed, bit);
        prop_assert!(check(&path, &changed, &newer_root).is_err(), "a changed older root");
        let mut changed = newer_root;
        flip(&mut changed, bit);
        prop_assert_eq!(
            check(&path, &older_root, &changed), Err(TreeError::RootMismatch),
            "a changed newer root"
        );
        let mut longer = path.clone();
        longer.push(newer_root);
        prop_assert_eq!(
            check(&longer, &older_root, &newer_root), Err(TreeError::PathTooLong),
            "a longer path"
        );
        if !path.is_empty() {
            let at = pick.index(path.len());
            let mut changed = path.clone();
            flip(&mut changed[at], bit);
            prop_assert!(check(&changed, &older_root, &newer_root).is_err(), "a changed path");
            let mut shorter = path;
            shorter.remove(at);
            prop_assert_eq!(
                check(&shorter, &older_root, &newer_root), Err(TreeError::PathTooShort),
                "a shorter path"
            );
        }

        // A log that rewrote an entry the older tree already had.
        flip(&mut leaves[pick.index(older)], bit);
        let rewritten = defined_root(&leaves);
        let path = consistency(&leaves, older as u64).expect("the older tree is a start");
        prop_assert!(check(&path, &older_root, &rewritten).is_err(), "a rewritten log");
    }

    #[test]
    fn no_input_panics(
        numbers in any::<[u64; 2]>(),
        path in prop::collection::vec(any::<Hash>(), 0..70),
        hash in any::<Hash>(),
    ) {
        let [first, second] = numbers;
        let _ = tree::root_from_inclusion(&hash, first, second, &path);
        let _ = tree::verify_consistency(first, second, &path, &hash, &hash);
    }
}
