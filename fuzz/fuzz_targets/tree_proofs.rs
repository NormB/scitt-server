// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Proof paths of any length for any index and size: a wrong proof is an
//! error, never a panic, and only its own root verifies.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::tree::{self, Frontier, Hash};

fuzz_target!(|input: (u64, u64, Hash, Vec<Hash>)| {
    let (first, second, hash, path) = input;
    let leaf = tree::leaf_hash(&hash);
    if let Ok(root) = tree::root_from_inclusion(&leaf, first, second, &path) {
        assert!(first < second, "only an entry of the tree is included");
        assert_eq!(
            tree::verify_inclusion(&leaf, first, second, &path, &root),
            Ok(()),
            "the root a path leads to verifies it"
        );
        assert!(
            tree::verify_inclusion(&leaf, first, second, &path, &tree::EMPTY_ROOT).is_err(),
            "no path leads to the empty root"
        );
    }
    let newer = path.last().unwrap_or(&hash);
    if tree::verify_consistency(first, second, &path, &hash, newer).is_ok() {
        assert!(first <= second, "a tree does not shrink");
    }
    if let Ok(mut state) = Frontier::from_parts(first, path) {
        let _ = state.push(&hash);
        let _ = state.root();
    }
});
