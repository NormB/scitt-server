// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The proofs of transparency-dev/merkle, the tree of Certificate
//! Transparency's Go code: good ones, and many with one fault each.

use std::path::Path;

use scitt::tree::{self, Hash};
use scitt_interop::{base64, entries, json, text, vectors};
use serde_json::Value;

/// Runs `check` on every JSON file below `folder`. Returns how many it could
/// check.
fn each(folder: &Path, check: &dyn Fn(&str, &Value) -> bool) -> usize {
    let mut count = 0;
    for path in entries(folder) {
        if path.is_dir() {
            count += each(&path, check);
        } else {
            let name = path.display().to_string();
            count += usize::from(check(&name, &json(&path)));
        }
    }
    count
}

fn hash(text: &str) -> Option<Hash> {
    base64(text).try_into().ok()
}

/// The path; `None` if a part of it is not 32 bytes, which the type of the
/// library does not allow.
fn path(case: &Value) -> Option<Vec<Hash>> {
    let Some(proof) = case["proof"].as_array() else {
        return Some(Vec::new());
    };
    proof.iter().map(|part| hash(part.as_str().expect("a text"))).collect()
}

fn number(case: &Value, member: &str) -> u64 {
    case[member].as_u64().expect("a number")
}

#[test]
fn inclusion_proofs_have_the_same_verdict() {
    let count = each(&vectors("merkle/testdata/inclusion"), &|name, case| {
        let valid = (|| {
            let (leaf, root) = (hash(text(case, "leafHash"))?, hash(text(case, "root"))?);
            let (index, size) = (number(case, "leafIdx"), number(case, "treeSize"));
            tree::verify_inclusion(&leaf, index, size, &path(case)?, &root).ok()
        })();
        let wrong = case["wantErr"].as_bool().expect("a verdict");
        assert_eq!(valid.is_none(), wrong, "{name}");
        true
    });
    assert_eq!(count, 98, "the number of cases");
}

/// From an empty tree their code proves nothing. Ours follows C2SP's
/// tlog-witness, where an empty path from size 0 is right.
#[test]
fn consistency_proofs_have_the_same_verdict() {
    let count = each(&vectors("merkle/testdata/consistency"), &|name, case| {
        let (older, newer) = (number(case, "size1"), number(case, "size2"));
        let wrong = case["wantErr"].as_bool().expect("a verdict");
        if !wrong && hash(text(case, "root1")).is_none() {
            // Two equal roots that are no hashes: the type here excludes them.
            return false;
        }
        let valid = (|| {
            let (first, second) = (hash(text(case, "root1"))?, hash(text(case, "root2"))?);
            tree::verify_consistency(older, newer, &path(case)?, &first, &second).ok()
        })();
        if older == 0 && valid.is_some() {
            assert_eq!(path(case), Some(Vec::new()), "{name}: an empty path");
            assert_eq!(hash(text(case, "root1")), Some(tree::EMPTY_ROOT), "{name}: the empty root");
        } else {
            assert_eq!(valid.is_none(), wrong, "{name}");
        }
        true
    });
    assert_eq!(count, 97, "the number of cases");
}
