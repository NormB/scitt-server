// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the tests share: the files that `fetch.py` got.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

/// The path of a fetched file or folder.
///
/// # Panics
///
/// If it is not there: the tests need `python3 -I interop/fetch.py` first.
#[must_use]
pub fn vectors(path: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors").join(path);
    assert!(path.exists(), "{} is missing: run python3 -I interop/fetch.py", path.display());
    path
}

/// The content of a file.
///
/// # Panics
///
/// If it cannot be read.
#[must_use]
pub fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The content of a JSON file.
///
/// # Panics
///
/// If it cannot be read or is not JSON.
#[must_use]
pub fn json(path: &Path) -> Value {
    serde_json::from_slice(&read(path))
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// What a folder holds, sorted by name.
///
/// # Panics
///
/// If it cannot be read or is empty.
#[must_use]
pub fn entries(folder: &Path) -> Vec<PathBuf> {
    let read =
        std::fs::read_dir(folder).unwrap_or_else(|error| panic!("{}: {error}", folder.display()));
    let mut paths: Vec<PathBuf> = read.map(|entry| entry.expect("an entry").path()).collect();
    paths.sort();
    assert!(!paths.is_empty(), "{} has entries", folder.display());
    paths
}

/// The last part of a path, without `.json` and the like.
///
/// # Panics
///
/// If it is not UTF-8.
#[must_use]
pub fn name(path: &Path) -> &str {
    path.file_stem().and_then(|name| name.to_str()).expect("a name")
}

/// The text of a member.
///
/// # Panics
///
/// If it is not a text.
#[must_use]
pub fn text<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member].as_str().unwrap_or_else(|| panic!("{member} is a text"))
}

/// The bytes that a text has in standard base64.
///
/// # Panics
///
/// If it is not base64.
#[must_use]
pub fn base64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).expect("base64")
}
