// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Lists of files from any bytes: what is read has the same bytes when it is written
//! again, and the same head when every line is removed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::list::{self, Entry, Lines, List};

fuzz_target!(|bytes: &[u8]| {
    let Ok(list) = List::read(bytes) else { return };
    let mut names = Vec::new();
    for entry in Lines::new(bytes) {
        if let Entry::Line(line) = entry.expect("it was read") {
            names.push(line.name().to_owned());
        }
    }
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let mut written = Vec::new();
    list::remove(bytes, &mut written, &[]).expect("no name is missing");
    assert_eq!(written, bytes, "written as it was read");
    written.clear();
    list::remove(bytes, &mut written, &names).expect("all names are there");
    assert_eq!(List::read(&written[..]).expect("a list").head(), list.head());
});
