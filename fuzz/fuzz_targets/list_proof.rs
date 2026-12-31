// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Proofs of lists from any bytes: no wrong one makes the reader panic, and one that is
//! read is the same after it was written.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::list::Proof;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(proof) = Proof::read(bytes) {
        assert_eq!(Proof::read(proof.to_string().as_bytes()), Ok(proof));
    }
});
