// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Checkpoints, proof files, policies and key lines from any bytes: what is
//! read has one form, and nothing makes the readers panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::checkpoint::{KeyLine, SignedCheckpoint, read_conflict};
use scitt::log_proof::LogProof;
use scitt::policy::Policy;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(signed) = SignedCheckpoint::read(bytes) {
        assert_eq!(signed.to_string().as_bytes(), bytes, "a checkpoint has one form");
        let mut more = signed.clone();
        let _ = more.add_witness_answer(bytes, &[]);
        if let Ok(policy) = Policy::read(b"quorum none") {
            assert!(policy.verify(&signed).is_err(), "no log is trusted");
        }
    }
    if let Ok(proof) = LogProof::read(bytes) {
        assert_eq!(proof.to_string().as_bytes(), bytes, "a proof file has one form");
    }
    if let Some(key) = std::str::from_utf8(bytes).ok().and_then(|text| text.parse::<KeyLine>().ok())
    {
        assert_eq!(key.to_string().as_bytes(), bytes, "a key line has one form");
    }
    if let Ok(size) = read_conflict(bytes) {
        assert_eq!(format!("{size}\n").as_bytes(), bytes, "a size has one form");
    }
    let _ = Policy::read(bytes);
});
