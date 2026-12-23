// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Receipts of scitt-ccf-ledger from any bytes: no receipt verifies that the fixed key did not
//! sign, and none makes the check panic.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use scitt::ccf::Receipt;
use scitt::key::{KeyType, PublicKey};
use scitt::receipt::TrustedLog;

/// The Ed25519 key of RFC 8410 section 10.1.
static LOG: LazyLock<TrustedLog> = LazyLock::new(|| {
    let raw = b"\x19\xbf\x44\x09\x69\x84\xcd\xfe\x85\x41\xba\xc1\x67\xdc\x3b\x96\
                \xc8\x50\x86\xaa\x30\xb6\xb6\xcb\x0c\x5c\x38\xad\x70\x31\x66\xe1";
    TrustedLog::with_key(PublicKey::from_raw(KeyType::Ed25519, raw).expect("a key"))
});

fuzz_target!(|bytes: &[u8]| {
    if let Ok(receipt) = Receipt::read(bytes) {
        assert!(receipt.verify(&[0; 32], &LOG).is_err(), "nobody signed this");
    }
});
