// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Public keys from any bytes: what is read is written and read again as the
//! same key.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::key::PublicKey;

fuzz_target!(|bytes: &[u8]| {
    let pem = std::str::from_utf8(bytes).ok().and_then(|text| PublicKey::from_pem(text).ok());
    let keys = [PublicKey::from_cose_key(bytes).ok(), PublicKey::from_spki(bytes).ok(), pem];
    for key in keys.into_iter().flatten() {
        let again = PublicKey::from_cose_key(&key.to_cose_key()).expect("a written key");
        assert_eq!(again, key, "written and read again");
    }
});
