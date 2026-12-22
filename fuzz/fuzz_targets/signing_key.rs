// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Private keys from any text, and from any bytes in a PEM block: what is read
//! is written and read again as the same key.
#![no_main]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use scitt::key::KeyType;
use scitt::signer::SigningKey;

fuzz_target!(|bytes: &[u8]| {
    let label = "PRIVATE KEY";
    let base64 = STANDARD.encode(bytes);
    let block = format!("-----BEGIN {label}-----\n{base64}\n-----END {label}-----\n");
    let texts = [std::str::from_utf8(bytes).ok(), Some(block.as_str())];
    for key in texts.into_iter().flatten().filter_map(|text| SigningKey::from_pkcs8_pem(text).ok())
    {
        if let Ok(pem) = key.to_pkcs8_pem() {
            let again = SigningKey::from_pkcs8_pem(pem.as_str()).expect("a written key");
            assert_eq!(again.public_key(), key.public_key(), "written and read again");
        } else {
            // Only a key that can be read without its seed.
            let key_type = key.public_key().key_type();
            assert!(matches!(key_type, KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87));
        }
    }
});
