// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What is special to a build on OpenSSL: the library is the one of the
//! system, and can be too old.
#![cfg(all(feature = "openssl", not(feature = "aws-lc")))]

mod common;

use scitt::key::PublicKey;
use scitt::{Category, tree};

/// This test passes with every OpenSSL 3. All others need 3.5 or later.
#[test]
fn a_library_that_is_too_old_is_named() {
    let file = common::vectors("keys.json");
    let old = openssl::version::number() < 0x3050_0000;
    for case in common::cases(&file, "keys").iter().chain(common::cases(&file, "rsa_keys")) {
        let read = PublicKey::from_cose_key(&common::bytes(case, "cose_key"));
        if old {
            let error = read.expect_err("the library is too old");
            assert_eq!(error.category(), Category::Unsupported, "the category");
            let text = "unsupported: OpenSSL 3.5 or later is needed";
            assert_eq!(error.to_string(), text, "the reason");
        } else {
            assert!(read.is_ok(), "{}", common::text(case, "name"));
        }
    }
    // Hashes need no new library.
    assert_eq!(tree::root::<tree::TreeError>(0, |_| unreachable!()), Ok(tree::EMPTY_ROOT));
    assert_ne!(tree::leaf_hash(b""), tree::EMPTY_ROOT, "a hash");
}
