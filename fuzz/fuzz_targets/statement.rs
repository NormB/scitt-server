// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Statements from any bytes: what is read has one encoding, and its
//! registered form is read again as the same statement.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::statement::{CoseStatement, HashOnlyProfile, Statement};

fuzz_target!(|bytes: &[u8]| {
    // Neither level reads all that the other does: only the second checks the
    // claims, and only there can crit name more than alg.
    if let Ok(statement) = Statement::read(bytes) {
        check(statement.cose(), bytes);
        assert!(!statement.cose().has_tagged_time(), "RFC 8392 leaves that tag out");
        let again = Statement::read(&statement.cose().registered_form());
        assert!(again.is_ok(), "the registered form is a statement");
        let _ = HashOnlyProfile::default().check(&statement);
        let _ = statement.certificates();
        let _ = statement.certificate_binding();
        let _ = statement.hash_envelope();
    }
    if let Ok(cose) = CoseStatement::read(bytes) {
        check(&cose, bytes);
        let _ = cose.claims();
        let _ = cose.hash_envelope();
        let again = CoseStatement::read(&cose.registered_form()).expect("the registered form");
        assert_eq!(again.entry(), cose.entry(), "the entry does not depend on what is unsigned");
        if let Ok(with) = cose.with_receipts(&[b"receipt"]) {
            let with = CoseStatement::read(&with).expect("a statement with a receipt");
            assert_eq!(with.entry(), cose.entry(), "a receipt does not change the entry");
        }
    }
});

fn check(cose: &CoseStatement, bytes: &[u8]) {
    if cose.unprotected().is_empty() {
        assert_eq!(cose.registered_form(), bytes, "a statement has one encoding");
    }
}
