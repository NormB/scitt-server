// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Statements from any bytes: what is read has one encoding, and its
//! registered form is read again as the same statement.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::statement::{CoseStatement, HashOnlyProfile, Statement};

fuzz_target!(|bytes: &[u8]| {
    let Ok(cose) = CoseStatement::read(bytes) else {
        assert!(Statement::read(bytes).is_err(), "the second level is stricter");
        return;
    };
    let form = cose.registered_form();
    if cose.unprotected().is_empty() {
        assert_eq!(form, bytes, "a statement has one encoding");
    }
    // Labels that are no longer in both headers cannot make it fail.
    let again = CoseStatement::read(&form).expect("the registered form is a statement");
    assert_eq!(again.entry(), cose.entry(), "the entry does not depend on what is unsigned");
    if let Ok(statement) = Statement::try_from(cose) {
        let _ = HashOnlyProfile::default().check(&statement);
        let _ = statement.certificates();
        let _ = statement.hash_envelope();
    }
});
