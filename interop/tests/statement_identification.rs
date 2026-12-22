// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The cases of draft-gruszka-scitt-statement-identification. Its references
//! to statements are another scheme than the entry of this library, so two of
//! its four results are compared: whether the candidate is a statement, and
//! whether its signature is valid.

use std::path::PathBuf;

use scitt::Category;
use scitt::key::{KeyType, PublicKey};
use scitt::statement::{CoseStatement, HashAlgorithm};
use scitt_interop::{base64, entries, json, name, text, vectors};

/// Candidates that the draft reads and the library refuses, each for a rule of
/// docs/spec.md.
const REFUSED_HERE: [(&str, Category); 7] = [
    // Each statement has one encoding.
    ("C12", Category::Encoding),
    ("C42", Category::Encoding),
    ("C43", Category::Encoding),
    ("C45", Category::Encoding),
    ("C48", Category::Encoding),
    // Without tag 18 it is no statement. The draft still checks its signature.
    ("C9", Category::Encoding),
    // A statement names its algorithm.
    ("C33", Category::Header),
];

/// Other results for the signature.
const OTHER_VERDICT: [(&str, Option<bool>); 3] = [
    // Signed with external data, which RFC 9943 does not have.
    ("C7", Some(false)),
    ("C22", Some(false)),
    // R is the neutral element. The equation of RFC 8032 holds, and only the
    // holder of the key can make such a signature. The draft refuses it by a
    // rule of its own.
    ("C19", Some(true)),
];

fn verdict(
    candidate: &[u8],
    payload: Option<&[u8]>,
    key: &PublicKey,
) -> Result<Option<bool>, Category> {
    let statement = CoseStatement::read(candidate).map_err(|error| error.category())?;
    if statement.payload().is_some() {
        return Ok(Some(statement.verify(key).is_ok()));
    }
    // Without the payload there is nothing to check a signature over.
    Ok(payload.map(|payload| statement.verify_detached(key, payload).is_ok()))
}

fn cases() -> Vec<PathBuf> {
    let folder = "statement-identification/interop/scitt-statement-identification-04/cases";
    let cases = entries(&vectors(folder));
    assert_eq!(cases.len(), 54, "the number of cases");
    cases
}

#[test]
fn candidates_have_the_same_verdict_or_a_known_reason() {
    let positive = serde_json::json!({ "is_scitt": true, "sig_valid": true });
    for path in cases() {
        let name = name(&path);
        let case = json(&path);
        let inputs = &case["inputs"];
        let key = base64(text(&inputs["stated_key"]["public_key"], "base64"));
        let key = PublicKey::from_raw(KeyType::Ed25519, &key).expect("an Ed25519 key");
        let payload = &inputs["detached_payload"];
        let payload = payload.is_object().then(|| base64(text(payload, "base64")));
        let candidate = base64(text(&inputs["candidate"], "base64"));
        let got = verdict(&candidate, payload.as_deref(), &key);
        let expected = &case["expected"];
        // C15 names a scheme for references that is not defined. Its candidate
        // is the one of C1.
        let expected = if expected.is_object() { expected } else { &positive };
        if let Some((_, reason)) = REFUSED_HERE.iter().find(|(refused, _)| *refused == name) {
            assert_eq!(expected["sig_valid"].as_bool(), Some(true), "{name}: they accept it");
            assert_eq!(got, Err(*reason), "{name}: the reason here");
        } else if expected["is_scitt"].as_bool() == Some(false) {
            assert!(got.is_err(), "{name}: not a statement, but {got:?}");
        } else if let Some((_, other)) = OTHER_VERDICT.iter().find(|(other, _)| *other == name) {
            assert_ne!(expected["sig_valid"].as_bool(), *other, "{name}: the exception is needed");
            assert_eq!(got, Ok(*other), "{name}: the verdict here");
        } else {
            assert_eq!(got, Ok(expected["sig_valid"].as_bool()), "{name}: the signature");
        }
    }
}

/// Where, the old bytes, and the new ones.
type Change = (usize, &'static [u8], &'static [u8]);

/// C57 to C61, which are in the draft (-07) and not in the files: parts of
/// statement 01 in indefinite length. The draft reads them, the library
/// refuses them. Each change is given as in the draft: where, the old bytes,
/// the new ones.
#[test]
fn indefinite_lengths_are_refused() {
    let first = cases().into_iter().find(|path| name(path) == "C1").expect("C1");
    let original = base64(text(&json(&first)["inputs"]["candidate"], "base64"));
    let changes: [(&str, &[Change], &str); 5] = [
        (
            "C57",
            &[(1, b"\x84", b"\x9f"), (329, b"\x04", b"\x04\xff")],
            "b302bbccbf9958853803d179a3f9227cdc49e14a32af39a1ecdc53d85f5eae26",
        ),
        (
            "C58",
            &[(127, b"\xa0", b"\xbf\xff")],
            "05b43d063a28d7635672a208335d8d4fca01b41f49d5608b125724d32d703c72",
        ),
        (
            "C59",
            &[(2, b"\x58\x7b\xa4", b"\x5f\x41\xa4\x58\x7a"), (127, b"\xa0", b"\xff\xa0")],
            "95281e91529c8a5e7ff3412dfb081a5b78356323e0276404bd30331fc66a295e",
        ),
        (
            "C60",
            &[(128, b"\x58\x86\x7b", b"\x5f\x41\x7b\x58\x85"), (264, b"\x58", b"\xff\x58")],
            "c787fbdf689fa5261994863d0f13636145c72bba6fa0fb0eab310a57a3352d26",
        ),
        (
            "C61",
            &[
                (264, b"\x58\x40", b"\x5f\x58\x20"),
                (298, b"\xf4", b"\x58\x20\xf4"),
                (329, b"\x04", b"\x04\xff"),
            ],
            "e9efab123ee94f12fa216cc9a15494bb75adcbf8877972120ef42e5f5f650ab8",
        ),
    ];
    for (name, changes, hash) in changes {
        let mut candidate = original.clone();
        // From the end, so that the places before stay where they are.
        for (at, old, new) in changes.iter().rev() {
            let replaced: Vec<u8> =
                candidate.splice(*at..at + old.len(), new.iter().copied()).collect();
            assert_eq!(replaced, *old, "{name}: the bytes at {at}");
        }
        let got = hex::encode(HashAlgorithm::Sha256.digest(&candidate));
        assert_eq!(got, hash, "{name}: the candidate of the draft");
        let read = CoseStatement::read(&candidate).map_err(|error| error.category());
        assert_eq!(read, Err(Category::Encoding), "{name}");
    }
}
