// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The vectors of scitt-cose. Section 5.5 of docs/spec.md says where the
//! library refuses more than they do, and why.

use std::path::{Path, PathBuf};

use scitt::key::{KeyType, PublicKey};
use scitt::receipt::{Receipt, TrustedLog};
use scitt::statement::CoseStatement;
use scitt::{Category, ccf};
use scitt_interop::{base64, entries, json, name, read, text, vectors};

/// The verdict on a receipt: the root to which it leads.
fn root_of(receipt: &[u8], entry: &[u8], key: &PublicKey) -> Result<String, Category> {
    let log = TrustedLog::with_key(key.clone());
    let receipt = Receipt::read(receipt).map_err(|error| error.category())?;
    let verified = receipt.verify(entry, &log).map_err(|error| error.category())?;
    Ok(hex::encode(verified.root()))
}

fn pem(path: &Path) -> Result<PublicKey, Category> {
    let text = String::from_utf8(read(path)).expect("a PEM text");
    PublicKey::from_pem(&text).map_err(|error| error.category())
}

/// The folders in a folder, one for each case.
fn folders(folder: &Path) -> Vec<PathBuf> {
    entries(folder).into_iter().filter(|path| path.is_dir()).collect()
}

/// Statements with receipts of a log that uses the entry rule of this library.
#[test]
fn statements_and_their_receipts_have_the_same_verdict() {
    let folders = folders(&vectors("scitt-cose/test-vectors/v1"));
    assert_eq!(folders.len(), 8, "the number of cases");
    for folder in folders {
        let name = name(&folder);
        let expected = json(&folder.join("expected.json"));
        let bytes = read(&folder.join("statement.cose"));
        let statement = CoseStatement::read(&bytes).expect(name);
        let issuer = pem(&folder.join("issuer-key.pub")).expect(name);
        let signed = statement.verify(&issuer);
        assert_eq!(
            Some(signed.is_ok()),
            expected["statement_signature_valid"].as_bool(),
            "{name}: the issuer's signature"
        );
        if let Ok(verified) = signed {
            assert_eq!(verified.payload(), read(&folder.join("payload.bin")), "{name}: payload");
        }
        // The rule holds for the changed statement too: it hashes what is there.
        let entry = hex::encode(statement.entry());
        assert_eq!(entry, text(&expected, "leaf_entry"), "{name}: entry");

        let log = pem(&folder.join("log-key.pub")).expect(name);
        let got = root_of(&read(&folder.join("receipt.cose")), &statement.entry(), &log);
        if name == "valid-ccf-vds2" {
            assert_eq!(got, Err(Category::Unsupported), "{name}: another kind of tree");
            let receipt = ccf::Receipt::read(&read(&folder.join("receipt.cose"))).expect(name);
            let log = TrustedLog::with_key(log).named("127.0.0.1:8000");
            let verified = receipt.verify(&statement.entry(), &log).expect(name);
            assert_eq!(hex::encode(verified.root()), text(&expected, "reconstructed_root"));
            assert_eq!(verified.subject(), Some("scitt.ccf.signature.v1"), "{name}: subject");
            assert_eq!(verified.registered_at(), Some(1_782_496_248), "{name}: time");
        } else if expected["receipt_valid"].as_bool() == Some(true) {
            let root = text(&expected, "reconstructed_root").to_owned();
            assert_eq!(got, Ok(root), "{name}: receipt");
        } else {
            let category = match text(&expected, "failure_code") {
                "TAMPERED_INCLUSION_PATH" => Category::Signature,
                "UNSUPPORTED_VDS" => Category::Unsupported,
                "MALFORMED_INCLUSION_PROOF" => Category::Proof,
                other => panic!("{name}: {other}"),
            };
            assert_eq!(got, Err(category), "{name}: receipt");
        }
    }
}

#[test]
fn receipts_alone_have_the_same_verdict() {
    let folders = folders(&vectors("scitt-cose/test-vectors/receipt-v1"));
    assert_eq!(folders.len(), 18, "the number of cases");
    for folder in folders {
        let name = name(&folder);
        let expected = json(&folder.join("expected.json"));
        let entry = hex::decode(text(&expected, "leaf_entry_hex")).expect("hexadecimal");
        let bytes = read(&folder.join("receipt.cose"));
        // A key that cannot be read, on secp256k1, is a refusal too.
        let result = pem(&folder.join("log-key.pub")).and_then(|key| root_of(&bytes, &entry, &key));
        if expected["ok"].as_bool() == Some(true) {
            assert_eq!(result.as_deref(), Ok(text(&expected, "root")), "{name}");
            let receipt = Receipt::read(&bytes).expect(name);
            let log = TrustedLog::with_key(pem(&folder.join("log-key.pub")).expect(name));
            let verified = receipt.verify(&entry, &log).expect(name);
            assert_eq!(verified.registered_at(), expected["iat"].as_u64(), "{name}: time");
            let position = verified.unproven_position();
            let stated = (Some(position.tree_size), Some(position.leaf_index));
            let expected = (expected["tree_size"].as_u64(), expected["leaf_index"].as_u64());
            assert_eq!(stated, expected, "{name}: position");
        } else {
            assert!(result.is_err(), "{name}: {result:?}");
        }
    }
}

#[test]
fn witness_receipts_have_the_same_verdict() {
    let file = json(&vectors("scitt-cose/test-vectors/cll-receipt/receipt-vectors.json"));
    let entry = hex::decode(text(&file, "entry_hash_hex")).expect("hexadecimal");
    let key = hex::decode(text(&file, "authority_public_key_hex")).expect("hexadecimal");
    let key = PublicKey::from_raw(KeyType::Ed25519, &key).expect("an Ed25519 key");
    let cases = file["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 90, "the number of cases");
    for case in cases {
        let result = root_of(&base64(text(case, "receipt_b64")), &entry, &key);
        assert_eq!(
            Some(result.is_ok()),
            case["accept"].as_bool(),
            "{}: {result:?}, {}",
            text(case, "name"),
            text(case, "why")
        );
    }
}

/// Refused here and accepted there, each for a rule of docs/spec.md.
const REFUSED_HERE: [(&str, Category); 18] = [
    ("float16", Category::Encoding),
    ("float64-shortest", Category::Encoding),
    ("nan16-payload", Category::Encoding),
    ("nan16-keys-twice", Category::Encoding),
    ("undefined", Category::Encoding),
    ("simple-32", Category::Encoding),
    ("keys-simple-and-float", Category::Encoding),
    ("go-only-array-key", Category::Encoding),
    ("go-only-map-key", Category::Encoding),
    ("go-only-null-and-undefined-keys", Category::Encoding),
    ("nested-16", Category::Encoding),
    ("nested-31", Category::Encoding),
    ("outer-unprotected-nested-30", Category::Encoding),
    ("array-131072-protected", Category::Limit),
    ("array-131072-unprotected", Category::Limit),
    ("map-131072-protected", Category::Limit),
    ("map-131072-unprotected", Category::Limit),
    ("outer-unsorted-unprotected", Category::Header),
];

#[test]
fn statement_encodings_have_the_same_verdict_or_a_known_reason() {
    let folder = vectors("scitt-cose/test-vectors/statement-encoding");
    let issuer = pem(&folder.join("issuer-key.pub")).expect("the issuer's key");
    let cases = json(&folder.join("cases.json"));
    let cases = cases.as_array().expect("cases");
    assert_eq!(cases.len(), 69, "the number of cases");
    let mut refused_here = 0;
    for case in cases {
        let name = text(case, "name");
        let bytes = read(&folder.join(format!("{name}.cose")));
        let result = CoseStatement::read(&bytes)
            .and_then(|statement| statement.verify(&issuer).map(|_| ()))
            .map_err(|error| error.category());
        if let Some((_, reason)) = REFUSED_HERE.iter().find(|(refused, _)| *refused == name) {
            assert_eq!(text(case, "python"), "accept", "{name}: they accept it");
            assert_eq!(result, Err(*reason), "{name}: the reason here");
            refused_here += 1;
        } else {
            assert_eq!(result.is_ok(), text(case, "python") == "accept", "{name}: {result:?}");
        }
    }
    assert_eq!(refused_here, REFUSED_HERE.len(), "every exception is needed");
}
