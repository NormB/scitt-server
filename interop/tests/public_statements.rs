// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The statements that others have published: the example of the SCITT working
//! group, and the samples of scitt-ccf-ledger, scitt-verifier and `CoseSignTool`.
//! Section 3.9 of docs/spec.md says why some of them are refused.

use std::path::{Path, PathBuf};

use scitt::key::PublicKey;
use scitt::receipt::TrustedLog;
use scitt::statement::{CoseStatement, Statement};
use scitt::{Category, ccf};
use scitt_interop::{entries, name, read, vectors};

/// The first item of `der`, its content, and what follows it.
fn item(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (len, head) = match der[1] {
        short @ 0..=0x7f => (usize::from(short), 2),
        long => {
            let count = usize::from(long & 0x7f);
            let len = der[2..2 + count].iter().fold(0, |len, byte| len << 8 | usize::from(*byte));
            (len, 2 + count)
        }
    };
    (&der[..head + len], &der[head..head + len], &der[head + len..])
}

/// The public key in a certificate. The certificate itself is not checked.
fn key_of(certificate: &[u8]) -> PublicKey {
    let (_, certificate, _) = item(certificate);
    let (_, mut rest, _) = item(certificate);
    // Version, number, signature algorithm, issuer, validity and subject.
    for _ in 0..6 {
        (_, _, rest) = item(rest);
    }
    PublicKey::from_spki(item(rest).0).expect("a key that is supported")
}

/// What becomes of a file at the two levels.
#[derive(Debug, PartialEq)]
enum Verdict {
    /// Not read at the COSE level either.
    Refused(Category),
    /// The signature verifies under the key of its first certificate. At the
    /// SCITT level it is a statement, or is refused for this.
    Verifies(i64, Result<(), Category>),
    /// As `Verifies`, and its time is in a tag.
    Tagged(i64),
    /// It is read, and the signature is wrong.
    WrongSignature,
}

fn verdict(path: &Path) -> Verdict {
    let bytes = read(path);
    let statement = match CoseStatement::read(&bytes) {
        Ok(statement) => statement,
        Err(error) => return Verdict::Refused(error.category()),
    };
    let level = Statement::read(&bytes).map(|_| ()).map_err(|error| error.category());
    let certificate = match statement.protected().get(33) {
        Some(scitt::cbor::Value::Bytes(only)) => only,
        Some(scitt::cbor::Value::Array(chain)) => match &chain[0] {
            scitt::cbor::Value::Bytes(first) => first,
            other => panic!("{other:?}"),
        },
        other => panic!("{}: {other:?}", path.display()),
    };
    match statement.verify(&key_of(certificate)) {
        Ok(_) if statement.has_tagged_time() => {
            assert_eq!(level, Err(Category::Claims), "a tagged time is not registered");
            Verdict::Tagged(statement.algorithm_number())
        }
        Ok(_) => Verdict::Verifies(statement.algorithm_number(), level),
        Err(error) => {
            assert_eq!(error.category(), Category::Signature, "{}", path.display());
            Verdict::WrongSignature
        }
    }
}

fn statements(folder: &str) -> Vec<PathBuf> {
    let is_statement =
        |path: &PathBuf| path.extension().is_some_and(|end| end == "cose" || end == "scitt");
    entries(&vectors(folder)).into_iter().filter(is_statement).collect()
}

#[test]
fn published_statements_have_the_verdicts_of_the_specification() {
    use Verdict::{Refused, Tagged, Verifies, WrongSignature};
    let folders = [
        "wg-examples/signed-statements",
        "wg-examples/transparent-statements",
        "ccf-ledger/test/payloads",
        "ccf-ledger/test/transparent_statements",
        "ccf-ledger/test/transparent_statements/esrp-cts-cp",
        "scitt-verifier/corpus/fixtures",
        "cose-sign-tool/CoseSignTool.Tests/TestData",
    ];
    let mut found = Vec::new();
    for path in folders.into_iter().flat_map(statements) {
        found.push((name(&path).to_owned(), verdict(&path)));
    }
    let expected = [
        ("cose-hash-envelope-0", Tagged(-38)),
        ("cose-hash-envelope-0-with-microsoft-mst-and-datatrails-mmr-receipts", Tagged(-38)),
        ("cose-hash-envelope-0-with-microsoft-mst-receipt", Tagged(-38)),
        ("cosesign1tool-scitt-a3be7e5", Verifies(-7, Ok(()))),
        // Their key is in a header of their own, which crit names.
        ("css-attested-cosesign1-20250617", Refused(Category::Critical)),
        ("css-attested-cosesign1-20250812", Refused(Category::Critical)),
        ("css-attested-cosesign1-20250925", Refused(Category::Critical)),
        ("css-attested-cosesign1-20260302", Refused(Category::Critical)),
        ("cts-hashv-cwtclaims-b64url", Tagged(-37)),
        ("manifest.spdx.json.sha384.digest", Tagged(-38)),
        ("proofbundle-s0-hash-envelope", Verifies(-7, Ok(()))),
        // Lengths that are not in their shortest form.
        ("proofbundle-s1-hash-envelope-wide-signature-length", Refused(Category::Encoding)),
        ("proofbundle-s2-hash-envelope-wide-payload-length", Refused(Category::Encoding)),
        ("proofbundle-s3-hash-envelope-wide-protected-length", Refused(Category::Encoding)),
        ("uvm_0.2.10", Tagged(-38)),
        ("1227.572226", Verifies(-35, Ok(()))),
        ("appended-receipt", Verifies(-37, Ok(()))),
        ("cbor-header", Verifies(-7, Ok(()))),
        ("hash-envelope", Verifies(-7, Ok(()))),
        ("hostile-subject", WrongSignature),
        // A whole COSE_Sign1 with its tag is a value in a header.
        ("nested-sign1", Refused(Category::Encoding)),
        ("payload-tampered", WrongSignature),
        // Changed is the receipt, not what the issuer signed.
        ("tampered-statement", Verifies(-37, Ok(()))),
        ("transparent-statement", Verifies(-37, Ok(()))),
        // Made before RFC 9943: no CWT claims.
        ("UnitTestSignatureWithCRL", Verifies(-37, Err(Category::Claims))),
    ];
    let expected: Vec<_> = expected.map(|(name, verdict)| (name.to_owned(), verdict)).into();
    assert_eq!(found, expected, "{found:#?}");
}

/// The receipts change nothing about the statement of the working group, and a
/// public receipt of Microsoft's service is one for the entry of this library.
#[test]
fn published_receipts_belong_to_the_entries() {
    let read_statement = |path: &str| {
        CoseStatement::read(&read(&vectors(path))).unwrap_or_else(|error| panic!("{path}: {error}"))
    };
    let alone = read_statement("wg-examples/signed-statements/cose-hash-envelope-0.scitt");
    let folder = "wg-examples/transparent-statements/cose-hash-envelope-0-with-microsoft-mst";
    for (end, count) in [("-receipt.scitt", 1), ("-and-datatrails-mmr-receipts.scitt", 2)] {
        let transparent = read_statement(&format!("{folder}{end}"));
        assert_eq!(transparent.receipts().expect("receipts").len(), count, "{end}");
        assert_eq!(transparent.entry(), alone.entry(), "{end}: the entry");
    }

    let folder = "ccf-ledger/test/transparent_statements/esrp-cts-cp/1227.572226";
    let statement = read_statement(&format!("{folder}.cose"));
    // A key set with one key.
    let keys = read(&vectors(&format!("{folder}.scitt-keys.cbor")));
    assert_eq!(keys[0], 0x81, "one key");
    let log = TrustedLog::with_key(PublicKey::from_cose_key(&keys[1..]).expect("a key"));
    let receipts = statement.receipts().expect("receipts");
    let receipt = ccf::Receipt::read(receipts[0]).expect("a receipt");
    let verified = receipt.verify(&statement.entry(), &log).expect("a registered statement");
    assert_eq!(verified.log_name(), Some("esrp-cts-cp.confidential-ledger.azure.com"));
    assert!(receipt.verify(&alone.entry(), &log).is_err(), "not for another statement");
}
