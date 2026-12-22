// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Receipts against docs/vectors/receipt.json, and the rules of docs/spec.md,
//! section 5, that no vector covers.

mod common;

use common::{ALGORITHMS, Signer, bytes, cases, key_pair, text, vector_key, vectors};
use proptest::prelude::*;
use scitt::Category;
use scitt::key::{Algorithm, PublicKey};
use scitt::receipt::{InclusionProof, LogClaims, Receipt, TrustedLog, UnsignedReceipt};
use scitt::statement::{CoseStatement, Draft, HashAlgorithm};
use scitt::tree::{self, Hash, TreeError};

const LOG: &str = "https://log.example";
const CLAIMS: LogClaims<'static> = LogClaims::new(LOG, "urn:example:1", 1_798_000_100);

fn category<T>(result: Result<T, scitt::Error>) -> Option<Category> {
    result.err().map(|error| error.category())
}

/// The verdict on a receipt: `None` if it is valid.
fn verdict(bytes: &[u8], entry: &[u8], log: &TrustedLog) -> Option<Category> {
    category(Receipt::read(bytes).and_then(|receipt| receipt.verify(entry, log).map(|_| ())))
}

/// `count` entries, and the proof of one of them.
fn proof(count: u64, index: u64) -> (Hash, InclusionProof) {
    let entries: Vec<Hash> = (0..count).map(|n| tree::leaf_hash(&n.to_be_bytes())).collect();
    let leaves: Vec<Hash> = entries.iter().map(|entry| tree::leaf_hash(entry)).collect();
    let path = tree::inclusion_proof(index, count, tree::from_leaves(&leaves));
    let path = path.unwrap_or_else(|error: TreeError| panic!("{error}"));
    (entries[usize::try_from(index).expect("small")], InclusionProof::new(index, count, path))
}

/// A receipt for entry 2 of 5, signed by `signer`.
fn receipt(signer: &Signer, key: &PublicKey, algorithm: Algorithm) -> (Hash, Vec<u8>) {
    let (entry, proof) = proof(5, 2);
    let unsigned = UnsignedReceipt::new(&entry, &proof, &CLAIMS, key, algorithm);
    let unsigned = unsigned.expect("a receipt");
    let signature = signer.sign(&unsigned.to_be_signed());
    (entry, unsigned.finish(&signature).expect("the length of the algorithm"))
}

#[test]
fn accepted_vectors_verify_and_show_what_is_proven() {
    let file = vectors("receipt.json");
    for case in cases(&file, "accept") {
        let name = text(case, "name");
        let entry = bytes(case, "entry");
        let log = TrustedLog::with_key(vector_key(text(case, "key")));
        let receipt = Receipt::read(&bytes(case, "receipt")).expect(name);
        let verified = receipt.verify(&entry, &log).expect(name);
        assert_eq!(verified.root().as_slice(), bytes(case, "root"), "{name}: root");
        let position = verified.unproven_position();
        assert_eq!(Some(position.tree_size), case["stated_size"].as_u64(), "{name}: size");
        assert_eq!(Some(position.leaf_index), case["stated_index"].as_u64(), "{name}: index");
        assert_eq!(*verified.key(), vector_key(text(case, "key")), "{name}: key");
        let named = !matches!(name, "no-claims" | "iat-only");
        assert_eq!(verified.log_name(), named.then_some(LOG), "{name}: log");
        assert_eq!(verified.subject().is_some(), named, "{name}: subject");
        assert_eq!(verified.registered_at().is_some(), name != "no-claims", "{name}: time");
    }
}

#[test]
fn rejected_vectors_have_their_category() {
    let file = vectors("receipt.json");
    let entry = bytes(&file, "entry");
    for case in cases(&file, "reject") {
        let log = TrustedLog::with_key(vector_key(text(case, "key")));
        let got = verdict(&bytes(case, "receipt"), &entry, &log);
        let expected = text(case, "error");
        assert_eq!(got.map(Category::as_str), Some(expected), "{}", text(case, "name"));
    }
}

/// The receipt that is written from the parts of a vector is the vector, with
/// its signature.
#[test]
fn a_written_receipt_is_that_of_the_vector() {
    let file = vectors("receipt.json");
    let entry = bytes(&file, "entry");
    for (name, algorithm) in [("es256", Algorithm::Es256), ("ed25519", Algorithm::Ed25519)] {
        let case = cases(&file, "accept").iter().find(|case| text(case, "name") == name);
        let case = case.expect("the case");
        let key = vector_key(text(case, "key"));
        let expected = bytes(case, "receipt");
        let read = Receipt::read(&expected).expect(name);
        let verified = read.verify(&entry, &TrustedLog::with_key(key.clone())).expect(name);
        let claims = LogClaims::new(
            verified.log_name().expect("a log"),
            verified.subject().expect("a subject"),
            verified.registered_at().expect("a time"),
        );
        let proof = verified.unproven_position();
        let unsigned = UnsignedReceipt::new(&entry, proof, &claims, &key, algorithm).expect(name);
        let written = unsigned.finish(&expected[expected.len() - 64..]);
        assert_eq!(written, Ok(expected), "{name}");
    }
}

/// Statement and receipt can be signed with different algorithms: a classic
/// one with one against quantum computers, and the reverse.
#[test]
fn every_statement_algorithm_goes_with_every_receipt_algorithm() {
    let pairs = ALGORITHMS.map(|algorithm| (algorithm, key_pair(algorithm)));
    let hash = HashAlgorithm::Sha256;
    for (of_statement, (issuer, issuer_key)) in &pairs {
        let draft = Draft::hash_envelope("https://issuer.example", "urn:x:1", hash, &[1; 32]);
        let unsigned = draft.expect("a digest").key(issuer_key).prepare(*of_statement);
        let unsigned = unsigned.expect("a statement");
        let bytes = unsigned.finish(&issuer.sign(&unsigned.to_be_signed())).expect("signed");
        let statement = CoseStatement::read(&bytes).expect("a statement");
        for (of_receipt, (log, log_key)) in &pairs {
            let what = format!("{of_statement:?} statement, {of_receipt:?} receipt");
            let proof = InclusionProof::new(0, 2, vec![[9; 32]]);
            let entry = statement.entry();
            let unsigned = UnsignedReceipt::new(&entry, &proof, &CLAIMS, log_key, *of_receipt);
            let unsigned = unsigned.expect(&what);
            let receipt = unsigned.finish(&log.sign(&unsigned.to_be_signed())).expect(&what);

            let transparent = statement.with_receipts(&[&receipt]).expect(&what);
            let transparent = CoseStatement::read(&transparent).expect(&what);
            assert_eq!(transparent.verify(issuer_key), Ok(()), "{what}: statement");
            assert_eq!(transparent.entry(), entry, "{what}: the entry stays");
            let found = transparent.receipts().expect(&what);
            assert_eq!(found, [receipt.as_slice()], "{what}: the receipt is attached");
            let trusted = TrustedLog::with_key(log_key.clone()).named(LOG);
            assert_eq!(verdict(found[0], &entry, &trusted), None, "{what}: receipt");
            if log_key.key_type() != issuer_key.key_type() {
                let wrong = TrustedLog::with_key(issuer_key.clone());
                let got = verdict(found[0], &entry, &wrong);
                assert_eq!(got, Some(Category::Key), "{what}: the issuer's key");
            }
        }
    }
}

#[test]
fn receipts_are_added_and_the_rest_stays() {
    let file = vectors("statement.json");
    let case = &cases(&file, "accept")[0];
    let original = bytes(case, "statement");
    let read = |bytes: &[u8]| CoseStatement::read(bytes).expect("a statement");
    let statement = read(&original);
    assert_eq!(statement.receipts(), Ok(vec![]), "there are none");
    assert_eq!(statement.with_receipts(&[]), Ok(original.clone()), "none are added");
    let one = read(&statement.with_receipts(&[b"1"]).expect("no receipts yet"));
    let three = read(&one.with_receipts(&[b"2", b"3"]).expect("one receipt"));
    assert_eq!(three.receipts(), Ok(vec![&b"1"[..], b"2", b"3"]), "the older one is first");
    assert_eq!(three.registered_form(), original, "nothing that is signed changes");

    // {"a": 0, 99: 0}, not in order.
    let at = original.windows(3).position(|part| part == [0xa0, 0x58, 32]).expect("a0");
    let headers = |map: &[u8]| read(&[&original[..at], map, &original[at + 1..]].concat());
    let other = headers(b"\xa2\x61a\x00\x18\x63\x00");
    let added = other.with_receipts(&[b"1"]).expect("no receipts yet");
    let expected = b"\xa3\x18\x63\x00\x19\x01\x8a\x81\x411\x61a\x00";
    assert_eq!(added[at..at + expected.len()], expected[..], "other headers stay, in order");

    for (what, map) in [
        ("an empty array", &b"\xa1\x19\x01\x8a\x80"[..]),
        ("a text", b"\xa1\x19\x01\x8a\x81\x61r"),
        ("a byte string", b"\xa1\x19\x01\x8a\x41r"),
    ] {
        let wrong = headers(map);
        assert_eq!(category(wrong.receipts()), Some(Category::Header), "{what}");
        assert_eq!(category(wrong.with_receipts(&[])), Some(Category::Header), "{what}: added");
    }
}

#[test]
fn the_kid_chooses_among_several_keys() {
    let (signer, key) = key_pair(Algorithm::Es256);
    let (_, other) = key_pair(Algorithm::Es256);
    let (_, pq) = key_pair(Algorithm::MlDsa65);
    let (entry, bytes) = receipt(&signer, &key, Algorithm::Es256);
    let with = |keys: &[&PublicKey]| {
        let keys = keys.iter().map(|key| (*key).clone()).collect();
        verdict(&bytes, &entry, &TrustedLog::with_keys(keys))
    };
    assert_eq!(with(&[&other, &pq, &key]), None, "the key is among them");
    assert_eq!(with(&[&other, &pq]), Some(Category::Key), "no key with this kid");
    assert_eq!(with(&[]), Some(Category::Key), "no key at all");

    // Two other keys that claim the kid of the receipt.
    let claimed = |key: &PublicKey| {
        let bare = key.to_cose_key();
        let kid = [&[0x02, 0x58, 32][..], &signer_id(&bytes)].concat();
        let count = bare[0] + 1;
        let cose_key = [&[count, 0x01, bare[2]][..], &kid, &bare[3..]].concat();
        PublicKey::from_cose_key(&cose_key).expect("a COSE key")
    };
    let (false_key, false_pq) = (claimed(&other), claimed(&pq));
    assert_eq!(with(&[&false_key]), Some(Category::Signature), "another key with the kid");
    assert_eq!(with(&[&false_pq]), Some(Category::Key), "a key of another type with the kid");
    assert_eq!(with(&[&false_key, &false_pq, &key]), None, "all keys with the kid are tried");

    // A single key is used whatever the kid is.
    let renamed = claimed(&key);
    assert_eq!(verdict(&bytes, &entry, &TrustedLog::with_key(renamed)), None, "one key");
    let file = vectors("receipt.json");
    let first = &cases(&file, "accept")[0];
    let key = vector_key(text(first, "key"));
    let by_id = TrustedLog::with_keys(vec![key]);
    let got = verdict(&common::bytes(first, "receipt"), &common::bytes(&file, "entry"), &by_id);
    assert_eq!(got, None, "the vector's kid is the thumbprint");
}

/// The `kid` of a receipt written here: 32 bytes after the header's `alg`.
fn signer_id(receipt: &[u8]) -> Vec<u8> {
    let at = receipt.windows(3).position(|part| part == [0x04, 0x58, 32]).expect("a kid");
    receipt[at + 3..at + 35].to_vec()
}

#[test]
fn the_name_of_the_log_counts_if_it_is_given() {
    let (signer, key) = key_pair(Algorithm::Ed25519);
    let (entry, bytes) = receipt(&signer, &key, Algorithm::Ed25519);
    let log = || TrustedLog::with_key(key.clone());
    assert_eq!(verdict(&bytes, &entry, &log().named(LOG)), None, "its name");
    let other = log().named("https://log.example/");
    assert_eq!(verdict(&bytes, &entry, &other), Some(Category::Issuer), "one byte more");
    let file = vectors("receipt.json");
    let bare = cases(&file, "accept").iter().find(|case| text(case, "name") == "no-claims");
    let bare = common::bytes(bare.expect("the case"), "receipt");
    let log = TrustedLog::with_key(vector_key("receipt-p256")).named(LOG);
    let got = verdict(&bare, &common::bytes(&file, "entry"), &log);
    assert_eq!(got, Some(Category::Issuer), "a receipt without a name");
}

#[test]
fn a_receipt_that_cannot_be_written_is_refused() {
    let (_, key) = key_pair(Algorithm::Es256);
    let write = |proof: &InclusionProof, claims: &LogClaims<'_>, algorithm| {
        category(UnsignedReceipt::new(&[0; 32], proof, claims, &key, algorithm))
    };
    let es256 = Algorithm::Es256;
    let (_, good) = proof(5, 2);
    assert_eq!(write(&good, &CLAIMS, es256), None, "a receipt");
    let single = InclusionProof::new(0, 1, vec![]);
    assert_eq!(write(&single, &CLAIMS, es256), Some(Category::Proof), "one entry");
    let short = InclusionProof::new(2, 5, good.path[1..].to_vec());
    assert_eq!(write(&short, &CLAIMS, es256), Some(Category::Proof), "a short path");
    let large = InclusionProof::new(0, u64::MAX, vec![]);
    assert_eq!(write(&large, &CLAIMS, es256), Some(Category::Proof), "a large tree");
    for claims in
        [LogClaims::new("", "s", 0), LogClaims::new(LOG, "", 0), LogClaims::new(LOG, "s", 1 << 63)]
    {
        assert_eq!(write(&good, &claims, es256), Some(Category::Claims), "{claims:?}");
    }
    assert_eq!(write(&good, &CLAIMS, Algorithm::MlDsa65), Some(Category::Key), "ML-DSA-65");
    let deprecated = write(&good, &CLAIMS, Algorithm::EdDsa);
    assert_eq!(deprecated, Some(Category::Unsupported), "EdDSA, -8");
    let unsigned = UnsignedReceipt::new(&[0; 32], &good, &CLAIMS, &key, es256).expect("one");
    assert_eq!(category(unsigned.finish(&[0; 70])), Some(Category::Signature), "a DER signature");
}

/// A receipt with the protected header {1: -7, 395: 1} and more.
fn parts(count: u8, protected: &str, unprotected: &str) -> Vec<u8> {
    let protected = format!("{:02x}012619018b01{protected}", 0xa2 + count);
    let len = protected.len() / 2;
    let bytes = format!("d28458{len:02x}{protected}{unprotected}f64100");
    hex::decode(bytes).expect("hexadecimal")
}

#[test]
fn wrong_headers_are_refused() {
    // Label 99 with a text makes the header long enough for a length byte.
    let pad = &format!("18637820{}", "61".repeat(32));
    let read = |count, protected: &str, unprotected: &str| {
        category(Receipt::read(&parts(count, protected, unprotected)))
    };
    // [2, 0, [32 bytes]]
    let one = &format!("5826830200815820{}", "00".repeat(32));
    let proofs = |count: u8, proof: &str| {
        format!("a119018ca120{:02x}{}", 0x80 + count, proof.repeat(usize::from(count)))
    };
    assert_eq!(read(1, pad, &proofs(1, one)), None, "the parts make a receipt");
    assert_eq!(read(1, pad, &proofs(16, one)), None, "16 proofs");
    assert_eq!(read(1, pad, &proofs(17, one)), Some(Category::Limit), "17 proofs");
    for (what, proof) in [
        ("a negative size", "832000814100"),
        ("a negative index", "830220814100"),
        ("a text in the path", "830200816161"),
        ("a path that is no array", "8302004100"),
        ("two parts", "820200"),
        ("four parts", "8402008000"),
        ("a map", "a0"),
    ] {
        let wrapped = format!("{:02x}{proof}", 0x40 + proof.len() / 2);
        let got = read(1, pad, &proofs(1, &wrapped));
        assert_eq!(got, Some(Category::Proof), "{what}");
    }
    for (what, unprotected) in [
        ("no header", "a0"),
        ("an array", "a119018c80"),
        ("no inclusion proofs", "a119018ca0"),
        ("only consistency proofs", "a119018ca1218140"),
    ] {
        let expected = match what {
            "no header" | "an array" => Category::Header,
            _ => Category::Proof,
        };
        assert_eq!(read(1, pad, unprotected), Some(expected), "vdp: {what}");
    }
    for (what, more, expected) in [
        ("claims as an array", "0f80", Category::Claims),
        ("a subject in bytes", "0fa10240", Category::Claims),
        ("a time before 1970", "0fa10620", Category::Claims),
        ("a time as text", "0fa1066161", Category::Claims),
        ("crit with kid", "028104044131", Category::Critical),
    ] {
        let count = if what == "crit with kid" { 3 } else { 2 };
        let more = format!("{pad}{more}");
        assert_eq!(read(count, &more, &proofs(1, one)), Some(expected), "{what}");
    }
    let crit = format!("{pad}02820119018b");
    assert_eq!(read(2, &crit, &proofs(1, one)), None, "crit with alg and vds");
    let long = Receipt::read(&vec![0; 65_537]);
    assert_eq!(category(long), Some(Category::Limit), "65,537 bytes");
}

proptest! {
    /// A changed bit in what is signed makes the receipt fail. One in the
    /// unprotected header can only change the stated position.
    #[test]
    fn a_changed_receipt_fails_or_states_another_position(
        at in any::<prop::sample::Index>(), bit in 0..8_u32,
    ) {
        let file = vectors("receipt.json");
        let entry = bytes(&file, "entry");
        let case = &cases(&file, "accept")[0];
        let log = TrustedLog::with_key(vector_key(text(case, "key")));
        let original = bytes(case, "receipt");
        let mut changed = original.clone();
        let at = at.index(changed.len());
        changed[at] ^= 1 << bit;
        let original = Receipt::read(&original).expect("a receipt");
        let original = original.verify(&entry, &log).expect("a valid receipt");
        let Ok(receipt) = Receipt::read(&changed) else { return Ok(()) };
        if let Ok(verified) = receipt.verify(&entry, &log) {
            prop_assert_eq!(verified.root(), original.root(), "bit {} of byte {}", bit, at);
            prop_assert_eq!(verified.log_name(), original.log_name(), "the log is signed");
            prop_assert_eq!(verified.subject(), original.subject(), "the subject is signed");
            prop_assert_eq!(verified.registered_at(), original.registered_at(), "the time is");
            prop_assert_ne!(
                verified.unproven_position(), original.unproven_position(),
                "only the position is unsigned"
            );
        }
    }

    #[test]
    fn no_input_panics(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Receipt::read(&bytes);
    }
}
