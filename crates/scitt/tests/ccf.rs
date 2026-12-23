// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Receipts of scitt-ccf-ledger against docs/vectors/ccf.json, and the rules of
//! docs/spec.md, section 5.4, that no vector covers. Receipts that the service
//! itself made are in interop/.
#![cfg(feature = "experimental-ccf")]

mod common;

use aws_lc_rs::digest::{SHA256, digest};
use common::{ALGORITHMS, Signer, bytes, cases, key_pair, vector_key, vectors};
use proptest::prelude::*;
use scitt::Category;
use scitt::ccf::Receipt;
use scitt::key::{Algorithm, PublicKey};
use scitt::receipt::TrustedLog;
use scitt::statement::{Draft, HashAlgorithm, Statement};
use scitt::tree::Hash;

fn sha256(parts: &[&[u8]]) -> Hash {
    digest(&SHA256, &parts.concat()).as_ref().try_into().expect("32 bytes")
}

/// The first byte or bytes of a CBOR item.
fn head(major: u8, argument: usize) -> Vec<u8> {
    let major = major << 5;
    match u16::try_from(argument).expect("a short item") {
        short @ 0..24 => vec![major | u8::try_from(short).expect("a digit")],
        byte @ 24..256 => vec![major | 0x18, u8::try_from(byte).expect("a byte")],
        two => [&[major | 0x19][..], &two.to_be_bytes()].concat(),
    }
}

fn byte_string(bytes: &[u8]) -> Vec<u8> {
    [head(2, bytes.len()), bytes.to_vec()].concat()
}

fn text(text: &str) -> Vec<u8> {
    [head(3, text.len()), text.as_bytes().to_vec()].concat()
}

fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len()), items.concat()].concat()
}

/// A leaf and its neighbours, as they are in a proof.
#[derive(Clone)]
struct Proof {
    transaction: Vec<u8>,
    evidence: String,
    entry: Vec<u8>,
    path: Vec<(bool, Vec<u8>)>,
}

impl Proof {
    fn new(entry: &Hash) -> Self {
        let path = vec![(true, vec![1; 32]), (false, vec![2; 32]), (true, vec![3; 32])];
        Self {
            transaction: vec![9; 32],
            evidence: "ce:2.18:ab".into(),
            entry: entry.to_vec(),
            path,
        }
    }

    /// The root, as the draft computes it, whatever the lengths are.
    fn root(&self) -> Hash {
        let evidence = sha256(&[self.evidence.as_bytes()]);
        let mut node = sha256(&[&self.transaction, &evidence, &self.entry]);
        for (left, neighbour) in &self.path {
            node = if *left { sha256(&[neighbour, &node]) } else { sha256(&[&node, neighbour]) };
        }
        node
    }

    fn encode(&self) -> Vec<u8> {
        let leaf = [byte_string(&self.transaction), text(&self.evidence), byte_string(&self.entry)];
        let step = |(left, hash): &(bool, Vec<u8>)| {
            array(&[vec![0xf4 + u8::from(*left)], byte_string(hash)])
        };
        let path: Vec<Vec<u8>> = self.path.iter().map(step).collect();
        [vec![0xa2, 0x01], array(&leaf), vec![0x02], array(&path)].concat()
    }
}

/// `{1: alg, 4: 'k', 15: {1: "ccf", 2: "s", 6: 7}, 395: vds, "ccf.v1": {"txid": "2.18"}}`
fn protected(algorithm: Algorithm, vds: u8) -> Vec<u8> {
    let number = usize::try_from(-1 - algorithm.number()).expect("a negative number");
    [
        vec![0xa5, 0x01],
        head(1, number),
        b"\x04\x41k\x0f\xa3\x01\x63ccf\x02\x61s\x06\x07\x19\x01\x8b".to_vec(),
        vec![vds],
        b"\x66ccf.v1\xa1\x64txid\x642.18".to_vec(),
    ]
    .concat()
}

/// A receipt with this map of proofs, signed over `root`.
fn signed(signer: &Signer, protected: &[u8], proofs: &[u8], root: &Hash) -> Vec<u8> {
    let to_be_signed =
        [&b"\x84\x6aSignature1"[..], &byte_string(protected), b"\x40", &byte_string(root)].concat();
    let unprotected = [b"\xa1\x19\x01\x8c", proofs].concat();
    let signature = byte_string(&signer.sign(&to_be_signed));
    [&b"\xd2\x84"[..], &byte_string(protected), &unprotected, b"\xf6", &signature].concat()
}

fn proof_map(proofs: &[Vec<u8>]) -> Vec<u8> {
    let proofs: Vec<Vec<u8>> = proofs.iter().map(|proof| byte_string(proof)).collect();
    [vec![0xa1, 0x20], array(&proofs)].concat()
}

/// A log with an ES384 key, as scitt-ccf-ledger has.
struct Log(Signer, PublicKey);

impl Log {
    fn new() -> Self {
        let (signer, key) = key_pair(Algorithm::Es384);
        Self(signer, key)
    }

    fn sign(&self, proofs: &[Vec<u8>], root: &Hash) -> Vec<u8> {
        signed(&self.0, &protected(Algorithm::Es384, 2), &proof_map(proofs), root)
    }

    fn verdict(&self, receipt: &[u8]) -> Option<Category> {
        let log = TrustedLog::with_key(self.1.clone());
        let read = Receipt::read(receipt);
        read.and_then(|receipt| receipt.verify(&ENTRY, &log).map(|_| ()))
            .err()
            .map(|error| error.category())
    }
}

const ENTRY: Hash = [7; 32];

#[test]
fn the_vectors_have_their_verdict() {
    let file = vectors("ccf.json");
    let member = |case: &serde_json::Value, name: &str| common::text(case, name).to_owned();
    let statements = vectors("statement.json");
    let statement = bytes(&cases(&statements, "accept")[0], "statement");
    let statement = Statement::read(&statement).expect("a statement");
    let entry = statement.cose().entry();
    assert_eq!(hex::encode(entry), member(&file, "entry"), "the entry");
    let verdict = |case: &serde_json::Value| {
        let log = TrustedLog::with_keys(vec![vector_key(&member(case, "key"))]);
        let receipt = Receipt::read(&bytes(case, "receipt"))?;
        receipt.verify(&entry, &log).map(|verified| hex::encode(verified.root()))
    };
    for case in cases(&file, "accept") {
        assert_eq!(verdict(case), Ok(member(case, "root")), "{}", member(case, "name"));
    }
    for case in cases(&file, "reject") {
        let category = verdict(case).map_err(|error| error.category().to_string());
        assert_eq!(category, Err(member(case, "error")), "{}", member(case, "name"));
    }
}

#[test]
fn a_receipt_verifies_with_every_algorithm() {
    let proof = Proof::new(&ENTRY);
    for algorithm in ALGORITHMS {
        let (signer, key) = key_pair(algorithm);
        let proofs = proof_map(&[proof.encode()]);
        let bytes = signed(&signer, &protected(algorithm, 2), &proofs, &proof.root());
        let receipt = Receipt::read(&bytes).expect("a receipt");
        let log = TrustedLog::with_key(key.clone()).named("ccf");
        let verified = receipt.verify(&ENTRY, &log).expect("it verifies");
        assert_eq!(verified.root(), &proof.root(), "{algorithm:?}: the root");
        assert_eq!(verified.entry(), &ENTRY, "{algorithm:?}: the entry");
        assert_eq!(verified.key(), &key, "{algorithm:?}: the key");
        assert_eq!(verified.algorithm(), algorithm, "{algorithm:?}: the algorithm");
        let claims = (verified.log_name(), verified.subject(), verified.registered_at());
        assert_eq!(claims, (Some("ccf"), Some("s"), Some(7)), "{algorithm:?}: the claims");

        let (_, other) = key_pair(algorithm);
        let wrong = receipt.verify(&ENTRY, &TrustedLog::with_key(other));
        assert_eq!(wrong.err().map(|e| e.category()), Some(Category::Signature), "another key");
        let wrong = receipt.verify(&ENTRY, &TrustedLog::with_key(key).named("other"));
        assert_eq!(wrong.err().map(|e| e.category()), Some(Category::Issuer), "another log");
    }
}

#[test]
fn a_receipt_is_for_its_statement_only() {
    let (issuer, issuer_key) = key_pair(Algorithm::Es256);
    let statement = |subject: &str| {
        let draft = Draft::hash_envelope("i", subject, HashAlgorithm::Sha256, &[0; 32]);
        let draft = draft.expect("names").key(&issuer_key).prepare(Algorithm::Es256);
        let draft = draft.expect("a statement");
        let bytes = draft.finish(&issuer.sign(&draft.to_be_signed())).expect("a signature");
        Statement::read(&bytes).expect("a statement")
    };
    let (registered, other) = (statement("a"), statement("b"));
    let registered = registered.verify(&issuer_key).expect("the issuer signed it");
    let other = other.verify(&issuer_key).expect("the issuer signed it");
    let log = Log::new();
    let proof = Proof::new(&registered.entry());
    let receipt = Receipt::read(&log.sign(&[proof.encode()], &proof.root())).expect("a receipt");
    let trusted = TrustedLog::with_key(log.1);
    assert!(receipt.verify_statement(&registered, &trusted).is_ok(), "the statement");
    let wrong = receipt.verify_statement(&other, &trusted).err().map(|error| error.category());
    assert_eq!(wrong, Some(Category::Proof), "another one");
}

/// The signature is right in each case, so only the check of the parts can
/// refuse them.
#[test]
fn a_part_of_another_length_is_refused_though_the_root_is_signed() {
    let log = Log::new();
    let verdict = |change: &dyn Fn(&mut Proof)| {
        let mut proof = Proof::new(&ENTRY);
        change(&mut proof);
        log.verdict(&log.sign(&[proof.encode()], &proof.root()))
    };
    assert_eq!(verdict(&|_| {}), None, "as it is");
    assert_eq!(verdict(&|proof| proof.path.clear()), None, "a tree with one entry");
    assert_eq!(verdict(&|proof| proof.evidence = "e".into()), None, "1 byte of evidence");
    assert_eq!(verdict(&|proof| proof.evidence = "e".repeat(1024)), None, "1,024 bytes");
    let refused = Some(Category::Proof);
    assert_eq!(verdict(&|proof| proof.evidence.clear()), refused, "no evidence");
    assert_eq!(verdict(&|proof| proof.evidence = "e".repeat(1025)), refused, "1,025 bytes");
    for len in [0, 31, 33, 64] {
        assert_eq!(verdict(&|proof| proof.path[1].1 = vec![2; len]), refused, "a path of {len}");
        let changed = verdict(&|proof| proof.transaction = vec![9; len]);
        assert_eq!(changed, refused, "a transaction of {len}");
        assert_eq!(verdict(&|proof| proof.entry = vec![7; len]), refused, "an entry of {len}");
    }
}

/// The forgery that the lengths prevent: a node that is signed, and an entry
/// of the attacker's choice next to it.
#[test]
fn an_entry_cannot_be_hidden_in_the_path() {
    let log = Log::new();
    let real = Proof::new(&[8; 32]);
    let receipt = log.sign(&[real.encode()], &real.root());
    assert_eq!(log.verdict(&receipt), Some(Category::Proof), "the receipt is for another entry");
    // The leaf of the real entry is hashed from 96 bytes. As one part of the
    // path they lead to the same root from any entry that is cut off.
    let mut forged = Proof::new(&ENTRY);
    let evidence = sha256(&[real.evidence.as_bytes()]);
    let leaf = [&real.transaction[..], &evidence, &real.entry].concat();
    forged.path = [vec![(true, leaf)], real.path.clone()].concat();
    let receipt = log.sign(&[forged.encode()], &real.root());
    assert_eq!(log.verdict(&receipt), Some(Category::Proof), "a part of 96 bytes");
}

#[test]
fn a_proof_has_one_form() {
    let log = Log::new();
    let proof = Proof::new(&ENTRY);
    let (good, root) = (proof.encode(), proof.root());
    let verdict = |proof: Vec<u8>| log.verdict(&log.sign(&[proof], &root));
    assert_eq!(verdict(good.clone()), None, "as it is");
    let path_at = good.len() - 1 - proof.path.len() * 36 - 1;
    assert_eq!(good[path_at], 0x02, "the key of the path");
    let (leaf, path) = (&good[1..path_at], &good[path_at..]);
    let refused = Some(Category::Proof);
    for (name, changed) in [
        ("a third key", [&[0xa3][..], leaf, path, b"\x03\x00"].concat()),
        ("no path", [&[0xa1][..], leaf].concat()),
        ("no leaf", [&[0xa1][..], path].concat()),
        ("a path under 3", [&[0xa2][..], leaf, b"\x03", &path[1..]].concat()),
        ("a path that is a number", [&[0xa2][..], leaf, b"\x02\x00"].concat()),
        ("a leaf that is a number", [&b"\xa2\x01\x00"[..], path].concat()),
        ("a leaf of two parts", [&b"\xa2\x01\x82\x40\x60"[..], path].concat()),
        ("a step that is a number", [&[0xa2][..], leaf, b"\x02\x81\x00"].concat()),
        ("a side that is a number", {
            let step = [&b"\x02\x81\x82\x01"[..], &byte_string(&[1; 32])].concat();
            [&[0xa2][..], leaf, &step].concat()
        }),
        ("an array", b"\x80".to_vec()),
    ] {
        assert_eq!(verdict(changed), refused, "{name}");
    }
    let twice = [&[0xa3][..], leaf, path, path].concat();
    assert_eq!(verdict(twice), Some(Category::Encoding), "the path twice");
}

#[test]
fn all_proofs_have_to_lead_to_one_root() {
    let log = Log::new();
    let first = Proof::new(&ENTRY);
    let same = first.encode();
    let verdict = |proofs: &[Vec<u8>]| log.verdict(&log.sign(proofs, &first.root()));
    assert_eq!(verdict(&[same.clone(), same.clone()]), None, "the same twice");
    let mut other = first.clone();
    other.path[0].1 = vec![5; 32];
    for proofs in [[same.clone(), other.encode()], [other.encode(), same.clone()]] {
        assert_eq!(verdict(&proofs), Some(Category::Proof), "two roots");
    }
    let mut another_entry = first.clone();
    another_entry.entry = vec![8; 32];
    assert_eq!(verdict(&[same.clone(), another_entry.encode()]), Some(Category::Proof), "entries");
    assert_eq!(verdict(&vec![same.clone(); 16]), None, "16 proofs");
    assert_eq!(verdict(&vec![same; 17]), Some(Category::Limit), "17 proofs");
    assert_eq!(verdict(&[]), Some(Category::Proof), "none");
}

#[test]
fn other_receipts_are_not_read() {
    let log = Log::new();
    let proof = Proof::new(&ENTRY);
    let (one, root) = (proof_map(&[proof.encode()]), proof.root());
    let verdict = |vds: u8, proofs: &[u8]| {
        log.verdict(&signed(&log.0, &protected(Algorithm::Es384, vds), proofs, &root))
    };
    assert_eq!(verdict(2, &one), None, "as it is");
    assert_eq!(verdict(1, &one), Some(Category::Unsupported), "another tree");
    let consistency = [&[0xa2][..], &one[1..], b"\x21\x81\x40"].concat();
    assert_eq!(verdict(2, &consistency), Some(Category::Unsupported), "a consistency proof");
    let unknown = [&[0xa2][..], &one[1..], b"\x22\x81\x40"].concat();
    assert_eq!(verdict(2, &unknown), Some(Category::Proof), "an unknown kind of proof");
    let general = scitt::receipt::Receipt::read(&log.sign(&[proof.encode()], &root));
    let category = general.err().map(|error| error.category());
    assert_eq!(category, Some(Category::Unsupported), "it is none of RFC 9162");
}

proptest! {
    /// Whoever changes a bit of a receipt gets no other verified root.
    #[test]
    fn a_changed_receipt_fails_or_says_the_same(at in any::<prop::sample::Index>(), bit in 0..8) {
        let log = Log::new();
        let proof = Proof::new(&ENTRY);
        let mut bytes = log.sign(&[proof.encode()], &proof.root());
        let at = at.index(bytes.len());
        bytes[at] ^= 1_u8 << bit;
        let trusted = TrustedLog::with_key(log.1);
        if let Ok(receipt) = Receipt::read(&bytes) {
            prop_assert!(receipt.verify(&ENTRY, &trusted).is_err(), "byte {}", at);
        }
    }

    #[test]
    fn no_input_panics(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let proof = [vec![0xa1, 0x20, 0x81], byte_string(&bytes)].concat();
        let (signer, _) = key_pair(Algorithm::Ed25519);
        let receipt = signed(&signer, &protected(Algorithm::Ed25519, 2), &proof, &ENTRY);
        prop_assert!(Receipt::read(&receipt).is_err(), "no proof");
    }
}
