// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Checkpoints, policies and proof files against docs/vectors/checkpoint.json,
//! and the rules of docs/spec.md, section 6, that no vector covers.

#![allow(clippy::format_collect, reason = "short test texts")]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Signer, bytes, cases, text, vector_key, vectors};
use proptest::prelude::*;
use scitt::Category;
use scitt::checkpoint::{
    Checkpoint, KeyLine, Relation, SignatureType, SignedCheckpoint, VerifiedCheckpoint,
    add_checkpoint_request, read_conflict,
};
use scitt::key::{KeyType, PublicKey};
use scitt::log_proof::LogProof;
use scitt::policy::Policy;
use scitt::receipt::{InclusionProof, Receipt, TrustedLog};
use scitt::tree::{self, Hash};
use serde_json::Value;

const ORIGIN: &str = "log.example/1";

fn category<T>(result: Result<T, scitt::Error>) -> Option<Category> {
    result.err().map(|error| error.category())
}

fn log_key(file: &Value) -> KeyLine {
    text(file, "log_vkey").parse().expect("the log's key line")
}

fn witness_keys(file: &Value) -> Vec<KeyLine> {
    let keys = cases(file, "witness_vkeys").iter();
    keys.map(|key| key.as_str().expect("a text").parse().expect("a key line")).collect()
}

/// The accepted note with this name.
fn note<'a>(file: &'a Value, name: &str) -> &'a str {
    let case = cases(file, "accept").iter().find(|case| text(case, "name") == name);
    text(case.expect("the case"), "note")
}

fn read(text: &str) -> SignedCheckpoint {
    SignedCheckpoint::read(text.as_bytes()).expect("a signed checkpoint")
}

/// A key pair with a name.
struct Party {
    signer: Signer,
    line: KeyLine,
}

impl Party {
    fn new(name: &str, signature_type: SignatureType) -> Self {
        let key_type = match signature_type {
            SignatureType::MlDsa44Cosignature => KeyType::MlDsa44,
            _ => KeyType::Ed25519,
        };
        let signer = Signer::generate(key_type);
        let key = PublicKey::from_raw(key_type, signer.raw_public_key()).expect("a key");
        let line = KeyLine::new(name, signature_type, key).expect("a name");
        Self { signer, line }
    }

    fn sign(&self, note: &mut SignedCheckpoint, time: u64) {
        let signature = self.signer.sign(&note.checkpoint().to_be_signed(&self.line, time));
        note.add_signature(&self.line, time, &signature).expect("the first by this key");
    }
}

/// `count` leaf hashes.
fn leaves(count: u64) -> Vec<Hash> {
    (0..count).map(|n| tree::leaf_hash(&n.to_be_bytes())).collect()
}

fn root(leaves: &[Hash]) -> Hash {
    tree::root(leaves.len() as u64, tree::from_leaves(leaves)).expect("the leaves are there")
}

#[test]
fn accepted_vectors_list_their_witnesses_and_quorum() {
    let file = vectors("checkpoint.json");
    let (log, witnesses) = (log_key(&file), witness_keys(&file));
    let policy = Policy::read(text(&file, "policy_2_of_3").as_bytes()).expect("a policy");
    for case in cases(&file, "accept") {
        let name = text(case, "name");
        let signed = read(text(case, "note"));
        assert_eq!(signed.to_string(), text(case, "note"), "{name}: written again");
        let verified = signed.verify(std::slice::from_ref(&log), &witnesses).expect(name);
        assert_eq!(Some(verified.checkpoint().size()), case["size"].as_u64(), "{name}: size");
        assert_eq!(verified.checkpoint().root().as_slice(), bytes(case, "root"), "{name}: root");
        assert_eq!(verified.checkpoint().origin(), text(&file, "origin"), "{name}: origin");
        let listed: Vec<(u64, u64)> = verified
            .cosignatures()
            .iter()
            .map(|cosignature| {
                let at = witnesses.iter().position(|witness| *witness == cosignature.witness);
                (at.expect("a known witness") as u64 + 1, cosignature.time)
            })
            .collect();
        let expected: Vec<(u64, u64)> = case["witnesses"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|pair| (pair[0].as_u64().expect("a number"), pair[1].as_u64().expect("a time")))
            .collect();
        assert_eq!(listed, expected, "{name}: witnesses");
        let by_policy = policy.verify(&signed).expect(name);
        assert_eq!(by_policy.log_keys(), verified.log_keys(), "{name}: by the policy");
        let enough = policy.witnessed(&by_policy).is_some();
        assert_eq!(Some(enough), file["quorum"][name].as_bool(), "{name}: quorum");
    }
    let pq: KeyLine = text(&file, "log_vkey_ml_dsa").parse().expect("the log's ML-DSA key");
    let both = [log, pq.clone()];
    let signed_by = |name| {
        let signed = read(note(&file, name));
        signed.verify(&both, &[]).expect(name).log_keys().to_vec()
    };
    assert_eq!(signed_by("log-signs-twice"), both, "the log signed with both keys");
    assert_eq!(signed_by("log-only"), both[..1], "the log signed with one key");
    let only_pq = read(note(&file, "log-only")).verify(&[pq], &[]);
    assert_eq!(category(only_pq), Some(Category::Signature), "the ML-DSA signature is missing");
    for case in cases(&file, "accept_ml_dsa") {
        let name = text(case, "name");
        let signed = read(text(case, "note"));
        assert_eq!(signed.to_string(), text(case, "note"), "{name}: written again");
        let verified = signed.verify(&both, &witnesses).expect(name);
        assert_eq!(verified.log_keys(), &both[1..], "{name}: the ML-DSA key alone");
        assert_eq!(verified.checkpoint().root().as_slice(), bytes(case, "root"), "{name}: root");
        assert_eq!(verified.cosignatures(), [], "{name}: no witness");
        let ed25519 = signed.verify(&both[..1], &[]);
        assert_eq!(category(ed25519), Some(Category::Signature), "{name}: without that key");
    }
    let extension = read(note(&file, "extension-line"));
    assert_eq!(extension.checkpoint().extensions(), ["extension"], "the extension line is shown");
}

#[test]
fn rejected_vectors_have_their_category() {
    let file = vectors("checkpoint.json");
    let (log, witnesses) = (log_key(&file), witness_keys(&file));
    for case in cases(&file, "reject") {
        let result = SignedCheckpoint::read(text(case, "note").as_bytes())
            .and_then(|note| note.verify(std::slice::from_ref(&log), &witnesses));
        let got = category(result).map(Category::as_str);
        assert_eq!(got, Some(text(case, "error")), "{}", text(case, "name"));
    }
}

#[test]
fn a_written_checkpoint_is_that_of_the_vector() {
    let file = vectors("checkpoint.json");
    let expected = read(note(&file, "log-only"));
    let checkpoint = expected.checkpoint();
    let (origin, size, root) = (checkpoint.origin(), checkpoint.size(), *checkpoint.root());
    let unsigned = Checkpoint::new(origin, size, root).expect("a checkpoint");
    let (body, _) = note(&file, "log-only").split_once("\n\n").expect("an empty line");
    let to_be_signed = unsigned.to_be_signed(&log_key(&file), 7);
    assert_eq!(to_be_signed, format!("{body}\n").as_bytes(), "the log signs the text");
}

/// The structure of tlog-cosignature, byte by byte.
#[test]
fn an_ml_dsa_cosignature_covers_name_time_origin_size_and_root() {
    let witness = Party::new("w.example", SignatureType::MlDsa44Cosignature);
    let checkpoint = Checkpoint::new("log", 0x0102, [0xaa; 32]).expect("a checkpoint");
    let expected = [
        &b"subtree/v1\n\0"[..],
        b"\x09w.example",
        &[0, 0, 0, 0, 0, 0, 0x03, 0x04],
        b"\x03log",
        &[0; 8],
        &[0, 0, 0, 0, 0, 0, 0x01, 0x02],
        &[0xaa; 32],
    ]
    .concat();
    assert_eq!(checkpoint.to_be_signed(&witness.line, 0x0304), expected, "the signed bytes");
}

#[test]
fn every_signature_type_signs_and_verifies() {
    let types = [
        SignatureType::Ed25519,
        SignatureType::Ed25519Cosignature,
        SignatureType::MlDsa44Cosignature,
    ];
    let witnesses = [
        Party::new("w1.example", SignatureType::Ed25519Cosignature),
        Party::new("w2.example", SignatureType::MlDsa44Cosignature),
    ];
    let lines: Vec<KeyLine> = witnesses.iter().map(|witness| witness.line.clone()).collect();
    for signature_type in types {
        let log = Party::new(ORIGIN, signature_type);
        let line: KeyLine = log.line.to_string().parse().expect("a key line");
        assert_eq!(line, log.line, "{signature_type:?}: the key line is read again");
        assert_eq!(line.name(), ORIGIN, "{signature_type:?}: name");
        assert_eq!(line.signature_type(), signature_type, "the type");

        let mut signed = SignedCheckpoint::new(Checkpoint::new(ORIGIN, 9, [3; 32]).expect("one"));
        log.sign(&mut signed, 5);
        for (time, witness) in (100..).zip(&witnesses) {
            witness.sign(&mut signed, time);
        }
        let text = signed.to_string();
        let verified = read(&text)
            .verify(std::slice::from_ref(&log.line), &lines)
            .expect("a valid checkpoint");
        let times: Vec<u64> = verified.cosignatures().iter().map(|one| one.time).collect();
        assert_eq!(times, [100, 101], "{signature_type:?}: both witnesses");

        // Another size, root or time under the same signatures.
        let other = text.replacen("\n9\n", "\n8\n", 1);
        let got = category(read(&other).verify(std::slice::from_ref(&log.line), &lines));
        assert_eq!(got, Some(Category::Signature), "{signature_type:?}: another size");
        let false_log = Party::new(ORIGIN, signature_type);
        let got = category(read(&text).verify(&[false_log.line], &[]));
        assert_eq!(got, Some(Category::Signature), "{signature_type:?}: another key");
    }
}

/// In tlog-cosignature an ML-DSA signature with the time 0 is one over a part
/// of the tree. It does not say that this is the newest state of the log.
#[test]
fn an_ml_dsa_signature_without_a_time_does_not_count() {
    let log = Party::new(ORIGIN, SignatureType::Ed25519);
    let witness = Party::new("w.example", SignatureType::MlDsa44Cosignature);
    let mut signed = SignedCheckpoint::new(Checkpoint::new(ORIGIN, 9, [3; 32]).expect("one"));
    log.sign(&mut signed, 0);
    let signature = witness.signer.sign(&signed.checkpoint().to_be_signed(&witness.line, 0));
    let added = signed.add_signature(&witness.line, 0, &signature);
    assert_eq!(category(added), Some(Category::Signature), "it is not added");
    // As somebody else would write it: time 1, whose bytes are then made 0.
    signed.add_signature(&witness.line, 1, &signature).expect("a signature");
    let text = signed.to_string();
    let line = text.lines().last().expect("the witness's line");
    let (start, value) = line.rsplit_once(' ').expect("base64");
    let mut value = STANDARD.decode(value).expect("base64");
    value[4..12].fill(0);
    let forged = text.replace(line, &format!("{start} {}", STANDARD.encode(value)));
    let got = read(&forged).verify(std::slice::from_ref(&log.line), &[witness.line]);
    assert_eq!(category(got), Some(Category::Signature), "it is not counted");
}

/// A log can sign with Ed25519 and with ML-DSA. A caller who trusts only one
/// of the keys gives only that one.
#[test]
fn a_log_can_sign_with_two_keys() {
    let classic = Party::new(ORIGIN, SignatureType::Ed25519);
    let pq = Party::new(ORIGIN, SignatureType::MlDsa44Cosignature);
    let elsewhere = Party::new("other.example", SignatureType::Ed25519);
    let checkpoint = Checkpoint::new(ORIGIN, 9, [3; 32]).expect("a checkpoint");
    let mut one = SignedCheckpoint::new(checkpoint);
    classic.sign(&mut one, 0);
    let mut two = one.clone();
    pq.sign(&mut two, 5);
    let keys = [elsewhere.line.clone(), classic.line.clone(), pq.line.clone()];
    let signed_by = |note: &SignedCheckpoint, keys: &[KeyLine]| {
        note.verify(keys, &[]).map(|verified| verified.log_keys().to_vec())
    };
    assert_eq!(signed_by(&two, &keys), Ok(keys[1..].to_vec()), "both signed");
    assert_eq!(signed_by(&one, &keys), Ok(vec![classic.line.clone()]), "one signed");
    assert_eq!(signed_by(&two, &keys[2..]), Ok(vec![pq.line.clone()]), "only ML-DSA counts");
    let got = category(signed_by(&one, &keys[2..]));
    assert_eq!(got, Some(Category::Signature), "ML-DSA is wanted and not there");
    assert_eq!(category(signed_by(&two, &keys[..1])), Some(Category::Issuer), "another log");
    assert_eq!(category(signed_by(&two, &[])), Some(Category::Issuer), "no key");
    // One of them signs wrongly: that is not made good by the other.
    let mut wrong = one;
    wrong.add_signature(&pq.line, 5, &[0; 2420]).expect("the right length");
    assert_eq!(category(signed_by(&wrong, &keys)), Some(Category::Signature), "a wrong one");
}

#[test]
fn an_extension_line_is_covered_by_ed25519_and_not_by_ml_dsa() {
    let with_line = |text: &str| text.replacen("\n\n", "\nextension\n\n", 1);
    for (signature_type, covered) in
        [(SignatureType::Ed25519Cosignature, true), (SignatureType::MlDsa44Cosignature, false)]
    {
        let log = Party::new(ORIGIN, signature_type);
        let mut signed = SignedCheckpoint::new(Checkpoint::new(ORIGIN, 9, [3; 32]).expect("one"));
        log.sign(&mut signed, 5);
        let changed = read(&with_line(&signed.to_string()));
        let got = category(changed.verify(std::slice::from_ref(&log.line), &[]));
        assert_eq!(got, covered.then_some(Category::Signature), "{signature_type:?}");
    }
}

#[test]
fn key_lines_of_another_form_are_refused() {
    let file = vectors("checkpoint.json");
    let line = text(&file, "log_vkey");
    let refused = |line: &str| category(line.parse::<KeyLine>());
    assert_eq!(refused(line), None, "the log's key line");
    for (what, changed) in [
        ("another name", line.replacen("log", "lag", 1)),
        ("another id", line.replacen("+7e", "+7f", 1)),
        ("an id in capitals", line.replacen("+7e", "+7E", 1)),
        ("no id", line.replacen("+7e061b72", "", 1)),
        ("no name", line.replacen("log.example/tlog/1", "", 1)),
        ("a name with a space", line.replacen("log", "l g", 1)),
        ("no base64", format!("{line}*")),
        ("no key", "a+00000000+".to_owned()),
        ("a short key", "a+00000000+AQ==".to_owned()),
    ] {
        assert_eq!(refused(&changed), Some(Category::Key), "{what}");
    }
    assert_eq!(refused("a+00000000+Ag=="), Some(Category::Unsupported), "type 2, ECDSA");
    let key = vector_key("issuer-p256");
    let wrong = KeyLine::new("a", SignatureType::Ed25519, key);
    assert_eq!(category(wrong), Some(Category::Key), "a P-256 key");
}

#[test]
fn origins_and_names_have_their_form() {
    let refused = |origin: &str| category(Checkpoint::new(origin, 1, [0; 32]));
    let longest = "x".repeat(255);
    for good in ["a", "log.example/1", "\u{fc}", longest.as_str()] {
        assert_eq!(refused(good), None, "{good:?}");
    }
    let longer = "x".repeat(256);
    for bad in ["", "a+b", "a b", "a\tb", "a\nb", "a\u{a0}b", "a\u{2003}b", "a\u{7f}", &longer] {
        assert_eq!(refused(bad), Some(Category::Note), "{bad:?}");
    }
    let size = |size, root| category(Checkpoint::new("a", size, root));
    assert_eq!(size(tree::MAX_SIZE, [0; 32]), None, "the largest tree");
    assert_eq!(size(tree::MAX_SIZE + 1, [0; 32]), Some(Category::Note), "a larger one");
    assert_eq!(size(0, tree::EMPTY_ROOT), None, "the empty tree");
    assert_eq!(size(0, [0; 32]), Some(Category::Note), "an empty tree with another root");
}

#[test]
fn notes_of_another_form_are_refused() {
    let file = vectors("checkpoint.json");
    let good = note(&file, "log-only");
    let line = good.lines().last().expect("a signature line");
    let refused = |text: &str| category(SignedCheckpoint::read(text.as_bytes()));
    let more = |line: &str| format!("{good}{line}\n");
    for (what, text) in [
        ("nothing", String::new()),
        ("no signature", good.replacen(&format!("{line}\n"), "", 1)),
        ("two lines", good.replacen("\n7\n", "\n", 1)),
        ("an empty line in the text", good.replacen("\n7\n", "\n7\n\n", 1)),
        ("an empty line after the root", good.replacen("\n\n", "\n\n\n", 1)),
        ("an empty line at the end", format!("{good}\n")),
        ("a size with a sign", good.replacen("\n7\n", "\n+7\n", 1)),
        ("no size", good.replacen("\n7\n", "\n\n", 1)),
        ("a size over the limit", good.replacen("\n7\n", "\n9223372036854775808\n", 1)),
        ("a tab", good.replacen("\n7\n", "\n7\t\n", 1)),
        ("a hyphen for the dash", more("- a AAAAAAA=")),
        ("no name", more("\u{2014}  AAAAAAA=")),
        ("a name with a plus", more("\u{2014} a+b AAAAAAA=")),
        ("a third word", more("\u{2014} a AAAAAAA= b")),
        ("only a key id", more("\u{2014} a AAAAAA==")),
        ("base64 without padding", more("\u{2014} a AAAAAAA")),
    ] {
        assert_eq!(refused(&text), Some(Category::Note), "{what}");
    }
    assert_eq!(refused(&more("\u{2014} a AAAAAAA=")), None, "a signature of one byte");
    let not_utf8 = [good.as_bytes(), b"\xff\n"].concat();
    assert_eq!(category(SignedCheckpoint::read(&not_utf8)), Some(Category::Note), "not UTF-8");

    let with = |count: usize| {
        let lines: String = (1..count).map(|n| format!("\u{2014} a{n} AAAAAAA=\n")).collect();
        refused(&format!("{good}{lines}"))
    };
    assert_eq!(with(64), None, "64 signatures");
    assert_eq!(with(65), Some(Category::Limit), "65 signatures");
    let long = |len: usize| {
        let extension = "x".repeat(len - good.len() - 1);
        good.replacen("\n\n", &format!("\n{extension}\n\n"), 1)
    };
    assert_eq!(long(262_144).len(), 262_144, "the length");
    assert_eq!(refused(&long(262_144)), None, "262,144 bytes");
    assert_eq!(refused(&long(262_145)), Some(Category::Limit), "262,145 bytes");
}

#[test]
fn one_witness_counts_once() {
    let file = vectors("checkpoint.json");
    let (log, witnesses) = (log_key(&file), witness_keys(&file));
    let twice = [witnesses[0].clone(), witnesses[0].clone()];
    let verified = read(note(&file, "two-witnesses"))
        .verify(std::slice::from_ref(&log), &twice)
        .expect("valid");
    assert_eq!(verified.cosignatures().len(), 1, "one key line twice");

    // One key under two names signs twice.
    let pair = Signer::generate(KeyType::Ed25519);
    let party = |name| {
        let key = PublicKey::from_raw(KeyType::Ed25519, pair.raw_public_key()).expect("a key");
        KeyLine::new(name, SignatureType::Ed25519Cosignature, key).expect("a name")
    };
    let lines = [party("one"), party("two")];
    let log = Party::new(ORIGIN, SignatureType::Ed25519);
    let mut signed = SignedCheckpoint::new(Checkpoint::new(ORIGIN, 9, [3; 32]).expect("one"));
    log.sign(&mut signed, 0);
    for line in &lines {
        let signature = pair.sign(&signed.checkpoint().to_be_signed(line, 1));
        signed.add_signature(line, 1, &signature).expect("another name");
    }
    let verified = signed.verify(std::slice::from_ref(&log.line), &lines).expect("valid");
    assert_eq!(verified.cosignatures().len(), 1, "one key with two names");
    let as_witness =
        signed.verify(std::slice::from_ref(&log.line), std::slice::from_ref(&log.line));
    assert_eq!(category(as_witness), Some(Category::Key), "a log key is no witness key");
}

fn verified(log: &Party, size: u64, root: Hash) -> VerifiedCheckpoint {
    let mut signed =
        SignedCheckpoint::new(Checkpoint::new(log.line.name(), size, root).expect("one"));
    log.sign(&mut signed, 0);
    signed.verify(std::slice::from_ref(&log.line), &[]).expect("signed by the log")
}

#[test]
fn two_checkpoints_are_the_same_extend_or_fork() {
    let log = Party::new(ORIGIN, SignatureType::Ed25519);
    let leaves = leaves(9);
    let at = |size: usize| verified(&log, size as u64, root(&leaves[..size]));
    let path = tree::consistency_proof::<tree::TreeError>(5, 9, tree::from_leaves(&leaves));
    let path = path.expect("the leaves are there");
    let (five, nine) = (at(5), at(9));
    assert_eq!(five.compare(&nine, &path), Ok(Relation::Extends), "5 to 9");
    assert_eq!(five.compare(&at(5), &[]), Ok(Relation::Same), "5 to 5");
    assert_eq!(at(0).compare(&five, &[]), Ok(Relation::Extends), "0 to 5");
    let proof = Some(Category::Proof);
    assert_eq!(category(five.compare(&nine, &path[1..])), proof, "a short path");
    assert_eq!(category(five.compare(&at(5), &path)), proof, "a path for one tree");
    assert_eq!(category(nine.compare(&five, &path)), proof, "in the wrong order");
    let other = verified(&log, 9, [1; 32]);
    assert_eq!(category(five.compare(&other, &path)), proof, "a wrong root is no fork yet");
    let Ok(Relation::Fork(fork)) = nine.compare(&other, &[]) else {
        panic!("two roots of one size are a fork")
    };
    assert_eq!(fork.first, *nine.note(), "the first note is kept");
    assert_eq!(fork.second, *other.note(), "the second note is kept");
    let elsewhere = verified(&Party::new("other", SignatureType::Ed25519), 9, root(&leaves));
    assert_eq!(category(five.compare(&elsewhere, &path)), Some(Category::Issuer), "another log");
}

#[test]
fn the_request_to_a_witness_is_that_of_the_vector() {
    let file = vectors("checkpoint.json");
    let case = &file["add_checkpoint_request"];
    let body = text(case, "body");
    let signed = read(note(&file, "log-only"));
    let path: Vec<Hash> = body
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .map(|line| {
            let hash = STANDARD.decode(line).expect("base64");
            hash.try_into().expect("32 bytes")
        })
        .collect();
    assert_eq!(add_checkpoint_request(4, &path, &signed), Ok(body.to_owned()), "the body");
    let proof = Some(Category::Proof);
    assert_eq!(category(add_checkpoint_request(4, &[], &signed)), proof, "no path");
    assert_eq!(category(add_checkpoint_request(0, &path, &signed)), proof, "a path from 0");
    assert_eq!(category(add_checkpoint_request(8, &[], &signed)), proof, "from a larger tree");
    assert!(add_checkpoint_request(0, &[], &signed).is_ok(), "from 0 without a path");
    let unsigned = SignedCheckpoint::new(signed.checkpoint().clone());
    let got = category(add_checkpoint_request(0, &[], &unsigned));
    assert_eq!(got, Some(Category::Note), "a checkpoint without signature");
}

#[test]
fn the_answers_of_a_witness_are_read() {
    let file = vectors("checkpoint.json");
    let witnesses = witness_keys(&file);
    let (alone, with) = (note(&file, "log-only"), note(&file, "two-witnesses"));
    let answer = with.strip_prefix(alone).expect("the witnesses' lines come last");
    let mut signed = read(alone);
    assert_eq!(signed.add_witness_answer(answer.as_bytes(), &witnesses), Ok(2), "two lines");
    assert_eq!(signed.to_string(), with, "they are added");
    let before = signed.clone();
    for (what, answer) in
        [("the same lines again", answer), ("a signature by nobody known", "\u{2014} a AAAAAAA=\n")]
    {
        let got = signed.add_witness_answer(answer.as_bytes(), &witnesses);
        assert_eq!(got, Ok(0), "{what}: nothing to add");
        assert_eq!(signed, before, "{what}: nothing is added");
    }
    for (what, answer) in [
        ("nothing", ""),
        ("an empty line", "\n"),
        ("another text", "error\n"),
        ("a line without end", "\u{2014} a AAAAAAA="),
        ("a good line and a bad one", "\u{2014} a AAAAAAA=\nerror\n"),
    ] {
        let got = category(signed.add_witness_answer(answer.as_bytes(), &witnesses));
        assert_eq!(got, Some(Category::Note), "{what}");
        assert_eq!(signed, before, "{what}: nothing is added");
    }

    // A good line, and one with the name and the id of a witness and a wrong
    // signature. Taken in, it would make the whole checkpoint invalid.
    let mut lines = answer.lines();
    let (good, other) = (lines.next().expect("a line"), lines.next().expect("a line"));
    let (start, value) = other.rsplit_once(' ').expect("base64");
    let mut value = STANDARD.decode(value).expect("base64");
    *value.last_mut().expect("a signature") ^= 1;
    let bad = format!("{good}\n{start} {}\n", STANDARD.encode(value));
    let mut signed = read(alone);
    let got = category(signed.add_witness_answer(bad.as_bytes(), &witnesses));
    assert_eq!(got, Some(Category::Signature), "a wrong signature");
    assert_eq!(signed.to_string(), alone, "nothing is added");
    let own = category(signed.add_witness_answer(answer.as_bytes(), &[log_key(&file)]));
    assert_eq!(own, Some(Category::Key), "a log's key is no witness's");
    assert_eq!(read_conflict(b"20852014\n"), Ok(20_852_014), "a size");
    assert_eq!(read_conflict(b"0\n"), Ok(0), "size 0");
    for body in [&b"12"[..], b"012\n", b"-1\n", b"\n", b"1\n2\n", b"9223372036854775808\n"] {
        assert_eq!(category(read_conflict(body)), Some(Category::Note), "{body:?}");
    }
}

#[test]
fn a_proof_file_is_that_of_the_vector_and_verifies() {
    let file = vectors("checkpoint.json");
    let case = &file["tlog_proof"];
    let (entry, written) = (bytes(case, "entry"), text(case, "text"));
    let policy = Policy::read(text(&file, "policy_2_of_3").as_bytes()).expect("a policy");
    let proof = LogProof::read(written.as_bytes()).expect("a proof file");
    assert_eq!(proof.to_string(), written, "written again");
    assert_eq!(proof.unverified_extra(), None, "no extra data");
    let proven = proof.verify(&entry, &policy).expect("a valid proof");
    assert_eq!(proven.leaf_index, case["index"].as_u64(), "the index is proven");
    assert_eq!(proven.checkpoint.verified().checkpoint().size(), 7, "so is the size");

    let extra = proof.clone().with_extra(b"data".to_vec());
    let extra = LogProof::read(extra.to_string().as_bytes()).expect("a proof file");
    assert_eq!(extra.unverified_extra(), Some(&b"data"[..]), "the extra data is shown");
    assert!(extra.verify(&entry, &policy).is_ok(), "and does not matter");

    let read = |text: &str| LogProof::read(text.as_bytes());
    let check = |text: &str| category(read(text).and_then(|proof| proof.verify(&entry, &policy)));
    let other = category(proof.verify(&[0; 32], &policy));
    assert_eq!(other, Some(Category::Proof), "another entry");
    let index = |to: &str| written.replacen("index 4", to, 1);
    assert_eq!(check(&index("index 5")), Some(Category::Proof), "another index");
    assert_eq!(check(&index("index 7")), Some(Category::Proof), "an index past the end");
    let one_witness = written
        .lines()
        .filter(|line| !line.contains("witness2"))
        .fold(String::new(), |text, line| text + line + "\n");
    assert_eq!(check(&one_witness), Some(Category::Quorum), "one witness of two");
    let path_line = written.lines().nth(2).expect("a path");
    for (what, text) in [
        ("another first line", written.replacen("@v1", "@v2", 1)),
        ("no index", written.replacen("index 4\n", "", 1)),
        ("an index with a zero", index("index 04")),
        ("extra data that is not base64", index("extra *\nindex 4")),
        ("extra data after the index", index("index 4\nextra AA==")),
        ("a short hash", written.replacen(path_line, "AAAA", 1)),
        ("no checkpoint", written.split("\n\n").next().expect("a part").to_owned() + "\n"),
    ] {
        assert_eq!(category(read(&text)), Some(Category::Note), "{what}");
    }
    let short = written.replacen(&format!("{path_line}\n"), "", 1);
    assert_eq!(category(read(&short)), Some(Category::Proof), "a short path");
    let elsewhere = InclusionProof::new(0, 1, vec![]);
    let got = category(LogProof::new(elsewhere, proof.checkpoint().clone()));
    assert_eq!(got, Some(Category::Proof), "a proof for another size");
}

#[test]
fn a_checkpoint_proves_the_position_in_a_receipt() {
    let receipts = vectors("receipt.json");
    let checkpoints = vectors("checkpoint.json");
    let seven = read(note(&checkpoints, "log-only")).verify(&[log_key(&checkpoints)], &[]);
    let seven = seven.expect("the log signed it");
    let entry = bytes(&receipts, "entry");
    let position = |name: &str, checkpoint: &VerifiedCheckpoint| {
        let case = cases(&receipts, "accept").iter().find(|case| text(case, "name") == name);
        let case = case.expect("the case");
        let log = TrustedLog::with_key(vector_key(text(case, "key")));
        let receipt = Receipt::read(&bytes(case, "receipt")).expect(name);
        let verified = receipt.verify(&entry, &log).expect(name);
        verified.position(checkpoint).map(|found| found.map(|at| (at.tree_size, at.leaf_index)))
    };
    assert_eq!(position("es256", &seven), Ok(Some((7, Some(4)))), "entry 4 of 7");
    let edited = category(position("size-edited", &seven));
    assert_eq!(edited, Some(Category::Proof), "the stated size was changed");
    assert_eq!(position("two-entries", &seven), Ok(None), "a receipt of another moment");
}

/// With two equal entries side by side the path of one is that of the other.
#[test]
fn equal_entries_leave_the_index_open() {
    let log = Party::new(ORIGIN, SignatureType::Ed25519);
    let policy = Policy::read(format!("log {}\nquorum none\n", log.line).as_bytes());
    let policy = policy.expect("a policy");
    let entries = [[1; 32], [1; 32], [2; 32]];
    let leaves = entries.map(|entry| tree::leaf_hash(&entry));
    let index = |index: u8| {
        let path =
            tree::inclusion_proof::<tree::TreeError>(index.into(), 3, tree::from_leaves(&leaves));
        let proof = InclusionProof::new(index.into(), 3, path.expect("the leaves are there"));
        let note = verified(&log, 3, root(&leaves)).note().clone();
        let proof = LogProof::new(proof, note).expect("the same size");
        let entry = entries[usize::from(index)];
        proof.verify(&entry, &policy).expect("a valid proof").leaf_index
    };
    assert_eq!([index(0), index(1), index(2)], [None, None, Some(2)], "only 2 is certain");
}

proptest! {
    /// One changed bit makes a checkpoint fail, or it is in a signature that
    /// is then one of an unknown key.
    #[test]
    fn a_changed_checkpoint_fails(at in any::<prop::sample::Index>(), bit in 0..8_u32) {
        let file = vectors("checkpoint.json");
        let original = note(&file, "log-only");
        let mut changed = original.as_bytes().to_vec();
        let at = at.index(changed.len());
        changed[at] ^= 1 << bit;
        let result =
            SignedCheckpoint::read(&changed).and_then(|note| note.verify(&[log_key(&file)], &[]));
        prop_assert!(result.is_err(), "bit {} of byte {}", bit, at);
    }

    #[test]
    fn no_input_panics(
        text in prop::collection::vec(any::<u8>(), 0..200),
        line in "[a-c]{0,2}\\+?[0-9a-f]{0,8}\\+?[A-Za-z0-9+/=]{0,50}",
    ) {
        let _ = SignedCheckpoint::read(&text);
        let _ = LogProof::read(&text);
        let _ = Policy::read(&text);
        let _ = read_conflict(&text);
        let _ = line.parse::<KeyLine>();
    }
}

#[test]
fn only_the_ml_dsa_signature_is_post_quantum() {
    assert!(SignatureType::MlDsa44Cosignature.is_post_quantum(), "type 6");
    for classical in [SignatureType::Ed25519, SignatureType::Ed25519Cosignature] {
        assert!(!classical.is_post_quantum(), "{classical:?}");
    }
}
