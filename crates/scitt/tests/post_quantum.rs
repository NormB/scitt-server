// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The one answer for a statement, its receipt and its checkpoint: LIB-281 of
//! docs/spec.md.

mod common;

use common::{Signer, key_pair};
use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint, VerifiedCheckpoint};
use scitt::key::{Algorithm, PublicKey};
use scitt::policy::Policy;
use scitt::post_quantum::{Part, SignatureCheck};
use scitt::receipt::{InclusionProof, LogClaims, Receipt, TrustedLog, UnsignedReceipt};
use scitt::statement::{Draft, HashAlgorithm, Statement};
use scitt::tree;

const CLASSICAL: SignatureType = SignatureType::Ed25519Cosignature;
const POST_QUANTUM: SignatureType = SignatureType::MlDsa44Cosignature;

struct Party {
    signer: Signer,
    line: KeyLine,
}

fn party(name: &str, signature_type: SignatureType) -> Party {
    let key_type = if signature_type == POST_QUANTUM {
        scitt::key::KeyType::MlDsa44
    } else {
        scitt::key::KeyType::Ed25519
    };
    let signer = Signer::generate(key_type);
    let key = PublicKey::from_raw(key_type, signer.raw_public_key()).expect("a key");
    Party { signer, line: KeyLine::new(name, signature_type, key).expect("a name") }
}

/// A checkpoint of `log.example` with these signatures.
fn signed_by(parties: &[&Party]) -> SignedCheckpoint {
    let checkpoint = Checkpoint::new("log.example", 1, [1; 32]).expect("a checkpoint");
    let mut signed = SignedCheckpoint::new(checkpoint);
    for party in parties {
        let signature = party.signer.sign(&signed.checkpoint().to_be_signed(&party.line, 7));
        signed.add_signature(&party.line, 7, &signature).expect("a signature");
    }
    signed
}

fn statement(algorithm: Algorithm) -> (Vec<u8>, PublicKey) {
    let (signer, key) = key_pair(algorithm);
    let draft = Draft::hash_envelope("i", "s", HashAlgorithm::Sha256, &[0; 32]).expect("names");
    let unsigned = draft.key(&key).prepare(algorithm).expect("a statement");
    let bytes = unsigned.finish(&signer.sign(&unsigned.to_be_signed())).expect("a signature");
    (bytes, key)
}

#[test]
fn a_statement_and_its_receipt_are_named_if_they_are_classical() {
    let (post_quantum, classical) = (Algorithm::MlDsa65, Algorithm::Es256);
    for (of_statement, of_receipt, expected) in [
        (post_quantum, Algorithm::MlDsa87, &[][..]),
        (classical, post_quantum, &[Part::Statement]),
        // The same kind of key as ES256: the header says which one it was.
        (Algorithm::Esp256, post_quantum, &[Part::Statement]),
        (post_quantum, Algorithm::Ed25519, &[Part::Receipt]),
        (classical, Algorithm::Esp384, &[Part::Statement, Part::Receipt]),
    ] {
        let (bytes, issuer) = statement(of_statement);
        let read = Statement::read(&bytes).expect("a statement");
        let verified = read.verify(&issuer).expect("the issuer signed it");
        assert_eq!(verified.algorithm(), of_statement, "the statement's algorithm");

        let (signer, key) = key_pair(of_receipt);
        let proof = InclusionProof::new(0, 2, vec![tree::leaf_hash(b"other")]);
        let claims = LogClaims::new("log", "s", 7);
        let unsigned = UnsignedReceipt::new(&verified.entry(), &proof, &claims, &key, of_receipt);
        let unsigned = unsigned.expect("a receipt");
        let bytes = unsigned.finish(&signer.sign(&unsigned.to_be_signed())).expect("a signature");
        let receipt = Receipt::read(&bytes).expect("a receipt");
        assert_eq!(receipt.algorithm_number(), of_receipt.number(), "the number it states");
        let log = TrustedLog::with_key(key.clone());
        assert_eq!(log.keys(), [key], "the log's key");
        let registered = receipt.verify_statement(&verified, &log).expect("it verifies");
        assert_eq!(registered.receipt().algorithm(), of_receipt, "the receipt's algorithm");

        let check = SignatureCheck::of_registered(&registered);
        assert_eq!(check.classical(), expected, "{of_statement:?}, {of_receipt:?}");
        assert_eq!(check.is_post_quantum(), expected.is_empty(), "the same in one word");
        let alone = SignatureCheck::of_statement(&verified);
        assert_eq!(alone.is_post_quantum(), of_statement == post_quantum, "the statement alone");
        let alone = SignatureCheck::of_receipt(registered.receipt());
        assert_eq!(alone.is_post_quantum(), of_receipt.is_post_quantum(), "the receipt alone");

        // A classical checkpoint and too few witnesses are named after them.
        let ed25519 = party("log.example", SignatureType::Ed25519);
        let checkpoint = signed_by(&[&ed25519]).verify(&[ed25519.line], &[]).expect("signed");
        let witness = party("w.example", POST_QUANTUM).line;
        let policy = format!("witness w {witness}\nquorum w\n");
        let policy = Policy::read(policy.as_bytes()).expect("a policy");
        let all = check.checkpoint(&checkpoint).witnesses(&checkpoint, &policy);
        let parts = [expected, &[Part::Checkpoint, Part::Witnesses]].concat();
        assert_eq!(all.classical(), parts, "all four parts");
        assert_eq!(all.clone().checkpoint(&checkpoint), all, "a part is named once");
    }
}

fn post_quantum_statement(test: impl FnOnce(SignatureCheck)) {
    let (bytes, key) = statement(Algorithm::MlDsa65);
    let statement = Statement::read(&bytes).expect("a statement");
    test(SignatureCheck::of_statement(&statement.verify(&key).expect("signed")));
}

#[test]
fn a_checkpoint_needs_a_verified_ml_dsa_signature_of_the_log() {
    let log = [party("log.example", SignatureType::Ed25519), party("log.example", POST_QUANTUM)];
    let [ed25519, ml_dsa] = &log;
    let (both, one) = ([ed25519.line.clone(), ml_dsa.line.clone()], [ed25519.line.clone()]);
    post_quantum_statement(|check| {
        let named = |signers: &[&Party], keys: &[KeyLine]| {
            let verified = signed_by(signers).verify(keys, &[]).expect("the log signed it");
            check.clone().checkpoint(&verified).classical().to_vec()
        };
        assert_eq!(named(&[ed25519], &both), [Part::Checkpoint], "Ed25519 alone");
        assert_eq!(named(&[ml_dsa], &both), [], "ML-DSA alone");
        assert_eq!(named(&[ed25519, ml_dsa], &both), [], "both");
        // Nobody has checked the ML-DSA line if its key is not given.
        assert_eq!(named(&[ed25519, ml_dsa], &one), [Part::Checkpoint], "an unknown key");
    });
}

#[test]
fn witnesses_have_to_be_enough_without_the_classical_ones() {
    let log = party("log.example", POST_QUANTUM);
    let classical = [party("w0.example", CLASSICAL), party("w1.example", CLASSICAL)];
    let ml_dsa = [party("w2.example", POST_QUANTUM), party("w3.example", POST_QUANTUM)];
    let all: Vec<&Party> = classical.iter().chain(&ml_dsa).collect();
    let lines: Vec<String> =
        (0..).zip(&all).map(|(n, witness)| format!("witness w{n} {}\n", witness.line)).collect();
    let policy = |rest: &str| {
        let text = format!("log {}\n{}{rest}", log.line, lines.concat());
        Policy::read(text.as_bytes()).expect("a policy")
    };
    let checkpoint = |witnesses: &[usize], policy: &Policy| -> VerifiedCheckpoint {
        let witnesses = witnesses.iter().map(|n| all[*n]);
        let signers: Vec<&Party> = std::iter::once(&log).chain(witnesses).collect();
        policy.verify(&signed_by(&signers)).expect("the log signed it")
    };
    let two = policy("group g 2 w0 w1 w2 w3\nquorum g\n");
    let nested = policy("group a any w0 w2\ngroup b any w1 w3\ngroup c all a b\nquorum c\n");
    let nobody = policy("quorum none\n");
    post_quantum_statement(|check| {
        for (witnesses, policy, enough, post_quantum) in [
            (&[2, 3][..], &two, true, true),
            (&[0, 1, 2, 3], &two, true, true),
            (&[0, 2], &two, true, false),
            (&[0, 1], &two, true, false),
            (&[3], &two, false, false),
            (&[2, 3], &nested, true, true),
            (&[1, 2], &nested, true, false),
            (&[], &nobody, true, true),
            (&[0], &nobody, true, true),
        ] {
            let verified = checkpoint(witnesses, policy);
            assert_eq!(policy.witnessed(&verified).is_some(), enough, "{witnesses:?}: quorum");
            let expected = if post_quantum { &[][..] } else { &[Part::Witnesses] };
            let found = check.clone().witnesses(&verified, policy);
            assert_eq!(found.classical(), expected, "{witnesses:?}: post-quantum");
        }
    });
}

#[test]
fn a_part_has_a_word() {
    let parts = [Part::Statement, Part::Receipt, Part::Checkpoint, Part::Witnesses];
    let words = parts.map(|part| part.to_string());
    assert_eq!(words, ["statement", "receipt", "checkpoint", "witnesses"], "the words");
}
