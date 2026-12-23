// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Policy files and quorums.

#![allow(clippy::format_collect, clippy::format_push_string, reason = "short test texts")]

mod common;

use common::Signer;
use scitt::Category;
use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint, VerifiedCheckpoint};
use scitt::key::{KeyType, PublicKey};
use scitt::policy::Policy;

struct Party {
    signer: Signer,
    line: KeyLine,
}

fn party(name: &str, signature_type: SignatureType) -> Party {
    let signer = Signer::generate(KeyType::Ed25519);
    let key = PublicKey::from_raw(KeyType::Ed25519, signer.raw_public_key()).expect("a key");
    let line = KeyLine::new(name, signature_type, key).expect("a name");
    Party { signer, line }
}

/// A log and six witnesses, as in the example of tlog-policy.
struct World {
    log: Party,
    witnesses: Vec<Party>,
}

impl World {
    fn new() -> Self {
        let witness = |n| party(&format!("w{n}.example"), SignatureType::Ed25519Cosignature);
        let log = party("log.example", SignatureType::Ed25519);
        Self { log, witnesses: (0..6).map(witness).collect() }
    }

    /// The lines that define the log and the witnesses `w0` to `w5`.
    fn definitions(&self) -> String {
        let mut text = format!("log {} https://log.example/\n\n# six\n", self.log.line);
        for (n, witness) in self.witnesses.iter().enumerate() {
            text += &format!("  witness\tw{n}  {} \t\n", witness.line);
        }
        text
    }

    fn policy(&self, rest: &str) -> Result<Policy, Category> {
        let text = self.definitions() + rest;
        Policy::read(text.as_bytes()).map_err(|error| error.category())
    }

    /// A checkpoint signed by the log and by these witnesses.
    fn signed_by(&self, witnesses: &[usize]) -> SignedCheckpoint {
        let checkpoint = Checkpoint::new("log.example", 1, [0; 32]).expect("a checkpoint");
        let mut signed = SignedCheckpoint::new(checkpoint);
        let witnesses = witnesses.iter().map(|n| &self.witnesses[*n]);
        for party in std::iter::once(&self.log).chain(witnesses) {
            let signature = party.signer.sign(&signed.checkpoint().to_be_signed(&party.line, 1));
            signed.add_signature(&party.line, 1, &signature).expect("the first by this key");
        }
        signed
    }
}

#[test]
fn a_quorum_can_have_groups_of_groups() {
    let world = World::new();
    let policy =
        world.policy("group x 2 w0 w1 w2\ngroup y any w3 w4 w5\ngroup both all x y\nquorum both\n");
    let policy = policy.expect("a policy");
    assert_eq!(policy.logs()[0].url.as_deref(), Some("https://log.example/"), "the log's URL");
    assert_eq!(policy.witnesses().len(), 6, "six witnesses");
    for (witnesses, enough) in [
        (&[0, 1, 3][..], true),
        (&[1, 2, 5], true),
        (&[0, 1, 2, 3, 4, 5], true),
        (&[0, 1, 2], false),
        (&[0, 3, 4, 5], false),
        (&[], false),
    ] {
        let verified = policy.verify(&world.signed_by(witnesses)).expect("signed by the log");
        assert_eq!(policy.witnessed(&verified).is_some(), enough, "witnesses {witnesses:?}");
    }
}

#[test]
fn a_quorum_can_be_one_witness_or_nobody() {
    let world = World::new();
    let one = world.policy("quorum w1").expect("a policy without a final line end");
    let nobody = world.policy("quorum none\n").expect("a policy");
    let enough = |policy: &Policy, witnesses: &[usize]| {
        let verified = policy.verify(&world.signed_by(witnesses)).expect("signed by the log");
        policy.witnessed(&verified).is_some()
    };
    assert!(enough(&one, &[1]), "the witness");
    assert!(!enough(&one, &[0, 2]), "two others");
    assert!(enough(&nobody, &[]), "nobody is needed");
}

#[test]
fn the_log_must_be_one_of_the_policy() {
    let world = World::new();
    let policy = world.policy("quorum none\n").expect("a policy");
    let other = World::new();
    let signed = other.signed_by(&[]);
    let got = policy.verify(&signed).map_err(|error| error.category());
    assert_eq!(got.err(), Some(Category::Signature), "another key for the same origin");
    let verified: VerifiedCheckpoint =
        signed.verify(std::slice::from_ref(&other.log.line), &[]).expect("its own key");
    assert_eq!(policy.witnessed(&verified), None, "checked with a key the policy lacks");
    let no_logs = Policy::read(b"quorum none\n").expect("a policy without logs");
    assert!(no_logs.witnessed(&verified).is_some(), "the caller knows the log");
    let got = no_logs.verify(&signed).map_err(|error| error.category());
    assert_eq!(got.err(), Some(Category::Issuer), "a policy without logs knows none");

    // Two keys of one log: a signature by either is enough.
    let both = format!("log {}\nlog {}\nquorum none\n", world.log.line, other.log.line);
    let both = Policy::read(both.as_bytes()).expect("a policy");
    for (signer, what) in [(&world, "the first key"), (&other, "the second key")] {
        let verified = both.verify(&signer.signed_by(&[])).expect(what);
        assert_eq!(verified.log_keys(), std::slice::from_ref(&signer.log.line), "{what} signed");
        assert!(both.witnessed(&verified).is_some(), "{what} is one of the policy");
    }
}

#[test]
fn files_of_another_form_are_refused() {
    let world = World::new();
    let note = Err(Category::Note);
    let read = |rest: &str| world.policy(rest).map(|_| ());
    assert_eq!(read("group g 1 w0 w1\nquorum g\n"), Ok(()), "a policy");
    let first = &world.witnesses[0].line;
    let new = party("new.example", SignatureType::Ed25519Cosignature).line;
    let log = &world.log.line;
    let cosigning = SignatureType::Ed25519Cosignature;
    let same = KeyLine::new("l.example", cosigning, log.key().clone()).expect("a name");
    for (what, rest) in [
        ("no quorum", String::new()),
        ("two quorums", "quorum w0\nquorum w1\n".into()),
        ("an unknown quorum", "quorum w9\n".into()),
        ("a quorum of two", "quorum w0 w1\n".into()),
        ("a name used before it is defined", "group g any h\ngroup h any w0\nquorum g\n".into()),
        ("a group in itself", "group g any g\nquorum g\n".into()),
        ("none in a group", "group g any none\nquorum g\n".into()),
        ("a group named none", "group none any w0\nquorum none\n".into()),
        ("a group with the name of a witness", "group w0 any w1\nquorum w0\n".into()),
        ("a member twice", "group g any w0 w0\nquorum g\n".into()),
        ("a group without members", "group g any\nquorum g\n".into()),
        ("0 of 2", "group g 0 w0 w1\nquorum g\n".into()),
        ("3 of 2", "group g 3 w0 w1\nquorum g\n".into()),
        ("01 of 2", "group g 01 w0 w1\nquorum g\n".into()),
        ("some of 2", "group g some w0 w1\nquorum g\n".into()),
        ("a witness twice", format!("witness again {first}\nquorum w0\n")),
        ("a name twice", format!("witness w0 {new}\nquorum w0\n")),
        ("a log twice", format!("log {log}\nquorum w0\n")),
        ("a witness with the public key of the log", format!("witness l {same}\nquorum w0\n")),
        ("a log's key for a witness", format!("witness l {log}\nquorum w0\n")),
        ("a fourth word", format!("log {new} https://a https://b\nquorum w0\n")),
        ("another word", "logs\nquorum w0\n".into()),
        ("a carriage return", "quorum w0\r\n".into()),
    ] {
        assert_eq!(read(&rest), note, "{what}");
    }
    let after = format!("witness l {same}\nlog {log}\nquorum none\n");
    let after = Policy::read(after.as_bytes()).map_err(|error| error.category());
    assert_eq!(after.err(), Some(Category::Note), "the log after the witness");
    let wrong = format!("log {}\nquorum w0\n", log.to_string().replacen("log", "lag", 1));
    assert_eq!(read(&wrong), Err(Category::Key), "a key line with a wrong id");
}

/// A signature line has the name and the first four bytes of a hash. These two
/// keys were searched for: they have the same.
#[test]
fn two_keys_with_one_name_and_key_id_are_refused() {
    let line = |name: &str, number: u32| {
        let mut raw = [0; 1312];
        raw[..4].copy_from_slice(&number.to_be_bytes());
        let key = PublicKey::from_raw(KeyType::MlDsa44, &raw).expect("a key");
        let line = KeyLine::new(name, SignatureType::MlDsa44Cosignature, key).expect("a name");
        line.to_string()
    };
    let (one, two) = (line("w.example", 99_382), line("w.example", 104_616));
    assert_eq!(one[..18], two[..18], "the same name and key id");
    let read = |other: &str| {
        let text = format!("witness a {one}\nwitness b {other}\nquorum a\n");
        Policy::read(text.as_bytes()).map(|_| ()).map_err(|error| error.category())
    };
    assert_eq!(read(&two), Err(Category::Note));
    assert_eq!(read(&line("w.example", 1)), Ok(()), "another key id");
    assert_eq!(read(&line("v.example", 104_616)), Ok(()), "another name");
}

#[test]
fn a_policy_has_at_most_262_144_bytes() {
    let long = |len: usize| {
        let text = format!("quorum none\n#{}", "x".repeat(len - 13));
        assert_eq!(text.len(), len, "the length");
        Policy::read(text.as_bytes()).map(|_| ()).map_err(|error| error.category())
    };
    assert_eq!(long(262_144), Ok(()), "262,144 bytes");
    assert_eq!(long(262_145), Err(Category::Limit), "262,145 bytes");
}

#[test]
fn a_policy_has_at_most_32_of_a_kind() {
    let world = World::new();
    let groups = |count: usize| {
        let lines: String = (0..count).map(|n| format!("group g{n} any w0\n")).collect();
        world.policy(&(lines + "quorum g0\n")).map(|_| ())
    };
    assert_eq!(groups(32), Ok(()), "32 groups");
    assert_eq!(groups(33), Err(Category::Limit), "33 groups");
    let witnesses = |count: usize| {
        let line = |n| {
            let key = party(&format!("v{n}.example"), SignatureType::Ed25519Cosignature).line;
            format!("witness v{n} {key}\n")
        };
        let lines: String = (6..count).map(line).collect();
        world.policy(&(lines + "quorum w0\n")).map(|_| ())
    };
    assert_eq!(witnesses(32), Ok(()), "32 witnesses");
    assert_eq!(witnesses(33), Err(Category::Limit), "33 witnesses");
}
