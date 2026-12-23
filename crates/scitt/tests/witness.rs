// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The decision of a witness: docs/vectors/witness.json, and what a file cannot
//! show.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Signer, cases, text, vectors};
use scitt::checkpoint::{
    Checkpoint, KeyLine, Relation, SignatureType, SignedCheckpoint, add_checkpoint_request,
    read_conflict,
};
use scitt::key::{KeyType, PublicKey};
use scitt::statement::HashAlgorithm;
use scitt::tree::{self, Hash};
use scitt::witness::{
    Latest, MAX_CLOCK_STEP, MAX_REQUEST_LEN, Refusal, StateError, Witness, monitoring_path,
};
use scitt::{Category, Error};
use serde_json::Value;

const ORIGIN: &str = "log.example/1";
const NAME: &str = "w.example";

struct Party {
    signer: Signer,
    line: KeyLine,
}

fn party(name: &str, signature_type: SignatureType) -> Party {
    let key_type = match signature_type {
        SignatureType::MlDsa44Cosignature => KeyType::MlDsa44,
        _ => KeyType::Ed25519,
    };
    let signer = Signer::generate(key_type);
    let key = PublicKey::from_raw(key_type, signer.raw_public_key()).expect("a key");
    Party { signer, line: KeyLine::new(name, signature_type, key).expect("a name") }
}

/// A log and a witness that knows it, each with a post-quantum key.
fn log_and_witness() -> (Party, Party, Witness) {
    let log = party(ORIGIN, SignatureType::MlDsa44Cosignature);
    let own = party(NAME, SignatureType::MlDsa44Cosignature);
    let witness = Witness::new(vec![own.line.clone()], vec![log.line.clone()]).expect("a witness");
    (log, own, witness)
}

fn leaves(count: u64) -> Vec<Hash> {
    (0..count).map(|n| tree::leaf_hash(&n.to_be_bytes())).collect()
}

fn checkpoint(size: u64) -> Checkpoint {
    let root = tree::root(size, tree::from_leaves(&leaves(size))).expect("the leaves are there");
    Checkpoint::new(ORIGIN, size, root).expect("a checkpoint")
}

fn signed(by: &Party, checkpoint: Checkpoint) -> SignedCheckpoint {
    let signature = by.signer.sign(&checkpoint.to_be_signed(&by.line, 7));
    let mut signed = SignedCheckpoint::new(checkpoint);
    signed.add_signature(&by.line, 7, &signature).expect("a signature");
    signed
}

fn path(older: u64, newer: u64) -> Vec<Hash> {
    let leaves = leaves(newer);
    tree::consistency_proof(older, newer, tree::from_leaves(&leaves)).expect("a path")
}

/// The body of a request, which the library does not write if it makes no
/// sense.
fn body(older: &str, path: &[Hash], signed: &SignedCheckpoint) -> Vec<u8> {
    let path: Vec<String> = path.iter().map(|hash| STANDARD.encode(hash) + "\n").collect();
    format!("old {older}\n{}\n{signed}", path.concat()).into_bytes()
}

/// The whole way of a request. Returns the answer and the text stored, `None`
/// if nothing was signed or stored.
fn answer(
    witness: &Witness,
    latest: &mut Latest,
    body: &[u8],
    now: u64,
    mut sign: impl FnMut(&KeyLine, &[u8]) -> Vec<u8>,
) -> Result<(String, Option<String>), Refusal> {
    let unsigned = witness.read(body)?.check(latest, now)?;
    let (mut signatures, mut stored) = (0, None);
    let unstored = unsigned.sign(|key, message| {
        signatures += 1;
        Ok::<_, Error>(sign(key, message))
    });
    let answer = unstored.expect("a good signature").store(|text| {
        stored = Some(text.to_owned());
        Ok::<_, Error>(())
    });
    assert_eq!(signatures > 0, stored.is_some(), "signed and stored, or neither");
    Ok((answer.expect("it is stored"), stored))
}

/// The state after the log has shown `size` entries to the witness.
fn state(log: &Party, own: &Party, witness: &Witness, size: u64) -> (Latest, String) {
    let mut latest = witness.first(ORIGIN).expect("a known log");
    let request = body("0", &[], &signed(log, checkpoint(size)));
    let sign = |_: &KeyLine, message: &[u8]| own.signer.sign(message);
    let (_, stored) = answer(witness, &mut latest, &request, 100, sign).expect("the first one");
    (latest, stored.expect("it is stored"))
}

fn note_text(latest: &Latest) -> Option<String> {
    latest.note().map(ToString::to_string)
}

fn category<T>(result: Result<T, Error>) -> Option<Category> {
    result.err().map(|error| error.category())
}

/// The ML-DSA signature in the answer that a vector expects.
fn expected_signature(step: &Value) -> Vec<u8> {
    let line = text(step, "body").trim_end();
    let value = STANDARD.decode(line.rsplit(' ').next().expect("a value")).expect("base64");
    value[12..].to_vec() // After the key id and the time.
}

#[test]
fn the_vectors_are_answered() {
    let file = vectors("witness.json");
    let key: KeyLine = text(&file, "witness").parse().expect("a key line");
    for run in cases(&file, "runs") {
        let logs: Vec<KeyLine> = cases(run, "logs")
            .iter()
            .map(|line| line.as_str().expect("a text").parse().expect("a key line"))
            .collect();
        let origin = logs[0].name().to_owned();
        let witness = Witness::new(vec![key.clone()], logs).expect("a witness");
        let mut latest = witness.first(&origin).expect("a known log");
        for step in cases(run, "steps") {
            let name = text(step, "name");
            let request = text(step, "request").as_bytes();
            let time = step["time"].as_u64().expect("a time");
            let before = note_text(&latest);
            let sign = |_: &KeyLine, _: &[u8]| expected_signature(step);
            let result = answer(&witness, &mut latest, request, time, sign);
            let status = result.as_ref().map_or_else(Refusal::status, |_| 200);
            assert_eq!(Some(u64::from(status)), step["status"].as_u64(), "{name}: the status");
            let evidence = match &result {
                Err(refusal) if refusal.suspect().is_some() => Some("suspect"),
                Err(refusal) => refusal.fork().map(|_| "fork"),
                Ok(_) => None,
            };
            assert_eq!(evidence, step["evidence"].as_str(), "{name}: the evidence");
            match result {
                Ok((body, stored)) => {
                    assert_eq!(body, text(step, "body"), "{name}: the answer");
                    assert_eq!(stored.is_none(), step["again"] == true, "{name}: stored");
                    let stored = stored.or(before).expect("there is a state");
                    // As after a new start.
                    latest = witness.latest(&origin, stored.as_bytes()).expect(name);
                    assert_eq!(note_text(&latest).as_ref(), Some(&stored), "{name}: the state");
                    assert_eq!(latest.time(), Some(time), "{name}: the time");
                    assert!(stored.ends_with(&body), "{name}: the answer is in the state");
                    let lines = stored.lines().filter(|line| line.starts_with('\u{2014}'));
                    assert_eq!(lines.count(), 2, "{name}: the log and the witness, nobody else");
                }
                Err(refusal) => {
                    assert_eq!(note_text(&latest), before, "{name}: the state is as before");
                    if let Some(body) = step["body"].as_str() {
                        assert_eq!(refusal.body(), body, "{name}: the size");
                    }
                }
            }
        }
    }
}

/// With the side of the log from the library, and both types of key.
#[test]
fn a_witness_follows_a_log_and_its_answer_counts() {
    let log = party(ORIGIN, SignatureType::MlDsa44Cosignature);
    let own = [
        party(NAME, SignatureType::MlDsa44Cosignature),
        party(NAME, SignatureType::Ed25519Cosignature),
    ];
    let keys: Vec<KeyLine> = own.iter().map(|own| own.line.clone()).collect();
    let logs = std::slice::from_ref(&log.line);
    let witness = Witness::new(keys.clone(), logs.to_vec()).expect("a witness");
    let mut latest = witness.first(ORIGIN).expect("a known log");
    assert_eq!((latest.origin(), latest.time()), (ORIGIN, None), "a new log");
    for (now, size) in (100..).zip([0, 0, 1, 3, 3, 8, 13]) {
        let older = latest.note().map_or(0, |note| note.checkpoint().size());
        let mut note = signed(&log, checkpoint(size));
        let request = add_checkpoint_request(older, &path(older, size), &note).expect("a request");
        let sign = |key: &KeyLine, message: &[u8]| {
            let own = own.iter().find(|own| own.line == *key).expect("one of its keys");
            own.signer.sign(message)
        };
        let result = answer(&witness, &mut latest, request.as_bytes(), now, sign);
        let (lines, _) = result.expect("it extends the last one");
        assert_eq!(note.add_witness_answer(lines.as_bytes(), &keys), Ok(2), "{size}: two lines");
        let verified = note.verify(logs, &keys).expect("signed");
        let times: Vec<u64> = verified.cosignatures().iter().map(|one| one.time).collect();
        assert_eq!(times, [now, now], "{size}: both count");
    }
}

#[test]
fn a_fork_is_handed_over_with_both_checkpoints() {
    let (log, own, witness) = log_and_witness();
    let (mut latest, _) = state(&log, &own, &witness, 3);
    let mut other = signed(&log, Checkpoint::new(ORIGIN, 3, [5; 32]).expect("a checkpoint"));
    let bare = other.clone();
    let stranger = party("other.example", SignatureType::MlDsa44Cosignature);
    let signature = stranger.signer.sign(b"anything");
    other.add_signature(&stranger.line, 7, &signature).expect("a line that nobody knows");
    for (older, path, status) in
        [("3", vec![], 422), ("3", vec![[0; 32]], 422), ("0", vec![], 409), ("2", vec![], 409)]
    {
        let request = witness.read(&body(older, &path, &other)).expect("the log signed it");
        let refusal = request.check(&mut latest, 200).expect_err("a fork");
        assert_eq!(refusal.status(), status, "from {older}");
        let fork = refusal.fork().expect("evidence");
        assert_eq!(Some(&fork.first), latest.note(), "from {older}: the first");
        assert_eq!(fork.second, bare, "from {older}: the second, without other lines");
        let verify = |note: &SignedCheckpoint| {
            note.verify(std::slice::from_ref(&log.line), &[]).expect("the log signed it")
        };
        let relation = verify(&fork.first).compare(&verify(&fork.second), &[]);
        assert!(matches!(relation, Ok(Relation::Fork(_))), "from {older}: others see it too");
    }
}

/// The path can be wrong, so it is kept apart from a fork.
#[test]
fn a_wrong_path_is_not_a_fork() {
    let (log, own, witness) = log_and_witness();
    let (mut latest, _) = state(&log, &own, &witness, 3);
    let eight = signed(&log, checkpoint(8));
    for path in [vec![], path(4, 8), vec![[0; 32]; 63]] {
        let request = witness.read(&body("3", &path, &eight)).expect("the log signed it");
        let refusal = request.check(&mut latest, 200).expect_err("a wrong path");
        assert_eq!((refusal.status(), refusal.fork()), (422, None), "no fork");
        assert_eq!(refusal.suspect(), Some(&eight), "the checkpoint is handed over");
    }
}

/// A 409 for a smaller or larger checkpoint is the daily case of a log that
/// lost an answer.
#[test]
fn a_conflict_tells_the_size() {
    let (log, own, witness) = log_and_witness();
    let (mut latest, _) = state(&log, &own, &witness, 3);
    for size in [2, 3, 8] {
        let request = witness.read(&body("1", &[], &signed(&log, checkpoint(size))));
        let refusal = request.expect("a request").check(&mut latest, 200).expect_err("409");
        assert_eq!((refusal.status(), refusal.fork()), (409, None), "{size}");
        assert_eq!(refusal.content_type(), "text/x.tlog.size", "{size}: the type");
        assert_eq!(read_conflict(refusal.body().as_bytes()), Ok(3), "{size}: the log reads it");
    }
}

/// Without a stored state there is no answer, and nothing changes.
#[test]
fn nothing_changes_if_signing_or_storing_fails() {
    let (log, own, witness) = log_and_witness();
    let (mut latest, before) = state(&log, &own, &witness, 3);
    let request = body("3", &path(3, 8), &signed(&log, checkpoint(8)));
    let read = || witness.read(&request).expect("a request");

    let unsigned = read().check(&mut latest, 200).expect("it extends the last one");
    let other = party(NAME, SignatureType::MlDsa44Cosignature);
    let false_signature = unsigned.sign(|_, message| Ok(other.signer.sign(message)));
    assert_eq!(category(false_signature), Some(Category::Signature), "another key");
    let unsigned = read().check(&mut latest, 200).expect("it extends the last one");
    let failed = unsigned.sign(|_, _| Err(Error::from(tree::TreeError::MissingHash)));
    assert_eq!(category(failed), Some(Category::Proof), "the error of the caller");
    assert_eq!(note_text(&latest).as_ref(), Some(&before), "as before");

    let unsigned = read().check(&mut latest, 200).expect("it extends the last one");
    let unstored = unsigned.sign(|_, message| Ok::<_, Error>(own.signer.sign(message)));
    let unstored = unstored.expect("signed");
    let shown = format!("{unstored:?}");
    assert!(shown.contains("size: 8"), "{shown}");
    assert!(!shown.contains(NAME) && !shown.contains("signature"), "no answer yet: {shown}");
    let failed = unstored.store(|_| Err("the disk is full"));
    assert_eq!(failed, Err("the disk is full"), "no answer");
    assert_eq!(note_text(&latest), Some(before), "as before");
    assert_eq!(latest.time(), Some(100), "as before");
}

#[test]
fn a_state_is_read_only_if_the_witness_signed_it() {
    let (log, own, witness) = log_and_witness();
    let (_, stored) = state(&log, &own, &witness, 3);
    let latest =
        |witness: &Witness, origin: &str, text: &str| witness.latest(origin, text.as_bytes()).err();
    let served = |origin: &str, text: &str| witness.read_served(origin, text.as_bytes());
    assert_eq!(latest(&witness, ORIGIN, &stored), None, "as it is");
    let found = served(ORIGIN, &stored).expect("the witness signed it");
    assert_eq!((found.size, found.time), (3, 100), "what it signed");
    assert_eq!(&found.root, checkpoint(3).root(), "what it signed");

    let bare = signed(&log, checkpoint(3)).to_string();
    let changed = stored.replacen("\n3\n", "\n2\n", 1);
    for (text, error) in
        [(bare.as_str(), StateError::NotOurs), (&changed, StateError::FalseSignature)]
    {
        assert_eq!(latest(&witness, ORIGIN, text), Some(error), "a state");
        assert_eq!(served(ORIGIN, text), Err(error), "served");
    }
    let malformed = latest(&witness, ORIGIN, "no checkpoint\n");
    assert!(matches!(malformed, Some(StateError::Malformed(_))), "{malformed:?}");

    // The signature of the witness alone shows what it signed, but is no state.
    let own_line = stored.lines().last().expect("a line");
    let without_log = format!("{}\n{own_line}\n", checkpoint(3));
    assert_eq!(latest(&witness, ORIGIN, &without_log), Some(StateError::LogSignature), "alone");
    assert_eq!(served(ORIGIN, &without_log), Ok(found), "alone, but served");

    // The same origin with another key is another log.
    let other_key = party(ORIGIN, SignatureType::MlDsa44Cosignature).line;
    let second = party("log.example/2", SignatureType::MlDsa44Cosignature).line;
    let other = Witness::new(vec![own.line.clone()], vec![other_key]).expect("a witness");
    assert_eq!(latest(&other, ORIGIN, &stored), Some(StateError::LogSignature), "another key");
    let both = Witness::new(vec![own.line], vec![log.line, second]).expect("a witness");
    assert_eq!(latest(&both, "log.example/2", &stored), Some(StateError::OtherLog), "another log");
    let unknown = Some(StateError::UnknownLog);
    assert_eq!(latest(&both, "log.example/3", &stored), unknown, "unknown");
    assert_eq!(both.first("log.example/3").err(), unknown, "unknown");
}

/// The newest signature counts, or time could go back.
#[test]
fn the_time_of_a_state_is_the_latest_one() {
    let log = party(ORIGIN, SignatureType::MlDsa44Cosignature);
    let own = [
        party(NAME, SignatureType::MlDsa44Cosignature),
        party(NAME, SignatureType::Ed25519Cosignature),
    ];
    let keys = own.iter().map(|own| own.line.clone()).collect();
    let witness = Witness::new(keys, vec![log.line.clone()]).expect("a witness");
    for times in [[100, 150], [150, 100]] {
        let mut note = signed(&log, checkpoint(3));
        for (own, time) in own.iter().zip(times) {
            let signature = own.signer.sign(&note.checkpoint().to_be_signed(&own.line, time));
            note.add_signature(&own.line, time, &signature).expect("a signature");
        }
        let text = note.to_string();
        let latest = witness.latest(ORIGIN, text.as_bytes()).expect("a state");
        assert_eq!(latest.time(), Some(150), "{times:?}: a state");
        let served = witness.read_served(ORIGIN, text.as_bytes()).expect("signed");
        assert_eq!(served.time, 150, "{times:?}: served");
    }
}

#[test]
fn only_the_state_of_this_log_and_witness_is_compared() {
    let log = party(ORIGIN, SignatureType::MlDsa44Cosignature);
    let own = party(NAME, SignatureType::MlDsa44Cosignature).line;
    let second = party("log.example/2", SignatureType::MlDsa44Cosignature).line;
    let make = || Witness::new(vec![own.clone()], vec![log.line.clone(), second.clone()]);
    let (witness, again) = (make().expect("a witness"), make().expect("a witness"));
    let request = body("0", &[], &signed(&log, checkpoint(3)));
    let status = |latest: Result<Latest, StateError>| {
        let request = witness.read(&request).expect("a request");
        assert_eq!(request.origin(), ORIGIN, "the name of the log");
        let mut latest = latest.expect("a known log");
        request.check(&mut latest, 200).err().map(|refusal| refusal.status())
    };
    assert_eq!(status(witness.first(ORIGIN)), None, "the right one");
    assert_eq!(status(witness.clone().first(ORIGIN)), None, "a clone is the same witness");
    assert_eq!(status(witness.first("log.example/2")), Some(500), "another log");
    assert_eq!(status(again.first(ORIGIN)), Some(500), "a witness that was made again");
}

/// Anybody can send the public checkpoint again. The log that asks for the
/// answer it lost gets it, and the repetition costs no signature.
#[test]
fn an_idle_log_gets_its_answer_again() {
    let (log, own, witness) = log_and_witness();
    let (mut latest, stored) = state(&log, &own, &witness, 3);
    let lines = stored.split_inclusive('\n').next_back().expect("the line of the witness");
    let request = body("3", &[], &signed(&log, checkpoint(3)));
    let no_signature = |_: &KeyLine, _: &[u8]| -> Vec<u8> { panic!("nothing is signed") };
    for _ in 0..3 {
        let again = answer(&witness, &mut latest, &request, 100, no_signature);
        assert_eq!(again, Ok((lines.to_owned(), None)), "in the same second");
    }
    let sign = |_: &KeyLine, message: &[u8]| own.signer.sign(message);
    let later = answer(&witness, &mut latest, &request, 101, sign).expect("a second later");
    assert!(later.1.is_some(), "a new time is signed and stored");
    assert_eq!(latest.time(), Some(101), "the new time");
}

/// An answer that lacks a key of the witness is not given again.
#[test]
fn a_new_key_of_the_witness_signs_at_once() {
    let (log, own, witness) = log_and_witness();
    let (_, stored) = state(&log, &own, &witness, 3);
    let second = party(NAME, SignatureType::Ed25519Cosignature);
    let keys = vec![own.line.clone(), second.line.clone()];
    let witness = Witness::new(keys, vec![log.line.clone()]).expect("a witness");
    let mut latest = witness.latest(ORIGIN, stored.as_bytes()).expect("one key signed it");
    let request = body("3", &[], &signed(&log, checkpoint(3)));
    let sign = |key: &KeyLine, message: &[u8]| {
        let signer = if *key == own.line { &own.signer } else { &second.signer };
        signer.sign(message)
    };
    let (lines, _) = answer(&witness, &mut latest, &request, 100, sign).expect("a request");
    assert_eq!(lines.lines().count(), 2, "both keys");
}

/// A classical key beside a post-quantum one is as good as unknown: it cannot
/// make a fork or move the state.
#[test]
fn a_classical_key_counts_only_alone() {
    let (log, own, _) = log_and_witness();
    let classical = party(ORIGIN, SignatureType::Ed25519);
    let fork = Checkpoint::new(ORIGIN, 3, [5; 32]).expect("a checkpoint");
    let request = body("3", &[], &signed(&classical, fork));
    // In either order of the file.
    for logs in [[&classical, &log], [&log, &classical]] {
        let logs = logs.map(|log| log.line.clone()).to_vec();
        let witness = Witness::new(vec![own.line.clone()], logs).expect("a witness");
        assert_eq!(witness.classical_logs().count(), 0, "no warning");
        let (_, stored) = state(&log, &own, &witness, 3);
        assert!(stored.contains(NAME), "the state");
        let refusal = witness.read(&request).expect_err("not signed");
        assert_eq!(refusal, Refusal::Signature, "the classical key alone");
    }

    let logs = vec![classical.line.clone()];
    let witness = Witness::new(vec![own.line.clone()], logs).expect("a witness");
    let warned: Vec<&KeyLine> = witness.classical_logs().collect();
    assert_eq!(warned, [&classical.line], "the operator is warned");
    let (mut latest, _) = state(&classical, &own, &witness, 3);
    let refusal = witness.read(&request).expect("signed").check(&mut latest, 200);
    assert!(refusal.expect_err("a fork").fork().is_some(), "it counts where it is alone");
}

/// Of the keys that count, one that signed is enough, and none may be false.
#[test]
fn every_known_signature_has_to_verify() {
    let (log, second) = (
        party(ORIGIN, SignatureType::MlDsa44Cosignature),
        party(ORIGIN, SignatureType::MlDsa44Cosignature),
    );
    let own = party(NAME, SignatureType::MlDsa44Cosignature).line;
    let logs = vec![log.line.clone(), second.line.clone()];
    let witness = Witness::new(vec![own], logs).expect("a witness");
    let mut note = signed(&log, checkpoint(3));
    assert!(witness.read(&body("0", &[], &note)).is_ok(), "one of two");
    let signature = second.signer.sign(b"something else");
    note.add_signature(&second.line, 7, &signature).expect("a line");
    let refusal = witness.read(&body("0", &[], &note)).expect_err("a false signature");
    assert_eq!(refusal, Refusal::Signature, "beside a good one");
}

#[test]
fn time_does_not_go_back_or_jump() {
    let (log, own, witness) = log_and_witness();
    let (mut latest, _) = state(&log, &own, &witness, 3);
    let request = body("3", &path(3, 8), &signed(&log, checkpoint(8)));
    let check = |latest: &mut Latest, now| {
        witness.read(&request).expect("a request").check(latest, now).err()
    };
    for now in [0, 99] {
        assert_eq!(check(&mut latest, now), Some(Refusal::ClockBehind), "{now}");
    }
    let last = 100 + MAX_CLOCK_STEP;
    for now in [100, last] {
        assert_eq!(check(&mut latest, now), None, "{now}");
    }
    for now in [last + 1, u64::MAX] {
        assert_eq!(check(&mut latest, now), Some(Refusal::ClockAhead), "{now}");
    }
    assert_eq!((Refusal::ClockBehind.status(), Refusal::ClockAhead.status()), (503, 503), "both");

    // The operator says that the clock is right.
    latest.confirm_clock(last + 1);
    assert_eq!(check(&mut latest, last + 1), None, "confirmed");
    assert_eq!(check(&mut latest, 99), Some(Refusal::ClockBehind), "still not back");
    let last = last + 1 + MAX_CLOCK_STEP;
    assert_eq!(check(&mut latest, last + 1), Some(Refusal::ClockAhead), "counted from there");

    let first = |now| {
        let request = witness.read(&body("0", &[], &signed(&log, checkpoint(3))));
        let mut new = witness.first(ORIGIN).expect("a known log");
        request.expect("a request").check(&mut new, now).err()
    };
    assert_eq!(first(0), Some(Refusal::ClockBehind), "0 is no time");
    assert_eq!(first(1_798_000_000), None, "any time for a new log");
    assert_eq!(first(1_798_000_000_000), Some(Refusal::ClockAhead), "milliseconds");
}

#[test]
fn a_request_has_one_form() {
    let (log, _, witness) = log_and_witness();
    let note = signed(&log, checkpoint(8));
    let read = |body: &[u8]| witness.read(body).map(|_| ());
    let malformed = |result: Result<(), Refusal>| match result {
        Err(Refusal::Malformed(error)) => Some(error.category()),
        other => panic!("{other:?}"),
    };
    assert_eq!(read(&body("3", &[[1; 32]; 63], &note)), Ok(()), "63 hashes");
    assert_eq!(read(&body("8", &[], &note)), Ok(()), "the same size");
    for older in ["9", "-1", "03", "", " 3", "3 ", "9223372036854775808"] {
        let result = malformed(read(&body(older, &[], &note)));
        assert_eq!(result, Some(Category::Note), "{older:?}");
    }
    let good = String::from_utf8(body("3", &path(3, 8), &note)).expect("a text");
    let hash_of_31 = format!("old 3\n{}\n", STANDARD.encode([1; 31]));
    let root = STANDARD.encode(checkpoint(8).root());
    for (what, changed) in [
        ("no first line", good.replacen("old 3\n", "", 1)),
        ("another first word", good.replacen("old", "new", 1)),
        ("a path that is not base64", good.replacen("old 3\n", "old 3\nabc\n", 1)),
        ("a hash of 31 bytes", good.replacen("old 3\n", &hash_of_31, 1)),
        ("a root of 3 bytes", good.replacen(&root, "AAAA", 1)),
        ("no empty line", good.replacen("\n\n", "\n", 1)),
        ("no end of the line", good.trim_end().to_owned()),
        ("a carriage return", good.replacen('\n', "\r\n", 1)),
        ("nothing", String::new()),
    ] {
        assert_ne!(changed, good, "{what}: it is changed");
        assert_eq!(malformed(read(changed.as_bytes())), Some(Category::Note), "{what}");
    }
}

/// Lines after the limit are not decoded, and a checkpoint as long as a request
/// can have it can be stored and read again.
#[test]
fn limits_come_first_and_leave_room_for_the_state() {
    let log = party(ORIGIN, SignatureType::Ed25519);
    let own = party(NAME, SignatureType::MlDsa44Cosignature);
    let witness = Witness::new(vec![own.line], vec![log.line.clone()]).expect("a witness");
    let hash = STANDARD.encode([1; 32]) + "\n";
    let request = format!("old 3\n{}not base64\n\nno checkpoint\n", hash.repeat(63));
    let refusal = witness.read(request.as_bytes()).expect_err("64 lines");
    assert!(refusal.to_string().contains("63 hashes"), "{refusal}");

    // An extension line fills the request to its last byte.
    let request = |fill: usize| {
        let text = format!("{}{}\n", checkpoint(3), "a".repeat(fill));
        let signature = log.signer.sign(text.as_bytes());
        // The key id is the first 4 bytes of the hash in the key line.
        let id = log.line.to_string();
        let id = hex::decode(id.split('+').nth(1).expect("an id")).expect("hexadecimal");
        let value = STANDARD.encode([id, signature].concat());
        format!("old 0\n\n{text}\n\u{2014} {ORIGIN} {value}\n")
    };
    let fill = MAX_REQUEST_LEN - request(0).len();
    let longest = request(fill);
    assert_eq!(longest.len(), MAX_REQUEST_LEN, "the longest request");
    let over = witness.read(request(fill + 1).as_bytes()).map(|_| ());
    assert_eq!(over, Err(Refusal::TooLong), "one byte over");
    let over = witness.read(&vec![b'a'; MAX_REQUEST_LEN + 1]).map(|_| ());
    assert_eq!(over, Err(Refusal::TooLong), "the length comes before the form");
    assert_eq!(Refusal::TooLong.status(), 413, "its status");

    let mut latest = witness.first(ORIGIN).expect("a known log");
    let sign = |_: &KeyLine, message: &[u8]| own.signer.sign(message);
    let result = answer(&witness, &mut latest, longest.as_bytes(), 100, sign);
    let stored = result.expect("a good request").1.expect("it is stored");
    let again = witness.latest(ORIGIN, stored.as_bytes()).expect("the state is read again");
    assert_eq!(again.note(), latest.note(), "the same state");
}

#[test]
fn a_witness_is_not_a_log() {
    let ml_dsa = || party(NAME, SignatureType::MlDsa44Cosignature).line;
    let log = party(ORIGIN, SignatureType::Ed25519).line;
    let new =
        |keys: &[KeyLine], logs: &[KeyLine]| category(Witness::new(keys.to_vec(), logs.to_vec()));
    let own = ml_dsa();
    assert_eq!(new(&[own.clone(), ml_dsa()], std::slice::from_ref(&log)), None, "two keys");
    assert_eq!(new(std::slice::from_ref(&own), &[]), None, "no log yet");

    let same_key = |name| KeyLine::new(name, own.signature_type(), own.key().clone());
    let same_key = |name| same_key(name).expect("a key line");
    let logs = std::slice::from_ref(&log);
    for (what, keys, logs) in [
        ("no key", vec![], logs),
        ("a key for logs", vec![party(NAME, SignatureType::Ed25519).line], logs),
        ("two names", vec![own.clone(), same_key("x.example")], logs),
        ("a key twice", vec![own.clone(), own.clone()], logs),
        ("the key of a log", vec![own.clone()], &[same_key(ORIGIN)][..]),
        ("the name of a log", vec![own.clone()], &[ml_dsa()][..]),
    ] {
        assert_eq!(new(&keys, logs), Some(Category::Key), "{what}");
    }
    // Two keys with one key id, found by trying SHA-256 of numbers.
    let same_id: Vec<KeyLine> = [24_744_u64, 46_172]
        .iter()
        .map(|n| {
            let digest = HashAlgorithm::Sha256.digest(&n.to_le_bytes());
            let key = PublicKey::from_raw(KeyType::Ed25519, &digest).expect("32 bytes");
            KeyLine::new(NAME, SignatureType::Ed25519Cosignature, key).expect("a key line")
        })
        .collect();
    assert_ne!(same_id[0], same_id[1], "two keys");
    assert_eq!(new(&same_id, logs), Some(Category::Key), "the same key id");

    let many: Vec<KeyLine> =
        (0..17).map(|_| party(NAME, SignatureType::Ed25519Cosignature).line).collect();
    assert_eq!(new(&many[..16], logs), None, "16 keys");
    assert_eq!(new(&many, logs), Some(Category::Limit), "17 keys");
}

/// The digest of the origin was computed with sha256sum.
#[test]
fn the_newest_checkpoint_has_its_path() {
    let path = "/fc4dafa3f2d4604aae1fa59b9b5a7f83946e6e16a6aee48affb4acd08d1305a0/checkpoint";
    assert_eq!(monitoring_path(ORIGIN), path, "the path");
}
