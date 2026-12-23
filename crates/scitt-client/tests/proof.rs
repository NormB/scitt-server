// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Proof files and witness policies: CLI-111 to CLI-117 of docs/spec.md.
#![cfg(feature = "cli")]

mod common;

use common::{
    Ended, Log, NAME, ORIGIN, Place, Server, active, answer, checkpoint_key, checkpoint_line, hex,
    keys_json, signed, withdrawn, words,
};
use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::KeyType;
use scitt::log_proof::LogProof;
use scitt::receipt::InclusionProof;
use scitt::statement::CoseStatement;
use serde_json::{Value, json};

const TIME: u64 = 1_798_000_000;

/// Somebody who signs checkpoints.
struct Party {
    key: Log,
    line: KeyLine,
}

impl Party {
    fn new(name: &str, signature_type: SignatureType) -> Self {
        let key_type = match signature_type {
            SignatureType::MlDsa44Cosignature => KeyType::MlDsa44,
            _ => KeyType::Ed25519,
        };
        let key = Log::new(key_type);
        let line = KeyLine::new(name, signature_type, key.0.public_key().clone());
        Self { key, line: line.expect("a key line") }
    }

    fn sign(&self, checkpoint: &mut SignedCheckpoint, time: u64) {
        let message = checkpoint.checkpoint().to_be_signed(&self.line, time);
        let signature = self.key.0.sign(&message).expect("a signature");
        checkpoint.add_signature(&self.line, time, &signature).expect("a checkpoint");
    }
}

/// A checkpoint of two entries, of which the statement is the second, signed by
/// the usual key of the log.
fn checkpoint(statement: &[u8]) -> (InclusionProof, SignedCheckpoint) {
    let entry = CoseStatement::read(statement).expect("a statement").entry();
    let proof = InclusionProof::new(1, 2, vec![[7; 32]]);
    let root = scitt::tree::node_hash(&[7; 32], &scitt::tree::leaf_hash(&entry));
    let checkpoint = Checkpoint::new(ORIGIN, 2, root).expect("a checkpoint");
    (proof, SignedCheckpoint::new(checkpoint))
}

fn sign_as_log(checkpoint: &mut SignedCheckpoint) {
    let line: KeyLine = checkpoint_line(ORIGIN).parse().expect("a key line");
    let message = checkpoint.checkpoint().to_be_signed(&line, TIME);
    let signature = checkpoint_key().0.sign(&message).expect("a signature");
    checkpoint.add_signature(&line, TIME, &signature).expect("a checkpoint");
}

/// A statement in a log with three witnesses.
struct World {
    place: Place,
    witnesses: Vec<Party>,
}

const VERIFY: [&str; 7] =
    ["verify", "--issuer-key", "key.pub", "--witness-policy", "policy", "--proof", "proof"];

impl World {
    fn new() -> Self {
        let place = Place::with_statement();
        let witness = |n| Party::new(&format!("w{n}.example"), SignatureType::MlDsa44Cosignature);
        let world = Self { place, witnesses: (1..=3).map(witness).collect() };
        world.policy("group most 2 w1 w2 w3\nquorum most\n");
        world
    }

    fn policy(&self, quorum: &str) {
        let log = format!("log {}\n", checkpoint_line(ORIGIN));
        self.place.write("policy", (log + &self.witness_lines() + quorum).as_bytes());
    }

    fn witness_lines(&self) -> String {
        let line = |(n, witness): (usize, &Party)| format!("witness w{} {}\n", n + 1, witness.line);
        self.witnesses.iter().enumerate().map(line).collect()
    }

    /// The proof that a service sends, signed by these witnesses at these times.
    fn served(&self, signers: &[(usize, u64)]) -> LogProof {
        let (proof, mut checkpoint) = checkpoint(&self.place.read("statement"));
        sign_as_log(&mut checkpoint);
        for (n, time) in signers {
            self.witnesses[n - 1].sign(&mut checkpoint, *time);
        }
        LogProof::new(proof, checkpoint).expect("a proof")
    }

    /// The file that fetch-proof makes of it.
    fn proof(&self, signers: &[(usize, u64)]) {
        let proof = self.served(signers).with_extra(self.place.read("statement"));
        self.place.write("proof", proof.to_string().as_bytes());
    }

    fn verify(&self, more: &[&str]) -> Ended {
        self.place.run(&[&VERIFY[..], more].concat())
    }
}

fn end(ended: &Ended) -> (i32, Option<&str>) {
    (ended.status, ended.json["error"].as_str())
}

/// The text of the claim with this word.
fn claim(json: &Value, list: &str, word: &str) -> String {
    let claims = json[list].as_array().expect("a list").iter();
    let found = claims.filter(|claim| claim["what"] == word).collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "{word} in {list}: {json}");
    found[0]["text"].as_str().expect("a text").to_owned()
}

/// CLI-112, CLI-115.
#[test]
fn one_file_shows_that_the_log_has_the_statement_and_who_signed_it() {
    let world = World::new();
    world.proof(&[(1, TIME + 5), (3, TIME + 9)]);
    let ended = world.verify(&["--file", "file"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "file", "in-log"]);
    let proof = &ended.json["proof"];
    assert_eq!((&proof["result"], &proof["index"]), (&json!("proven"), &json!(1)));
    let checkpoint = &proof["checkpoint"];
    assert_eq!((&checkpoint["origin"], &checkpoint["size"]), (&json!(ORIGIN), &json!(2)));
    let named = checkpoint["witnesses"].as_array().expect("a list").iter();
    let named: Vec<_> = named.map(|one| (one["name"].as_str(), one["time"].as_u64())).collect();
    assert_eq!(named, [(Some("w1.example"), Some(TIME + 5)), (Some("w3.example"), Some(TIME + 9))]);
    let signatures = ended.json["signatures"].as_array().expect("a list").iter();
    let parts: Vec<_> = signatures.map(|one| (one["part"].as_str(), one["by"].as_str())).collect();
    assert_eq!(
        parts,
        [
            (Some("statement"), None),
            (Some("checkpoint"), Some(ORIGIN)),
            (Some("witnesses"), Some("w1.example")),
            (Some("witnesses"), Some("w3.example")),
        ]
    );
    // What a witness does not say.
    let text = claim(&ended.json, "not_proven", "witnesses");
    for part in ["about the entries", "kept to its policy", "does not confirm the times"] {
        assert!(text.contains(part), "{part}: {text}");
    }

    // The statement can come from another file, and has to be the same.
    let ended = world.verify(&["--statement", "statement"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    world.place.ok(&[
        "sign",
        "--key",
        "key",
        "--issuer",
        "i",
        "--subject",
        "s",
        "--out",
        "other",
        "file",
    ]);
    let ended = world.verify(&["--statement", "other"]);
    assert_eq!(end(&ended), (4, Some("proof")), "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature"]);
    assert_eq!(ended.json["proof"]["result"], "invalid");
}

/// CLI-112: two of three, with each set of witnesses.
#[test]
fn a_quorum_that_is_not_reached_has_a_status_of_its_own() {
    let world = World::new();
    for set in 0..8_usize {
        let signers: Vec<_> =
            (1..=3).filter(|n| set & (1 << (n - 1)) != 0).map(|n| (n, TIME)).collect();
        world.proof(&signers);
        let ended = world.verify(&[]);
        if signers.len() >= 2 {
            assert_eq!(ended.status, 0, "{signers:?}: {ended:?}");
            continue;
        }
        assert_eq!(end(&ended), (14, Some("quorum")), "{signers:?}: {ended:?}");
        assert_eq!(words(&ended.json, "proven"), ["issuer-signature"], "{signers:?}");
        let named = ended.json["proof"]["checkpoint"]["witnesses"].as_array().expect("a list");
        assert_eq!(named.len(), signers.len(), "who did sign is said");
        for (n, _) in signers {
            assert!(ended.stderr.contains(&format!("w{n}.example")), "{}", ended.stderr);
        }
    }
    // A witness that the user does not know does not count.
    world.proof(&[(1, TIME), (2, TIME)]);
    world.policy("group all all w1 w2 w3\nquorum all\n");
    assert_eq!(world.verify(&[]).status, 14);
}

/// CLI-112: a fault in each part of the file.
#[test]
fn a_changed_proof_fails() {
    let world = World::new();
    world.proof(&[(1, TIME), (2, TIME)]);
    let text = String::from_utf8(world.place.read("proof")).expect("a text");
    let (head, note) = text.split_once("\n\n").expect("a proof");
    let lines: Vec<&str> = head.lines().collect();
    assert_eq!(lines.len(), 4, "the first line, extra, the index and one hash");
    let (body, signatures) = note.split_once("\n\n").expect("a checkpoint");
    let signatures: Vec<&str> = signatures.lines().collect();
    let other_hash = hash_line(8);
    let root = body.lines().nth(2).expect("a root");
    // Another character in the middle of a signature.
    let changed = |line: &str| {
        let at = line.len() / 2;
        let other = if &line[at..=at] == "A" { "B" } else { "A" };
        format!("{}{other}{}", &line[..at], &line[at + 1..])
    };
    let file = |head: &[&str], body: &str, signatures: &[&str]| {
        format!("{}\n\n{body}\n\n{}\n", head.join("\n"), signatures.join("\n"))
    };
    let same = file(&lines, body, &signatures);
    assert_eq!(same, text);
    let (by_log, by_witness) = (changed(signatures[0]), changed(signatures[1]));
    for (what, file, expected) in [
        ("another index", file(&[lines[0], lines[1], "index 0", lines[3]], body, &signatures), 4),
        ("another hash", file(&[lines[0], lines[1], lines[2], &other_hash], body, &signatures), 4),
        ("no hash", file(&lines[..3], body, &signatures), 3),
        ("another root", file(&lines, &body.replace(root, &other_hash), &signatures), 4),
        ("another size", file(&lines, &body.replace("\n2\n", "\n3\n"), &signatures), 3),
        ("another log", file(&lines, &body.replace(ORIGIN, "log.example/tlog/2"), &signatures), 4),
        ("no signature of the log", file(&lines, body, &signatures[1..]), 4),
        (
            "a changed one of the log",
            file(&lines, body, &[&by_log, signatures[1], signatures[2]]),
            4,
        ),
        (
            "a changed one of a witness",
            file(&lines, body, &[signatures[0], &by_witness, signatures[2]]),
            4,
        ),
        ("another first line", text.replace("proof@v1", "proof@v2"), 3),
        ("cut", text[..text.len() - 1].to_owned(), 3),
        ("empty", String::new(), 3),
    ] {
        assert_ne!(file, text, "{what}");
        world.place.write("proof", file.as_bytes());
        let ended = world.verify(&[]);
        assert_eq!(ended.status, expected, "{what}: {ended:?}");
        if expected == 4 {
            assert_eq!(words(&ended.json, "proven"), ["issuer-signature"], "{what}");
            claim(&ended.json, "not_proven", "in-log");
        }
    }
    // Two signatures that change places are the same file for a reader.
    let turned = file(&lines, body, &[signatures[2], signatures[1], signatures[0]]);
    world.place.write("proof", turned.as_bytes());
    assert_eq!(world.verify(&[]).status, 0);
}

fn hash_line(byte: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

/// CLI-112: the file, the policy and the options that do not fit.
#[test]
fn a_proof_needs_a_statement_and_a_policy_with_a_log() {
    let world = World::new();
    let served = world.served(&[(1, TIME), (2, TIME)]);
    world.place.write("proof", served.to_string().as_bytes());
    assert_eq!(end(&world.verify(&[])), (3, Some("no-statement")));
    assert_eq!(world.verify(&["--statement", "statement"]).status, 0);
    let extra = served.with_extra(b"something of another program".to_vec());
    world.place.write("proof", extra.to_string().as_bytes());
    assert_eq!(world.verify(&[]).status, 3);
    assert_eq!(world.verify(&["--statement", "statement"]).status, 0, "it is left aside");

    world.proof(&[(1, TIME), (2, TIME)]);
    world.place.write("policy", (world.witness_lines() + "quorum w1\n").as_bytes());
    assert_eq!(end(&world.verify(&[])), (3, Some("no-log")));
    world.place.write("policy", b"log\n");
    assert_eq!(world.verify(&[]).status, 3);
    let of_other = Party::new("log.example/tlog/2", SignatureType::MlDsa44Cosignature);
    let text = format!("log {}\nquorum none\n", of_other.line);
    world.place.write("policy", text.as_bytes());
    let ended = world.verify(&[]);
    assert_eq!(end(&ended), (4, Some("issuer")), "{ended:?}");
    assert!(ended.stderr.contains(ORIGIN), "{}", ended.stderr);

    let base = ["verify", "--issuer-key", "key.pub"];
    for more in [
        &["--statement", "statement", "--proof", "proof"][..],
        &["--statement", "statement", "--witness-policy", "policy"],
        &[],
    ] {
        let ended = world.place.output(&[&base[..], more].concat());
        assert_eq!(ended.status.code(), Some(2), "{more:?}");
    }
}

/// CLI-114.
#[test]
fn the_output_says_how_many_dishonest_witnesses_hide_a_second_log() {
    let mut world = World::new();
    world.witnesses.push(Party::new("w4.example", SignatureType::MlDsa44Cosignature));
    world.proof(&[(1, TIME), (2, TIME), (3, TIME), (4, TIME)]);
    for (quorum, number) in [
        ("quorum none\n", 0),
        ("group g 1 w1 w2\nquorum g\n", 0),
        ("group g 2 w1 w2 w3\nquorum g\n", 1),
        ("group g 3 w1 w2 w3 w4\nquorum g\n", 2),
        ("group a 2 w1 w2 w3\ngroup g all a w4\nquorum g\n", 2),
    ] {
        world.policy(quorum);
        let ended = world.verify(&[]);
        assert_eq!(ended.status, 0, "{quorum}: {ended:?}");
        assert_eq!(ended.json["proof"]["witnesses_for_a_second_log"], number, "{quorum}");
        assert!(!words(&ended.json, "proven").contains(&"one-log".to_owned()), "{quorum}");
        let text = claim(&ended.json, "not_proven", "one-log");
        let expected = match number {
            0 => "does not show it",
            1 => "One dishonest witness is enough",
            _ => "2 dishonest witnesses are enough",
        };
        assert!(text.contains(expected), "{quorum}: {text}");
        let nobody = quorum == "quorum none\n";
        assert_eq!(ended.stderr.contains("asks for no witness"), nobody, "{quorum}");
        let text = claim(&ended.json, "proven", "in-log");
        assert_eq!(text.contains("Enough witnesses"), !nobody, "{quorum}: {text}");
    }
    // Two keys of one operator are one witness.
    let mut one = World::new();
    one.witnesses[1] = Party::new("w1.example", SignatureType::MlDsa44Cosignature);
    one.policy("group g all w1 w2\nquorum g\n");
    one.proof(&[(1, TIME), (2, TIME)]);
    let ended = one.verify(&[]);
    assert_eq!((ended.status, &ended.json["proof"]["witnesses_for_a_second_log"]), (0, &json!(1)));
}

/// CLI-116.
#[test]
fn classical_signatures_of_a_checkpoint_do_not_count() {
    let mut world = World::new();
    world.witnesses[2] = Party::new("w3.example", SignatureType::Ed25519Cosignature);
    world.policy("group most 2 w1 w2 w3\nquorum most\n");
    // The one that is classical is not needed.
    world.proof(&[(1, TIME), (2, TIME), (3, TIME)]);
    let ended = world.verify(&[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert!(!words(&ended.json, "not_proven").contains(&"post-quantum".to_owned()));
    // It is.
    world.proof(&[(1, TIME), (3, TIME)]);
    let ended = world.verify(&[]);
    assert_eq!(end(&ended), (11, Some("classical-signature")), "{ended:?}");
    assert!(ended.stderr.contains("witnesses (Ed25519)"), "{}", ended.stderr);
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature"]);
    assert_eq!(ended.json["proof"]["result"], "classical");
    let ended = world.verify(&["--allow-classical-signatures"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "in-log"]);

    // The log signs with Ed25519, alone and beside its ML-DSA key.
    let classical = Party::new(ORIGIN, SignatureType::Ed25519);
    let log = format!("log {}\nlog {}\n", classical.line, checkpoint_line(ORIGIN));
    let quorum = "group most 2 w1 w2 w3\nquorum most\n";
    world.place.write("policy", (log + &world.witness_lines() + quorum).as_bytes());
    for (twice, expected) in [(false, 11), (true, 0)] {
        let statement = world.place.read("statement");
        let (proof, mut checkpoint) = checkpoint(&statement);
        classical.sign(&mut checkpoint, TIME);
        if twice {
            sign_as_log(&mut checkpoint);
        }
        world.witnesses[0].sign(&mut checkpoint, TIME);
        world.witnesses[1].sign(&mut checkpoint, TIME);
        let proof = LogProof::new(proof, checkpoint).expect("a proof").with_extra(statement);
        world.place.write("proof", proof.to_string().as_bytes());
        let ended = world.verify(&[]);
        assert_eq!(ended.status, expected, "{ended:?}");
        let result = if twice { "proven" } else { "classical" };
        assert_eq!(ended.json["proof"]["result"], result);
        assert_eq!(ended.stderr.contains("checkpoint (Ed25519)"), !twice, "{}", ended.stderr);
    }
}

/// CLI-117.
#[test]
fn a_proof_from_before_the_doubt_settles_a_receipt_under_a_withdrawn_key() {
    let world = World::new();
    let place = &world.place;
    let [operator, old, new] = [(); 3].map(|()| Log::new(KeyType::MlDsa65));
    let since = TIME + 100;
    let keys = keys_json(1, None, &[(&new, active()), (&old, withdrawn(since, "stolen"))]);
    place.write("keys", &signed(&keys, &operator));
    place.write("receipt", &old.receipt(&place.read("statement")));
    place.write("service.pem", old.0.public_key().to_pem().as_bytes());
    let receipt =
        ["--receipt", "receipt", "--service-key", "service.pem", "--keys-statement", "keys"];
    for (times, quorum, expected) in [
        ([since - 2, since - 1], "group most 2 w1 w2 w3\nquorum most\n", 0),
        ([since - 1, since], "group most 2 w1 w2 w3\nquorum most\n", 13),
        ([since, since + 1], "group most 2 w1 w2 w3\nquorum most\n", 13),
        // One is enough here, and one is from before.
        ([since - 1, since], "group any any w1 w2\nquorum any\n", 0),
        ([since - 2, since - 1], "quorum none\n", 13),
    ] {
        world.policy(quorum);
        world.proof(&[(1, times[0]), (2, times[1])]);
        let ended = world.verify(&receipt);
        assert_eq!(ended.status, expected, "{times:?}, {quorum}: {ended:?}");
        assert_eq!(ended.json["receipts"][0]["result"], "withdrawn-key");
        assert!(words(&ended.json, "proven").contains(&"in-log".to_owned()), "it is in the log");
        let registered = words(&ended.json, "proven").contains(&"registered".to_owned());
        assert_eq!(registered, expected == 0, "{times:?}, {quorum}");
    }
    // The checkpoint of another log of the user says nothing about this one.
    let other = Party::new(ORIGIN, SignatureType::MlDsa44Cosignature);
    let log = format!("log {}\n", other.line);
    place.write("policy", (log + &world.witness_lines() + "quorum w1\n").as_bytes());
    let statement = place.read("statement");
    let (proof, mut checkpoint) = checkpoint(&statement);
    other.sign(&mut checkpoint, TIME);
    world.witnesses[0].sign(&mut checkpoint, TIME);
    let proof = LogProof::new(proof, checkpoint).expect("a proof").with_extra(statement);
    place.write("proof", proof.to_string().as_bytes());
    let ended = world.verify(&receipt);
    assert_eq!(ended.status, 13, "{ended:?}");
    // A receipt that fails is not hidden by a good proof.
    world.policy("quorum w1\n");
    world.proof(&[(1, TIME)]);
    let mut changed = place.read("receipt");
    *changed.last_mut().expect("a signature") ^= 1;
    place.write("receipt", &changed);
    assert_eq!(world.verify(&receipt).status, 4);
}

const NOTE: &[&str] = &["Content-Type: text/plain; charset=utf-8"];

/// CLI-111.
#[test]
fn fetch_proof_keeps_only_what_verifies() {
    let world = World::new();
    let place = &world.place;
    let entry = CoseStatement::read(&place.read("statement")).expect("a statement").entry();
    let expected = format!("/entries/{}/tlog-proof", hex(&entry));
    let good = world.served(&[(1, TIME), (2, TIME)]);
    let of_other = {
        let (proof, mut checkpoint) = checkpoint(&place.read("statement"));
        sign_as_log(&mut checkpoint);
        world.witnesses[0].sign(&mut checkpoint, TIME);
        world.witnesses[1].sign(&mut checkpoint, TIME);
        // A path that belongs to another entry.
        let proof = InclusionProof::new(1, 2, vec![proof.path[0].map(|byte| byte ^ 1)]);
        LogProof::new(proof, checkpoint).expect("a proof")
    };
    for (what, answer_with, end_with) in [
        ("good", answer("200 OK", NOTE, good.to_string().as_bytes()), (0, None)),
        (
            "with something in extra",
            answer(
                "200 OK",
                NOTE,
                good.clone().with_extra(b"of the service".to_vec()).to_string().as_bytes(),
            ),
            (0, None),
        ),
        ("none", answer("404 Not Found", &[], b""), (10, Some("no-proof"))),
        ("not yet", answer("204 No Content", &["Retry-After: 7"], b""), (6, Some("pending"))),
        ("busy", answer("503 Service Unavailable", &[], b""), (9, Some("no-proof"))),
        ("no proof", answer("200 OK", NOTE, b"hello\n"), (9, Some("proof"))),
        ("too long", answer("200 OK", NOTE, &vec![b'a'; 262_145]), (9, Some("proof"))),
        (
            "of another entry",
            answer("200 OK", NOTE, of_other.to_string().as_bytes()),
            (4, Some("proof")),
        ),
        (
            "too few witnesses",
            answer("200 OK", NOTE, world.served(&[(1, TIME)]).to_string().as_bytes()),
            (14, Some("quorum")),
        ),
    ] {
        let expected = expected.clone();
        let server = Server::start(move |request, _| {
            assert_eq!(request.path, expected);
            answer_with.clone()
        });
        let url = server.url();
        let ended = place.run(&[
            "fetch-proof",
            "--url",
            &url,
            "--statement",
            "statement",
            "--witness-policy",
            "policy",
            "--out",
            "proof",
        ]);
        assert_eq!(end(&ended), end_with, "{what}: {ended:?}");
        assert_eq!(place.has("proof"), end_with.0 == 0, "{what}");
        assert_eq!(ended.json["retry_after"].as_u64(), (what == "not yet").then_some(7));
        if end_with.0 != 0 {
            continue;
        }
        assert!(ended.stderr.contains("issuer was not checked"), "{}", ended.stderr);
        let saved = LogProof::read(&place.read("proof")).expect("a proof");
        assert_eq!(saved.unverified_extra(), Some(&place.read("statement")[..]), "{what}");
        let ended = world.verify(&["--file", "file"]);
        assert_eq!(ended.status, 0, "{what}: {ended:?}");
        std::fs::remove_file(place.path("proof")).expect("removed");
    }
}

/// CLI-111: one file with the receipts, too.
#[test]
fn the_receipts_are_in_the_file_with_the_proof() {
    let world = World::new();
    let place = &world.place;
    let log = Log::new(KeyType::MlDsa65);
    place.write("receipt", &log.receipt(&place.read("statement")));
    place.write("service.pem", log.0.public_key().to_pem().as_bytes());
    place.ok(&[
        "attach",
        "--statement",
        "statement",
        "--receipt",
        "receipt",
        "--out",
        "transparent",
    ]);
    let sent = world.served(&[(1, TIME), (2, TIME)]).to_string();
    let server = Server::start(move |_, _| answer("200 OK", NOTE, sent.as_bytes()));
    let url = server.url();
    place.ok(&[
        "fetch-proof",
        "--url",
        &url,
        "--statement",
        "transparent",
        "--witness-policy",
        "policy",
        "--out",
        "proof",
    ]);
    let ended = world.verify(&["--service-key", "service.pem", "--file", "file"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    let proven = ["issuer-signature", "file", "registered", "in-log"];
    assert_eq!(words(&ended.json, "proven"), proven);
}

/// The JSON of a policy of the log `origin`.
fn policy_json(number: u64, previous: Option<&[u8]>, origin: &str, witnesses: &str) -> Value {
    let entry = |bytes| hex(&CoseStatement::read(bytes).expect("a statement").entry());
    json!({
        "type": "policy", "version": 2, "number": number, "previous": previous.map(entry),
        "name": NAME, "origin": origin, "witnesses": witnesses, "issuers": [],
    })
}

/// Runs fetch-witness-policy with a log that has these signed statements.
fn fetch_policy(place: &Place, keys: &[u8], policy: Option<Vec<u8>>, more: &[&str]) -> Ended {
    std::fs::remove_file(place.path("policy")).ok();
    std::fs::remove_file(place.path("policy.policy-statement")).ok();
    let keys = keys.to_vec();
    let server = Server::start(move |request, _| {
        let cose = ["Content-Type: application/cose"];
        match (request.path.as_str(), &policy) {
            ("/keys", _) => answer("200 OK", &cose, &keys),
            ("/policy", Some(policy)) => answer("200 OK", &cose, policy),
            _ => answer("404 Not Found", &[], b""),
        }
    });
    let url = server.url();
    let line = ["fetch-witness-policy", "--url", &url, "--out", "policy"];
    place.run(&[&line[..], more].concat())
}

/// CLI-113.
#[test]
fn a_witness_policy_can_come_from_the_log_and_says_so() {
    let world = World::new();
    let place = &world.place;
    let [operator, key, stranger] = [(); 3].map(|()| Log::new(KeyType::MlDsa65));
    place.write("operator.pem", operator.0.public_key().to_pem().as_bytes());
    let keys = signed(&keys_json(1, None, &[(&key, active())]), &operator);
    let policy = |origin: &str, witnesses: &str, by: &Log| {
        signed(&policy_json(1, None, origin, witnesses), by)
    };
    let quorum = world.witness_lines() + "group most 2 w1 w2 w3\nquorum most\n";
    let checked = ["--operator-key", "operator.pem"];
    let first = policy(ORIGIN, &format!("# by the log\n\n{quorum}"), &operator);
    let ended = fetch_policy(place, &keys, Some(first.clone()), &checked);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!((&ended.json["checked"], &ended.json["origin"]), (&json!(true), &json!(ORIGIN)));
    assert_eq!(ended.json["witnesses_for_a_second_log"], 1);
    assert!(ended.stderr.contains("THE LOG CHOSE THESE WITNESSES"), "{}", ended.stderr);
    assert!(ended.stderr.contains("whether this is the newest policy"), "{}", ended.stderr);
    assert_eq!(place.read("policy.policy-statement"), first);
    assert!(!String::from_utf8(place.read("policy")).expect("a text").contains("by the log"));
    // The file is one by which a proof can be checked.
    world.proof(&[(1, TIME), (2, TIME)]);
    assert_eq!(world.verify(&[]).status, 0);
    world.proof(&[(1, TIME)]);
    assert_eq!(world.verify(&[]).status, 14);

    let ended = fetch_policy(place, &keys, Some(first.clone()), &[]);
    assert_eq!((ended.status, &ended.json["checked"]), (0, &json!(false)));
    assert!(ended.stderr.contains("Nobody checked that the operator"), "{}", ended.stderr);
    let ended =
        fetch_policy(place, &keys, Some(policy(ORIGIN, "quorum none", &operator)), &checked);
    assert_eq!(ended.status, 0);
    assert!(ended.stderr.contains("asks for no witness"), "{}", ended.stderr);

    let own_key = format!("witness w {}\nquorum w\n", checkpoint_line(ORIGIN));
    let of_other = Party::new("log.example/tlog/2", SignatureType::MlDsa44Cosignature).line;
    let with_log = format!("{quorum}  log {of_other}\n");
    for (what, policy, expected) in [
        ("signed by somebody else", Some(policy(ORIGIN, &quorum, &stranger)), 4),
        ("of another log", Some(policy("log.example/tlog/2", &quorum, &operator)), 9),
        ("without a quorum", Some(policy(ORIGIN, "", &operator)), 9),
        ("the log is its own witness", Some(policy(ORIGIN, &own_key, &operator)), 9),
        ("with another log to trust", Some(policy(ORIGIN, &with_log, &operator)), 9),
        ("the keys again", Some(keys.clone()), 9),
        ("none", None, 9),
    ] {
        let ended = fetch_policy(place, &keys, policy, &checked);
        assert_eq!(ended.status, expected, "{what}: {ended:?}");
        assert!(!place.has("policy"), "{what}");
        assert!(!place.has("policy.policy-statement"), "{what}");
    }
}

/// CLI-113: one from before shows an old one, and one that contradicts it.
#[test]
fn an_old_policy_of_the_log_is_refused() {
    let world = World::new();
    let place = &world.place;
    let [operator, key, stranger] = [(); 3].map(|()| Log::new(KeyType::MlDsa65));
    place.write("operator.pem", operator.0.public_key().to_pem().as_bytes());
    let keys = signed(&keys_json(1, None, &[(&key, active())]), &operator);
    let quorum = world.witness_lines() + "group most 2 w1 w2 w3\nquorum most\n";
    let first = signed(&policy_json(1, None, ORIGIN, &quorum), &operator);
    let make = |number, previous: Option<&[u8]>, witnesses: &str| {
        signed(&policy_json(number, previous, ORIGIN, witnesses), &operator)
    };
    let second = make(2, Some(&first), &quorum);
    let known = ["--operator-key", "operator.pem", "--known-policy", "known"];
    let fetch = |policy| fetch_policy(place, &keys, Some(policy), &known);
    place.write("known", &second);
    for (what, policy, end_with, newness) in [
        ("the same", second.clone(), (0, None), Some("same")),
        ("the next", make(3, Some(&second), &quorum), (0, None), Some("newer")),
        ("a later one", make(4, Some(&first), &quorum), (0, None), Some("newer")),
        ("an older one", first.clone(), (4, Some("old-policy")), None),
        (
            "another second one",
            make(2, Some(&first), "quorum none"),
            (4, Some("policy-contradiction")),
            None,
        ),
        (
            "the next of another one",
            make(3, Some(&first), &quorum),
            (4, Some("policy-contradiction")),
            None,
        ),
    ] {
        let ended = fetch(policy);
        assert_eq!(end(&ended), end_with, "{what}: {ended:?}");
        assert_eq!(ended.json["newness"].as_str(), newness, "{what}");
        assert_eq!(place.has("policy"), end_with.0 == 0, "{what}");
    }
    place.write("known", &signed(&policy_json(1, None, "log.example/tlog/2", &quorum), &operator));
    assert_eq!(end(&fetch(second.clone())), (4, Some("other-log")));
    // One that the operator did not sign says nothing.
    place.write("known", &signed(&policy_json(1, None, ORIGIN, &quorum), &stranger));
    assert_eq!(end(&fetch(second)), (4, Some("key")));
}

/// CLI-118.
#[test]
fn two_keys_under_one_name_are_said() {
    let mut world = World::new();
    world.witnesses[1] = Party::new("w1.example", SignatureType::MlDsa44Cosignature);
    world.policy("group most 2 w1 w2 w3\nquorum most\n");
    for (signers, names) in [([1, 2], 1), ([1, 3], 2)] {
        world.proof(&signers.map(|n| (n, TIME)));
        let ended = world.verify(&[]);
        assert_eq!(ended.status, 0, "tlog-policy counts keys: {ended:?}");
        assert_eq!(ended.json["proof"]["checkpoint"]["witness_names"], names);
        assert_eq!(ended.stderr.contains("one operator has several"), names == 1, "{signers:?}");
        let text = claim(&ended.json, "proven", "in-log");
        let expected = if names == 1 { "under 1 name." } else { "under 2 different names." };
        assert!(text.contains(expected), "{text}");
    }
}

/// CLI-111, CLI-116.
#[test]
fn a_classical_proof_is_kept_and_not_called_proven() {
    let mut world = World::new();
    world.witnesses[2] = Party::new("w3.example", SignatureType::Ed25519Cosignature);
    world.policy("group most 2 w1 w2 w3\nquorum most\n");
    let sent = world.served(&[(1, TIME), (3, TIME)]).to_string();
    let server = Server::start(move |_, _| answer("200 OK", NOTE, sent.as_bytes()));
    let url = server.url();
    let json = world.place.ok(&[
        "fetch-proof",
        "--url",
        &url,
        "--statement",
        "statement",
        "--witness-policy",
        "policy",
        "--out",
        "proof",
    ]);
    assert_eq!(json["proof"]["result"], "classical");
    assert!(words(&json, "proven").is_empty(), "{json}");
    assert_eq!(world.verify(&[]).status, 11);
    // A signature of a checkpoint has no number of COSE.
    let signatures = json["signatures"].as_array().expect("a list");
    assert!(signatures.iter().all(|one| one.get("number").is_none()), "{json}");
}
