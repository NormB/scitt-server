// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Statements with their receipts, statements of others, and digests in place
//! of files: section 20.3 of docs/spec.md.
#![cfg(feature = "cli")]

mod common;

use common::{Ended, Log, NAME, Place, active, keys_json, signed, withdrawn, words};
use scitt::key::{KeyType, PublicKey};
use scitt::statement::{CoseStatement, HashAlgorithm, Statement};
use serde_json::{Value, json};

const OTHER: &str = "https://other.example";

const VERIFY: [&str; 5] = ["verify", "--issuer-key", "key.pub", "--statement", "transparent"];

/// A statement, two services with a receipt for it in a file each, and the keys
/// of the services.
struct Two {
    place: Place,
    logs: [Log; 2],
}

impl Two {
    fn new() -> Self {
        let place = Place::with_statement();
        let logs = [(); 2].map(|()| Log::new(KeyType::MlDsa65));
        let statement = place.read("statement");
        for (log, (name, file)) in logs.iter().zip([(NAME, "one"), (OTHER, "two")]) {
            place.write(file, &log.receipt_as(name, &statement));
            place.write(&format!("{file}.pem"), log.0.public_key().to_pem().as_bytes());
        }
        Self { place, logs }
    }

    fn attach(&self, receipts: &[&str]) {
        let _ = std::fs::remove_file(self.place.path("transparent"));
        let mut line = vec!["attach", "--statement", "statement", "--out", "transparent"];
        line.extend(receipts.iter().flat_map(|receipt| ["--receipt", *receipt]));
        self.place.ok(&line);
    }

    fn verify(&self, more: &[&str]) -> Ended {
        self.place.run(&[&VERIFY[..], more].concat())
    }
}

fn end(ended: &Ended) -> (i32, Option<&str>) {
    (ended.status, ended.json["error"].as_str())
}

fn results(ended: &Ended) -> Vec<&str> {
    let receipts = ended.json["receipts"].as_array().expect("a list");
    receipts.iter().map(|receipt| receipt["result"].as_str().expect("a word")).collect()
}

const ONE: [&str; 2] = ["--service-key", "one.pem"];
const BOTH: [&str; 4] = ["--service-key", "one.pem", "--service-key", "two.pem"];

/// CLI-151.
#[test]
fn attach_makes_one_file_and_changes_nothing_that_is_signed() {
    let two = Two::new();
    let place = &two.place;
    let added = place.ok(&[
        "attach",
        "--statement",
        "statement",
        "--receipt",
        "one",
        "--receipt",
        "one",
        "--out",
        "first",
    ]);
    assert_eq!((&added["added"], &added["checked"]), (&json!(1), &json!(false)), "once");
    let line = ["attach", "--statement", "first", "--receipt", "two", "--out", "transparent"];
    let added = place.ok(&line);
    assert_eq!(added["receipts"][1]["service"], OTHER, "what each says of itself");

    let (before, after) = (place.read("statement"), place.read("transparent"));
    let read = CoseStatement::read(&after).expect("a statement");
    assert_eq!(read.receipts().expect("receipts"), [place.read("one"), place.read("two")]);
    assert_eq!(read.registered_form(), before, "the statement is the same");
    // It is a statement that a service takes, too.
    assert!(Statement::read(&after).is_ok());

    assert_eq!(end(&place.run(&line)), (1, Some("exists")), "no file is written over");
    for (statement, receipt) in [("statement", "statement"), ("one", "two"), ("statement", "file")]
    {
        let ended =
            place.run(&["attach", "--statement", statement, "--receipt", receipt, "--out", "new"]);
        assert_eq!(ended.status, 3, "{statement} and {receipt}: {ended:?}");
        assert!(!place.has("new"), "{statement} and {receipt}");
    }
}

/// CLI-152, CLI-153.
#[test]
fn verify_says_of_each_receipt_whose_it_is() {
    let two = Two::new();
    two.attach(&["one", "two"]);
    let ended = two.verify(&[&BOTH[..], &["--require-receipts", "2", "--file", "file"]].concat());
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(results(&ended), ["registered", "registered"]);
    for (at, name) in [(0, NAME), (1, OTHER)] {
        let receipt = &ended.json["receipts"][at];
        assert_eq!(
            (&receipt["number"], &receipt["service"]["name"]),
            (&json!(at + 1), &json!(name))
        );
        assert_eq!((&receipt["file"], &receipt["unproven"]), (&Value::Null, &Value::Null));
        assert_eq!(ended.json["signatures"][at + 1]["receipt"], at + 1);
        for list in ["proven", "not_proven"] {
            let claims = ended.json[list].as_array().expect("a list").iter();
            assert!(claims.filter(|claim| claim["receipt"] == at + 1).count() > 0, "{list}");
        }
    }

    // One service is enough unless more are asked for. The other receipt is
    // not said to be good.
    let ended = two.verify(&ONE);
    assert_eq!((ended.status, results(&ended)), (0, vec!["registered", "no-key"]));
    let other = &ended.json["receipts"][1];
    assert_eq!((&other["service"], &other["unproven"]["service"]), (&Value::Null, &json!(OTHER)));
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "registered"]);
    let not = ended.json["not_proven"].as_array().expect("a list").iter();
    assert!(not.clone().any(|claim| claim["what"] == "registered" && claim["receipt"] == 2));

    // Without a key none is checked, and that is said.
    let ended = two.verify(&[]);
    assert_eq!((ended.status, results(&ended)), (0, vec!["no-key", "no-key"]));
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature"]);
    assert!(ended.stderr.contains("none was checked"), "{}", ended.stderr);

    // Receipts in the file come before those beside it.
    two.attach(&["two"]);
    let ended = two.verify(&[&BOTH[..], &["--receipt", "one"]].concat());
    assert_eq!(ended.json["receipts"][0]["service"]["name"], OTHER);
    assert_eq!(ended.json["receipts"][1]["file"], "one");

    // For people each line says of which receipt it is.
    let text = two.place.output(&[&VERIFY[..], &BOTH, &["--receipt", "one", "--text"]].concat());
    let text = String::from_utf8(text.stdout).expect("UTF-8");
    for start in ["receipt 1: service: ", "receipt 2: registered at: ", "receipt 2: service key: "]
    {
        assert!(text.contains(&format!("\n{start}")), "{start}: {text}");
    }
}

/// CLI-153: services count, and not receipts.
#[test]
fn two_receipts_of_one_service_count_once() {
    let two = Two::new();
    let place = &two.place;
    let statement = place.read("statement");
    // A second receipt under the same key with another name, and one with the
    // same name under another key.
    place.write("again", &two.logs[0].receipt_as("https://another-name.example", &statement));
    place.write("same-name", &two.logs[1].receipt_as(NAME, &statement));
    for second in ["again", "same-name"] {
        two.attach(&["one", second]);
        let ended = two.verify(&BOTH);
        assert_eq!((ended.status, results(&ended)), (0, vec!["registered"; 2]), "{second}");
        let ended = two.verify(&[&BOTH[..], &["--require-receipts", "2"]].concat());
        assert_eq!(end(&ended), (4, Some("not-registered")), "{second}: {ended:?}");
        assert_eq!(results(&ended), ["registered"; 2], "{second}: both are good");
    }
    // More services than keys.
    let ended = two.verify(&[&ONE[..], &["--require-receipts", "2"]].concat());
    assert_eq!(end(&ended), (3, Some("require-receipts")), "{ended:?}");
    // One key is not two services.
    place.write("copy.pem", &place.read("one.pem"));
    let ended = two.verify(&[&ONE[..], &["--service-key", "copy.pem"]].concat());
    assert_eq!(end(&ended), (3, Some("key")), "{ended:?}");
    // And a statement without a receipt is not registered.
    place.write("transparent", &statement);
    assert_eq!(end(&two.verify(&ONE)), (4, Some("not-registered")));
}

/// CLI-154: one valid receipt does not stand for all.
#[test]
fn a_good_receipt_does_not_hide_a_bad_one() {
    let two = Two::new();
    let place = &two.place;
    let mut changed = place.read("two");
    *changed.last_mut().expect("a signature") ^= 1;
    place.write("changed", &changed);
    place.write("of-other", &{
        place.ok(&[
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
        two.logs[1].receipt_as(OTHER, &place.read("other"))
    });
    for bad in ["changed", "of-other"] {
        for order in [["one", bad], [bad, "one"]] {
            two.attach(&order);
            let ended = two.verify(&BOTH);
            assert_eq!(end(&ended), (4, Some("signature")), "{order:?}: {ended:?}");
            let number = if order[0] == bad { 1 } else { 2 };
            assert!(ended.stderr.contains(&format!("receipt {number} of 2")), "{}", ended.stderr);
            assert_eq!(ended.json["receipts"][number - 1]["result"], "invalid");
            // The other one is good, and that is still said.
            assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "registered"]);
        }
        // Nobody knows whether it is good without the key of its service.
        let ended = two.verify(&ONE);
        assert_eq!(
            (ended.status, ended.json["receipts"][0]["result"].as_str()),
            (0, Some("no-key"))
        );
    }
    // Whose a receipt is that cannot be read, nobody knows. It counts for none.
    let cose = place.read("statement");
    let cose = CoseStatement::read(&cose).expect("a statement");
    let with = cose.with_receipts(&[&place.read("one"), b"none"]).expect("a statement");
    place.write("transparent", &with);
    let ended = two.verify(&ONE);
    assert_eq!((ended.status, results(&ended)), (0, vec!["registered", "unreadable"]), "{ended:?}");
    place.write("transparent", &cose.with_receipts(&[b"none"]).expect("a statement"));
    assert_eq!(end(&two.verify(&ONE)), (4, Some("not-registered")));
}

/// The statement with these bytes as its unprotected header.
fn with_unprotected(statement: &[u8], unprotected: &[u8]) -> Vec<u8> {
    let bytes = CoseStatement::read(statement).expect("a statement").registered_form();
    // The tag, an array of 4, and the protected header with one byte of length.
    assert_eq!(bytes[..3], [0xd2, 0x84, 0x58]);
    let at = 4 + usize::from(bytes[3]);
    assert_eq!(bytes[at], 0xa0, "an empty map");
    [&bytes[..at], unprotected, &bytes[at + 1..]].concat()
}

/// CLI-152: label 394 is not signed, so anybody can write anything there.
#[test]
fn what_is_no_list_of_receipts_is_refused() {
    let two = Two::new();
    let place = &two.place;
    let statement = place.read("statement");
    for (what, value) in [
        ("a number", &[0x01][..]),
        ("an empty list", &[0x80]),
        ("a list of numbers", &[0x81, 0x01]),
    ] {
        let header = [&[0xa1, 0x19, 0x01, 0x8a], value].concat();
        place.write("transparent", &with_unprotected(&statement, &header));
        for more in [&ONE[..], &[], &["--allow-nonconforming"]] {
            let ended = two.verify(more);
            assert_eq!(ended.status, 3, "{what}: {ended:?}");
        }
    }

    // As many as are read, and one more.
    let cose = CoseStatement::read(&statement).expect("a statement");
    place.write("transparent", &cose.with_receipts(&[&b"x"[..]; 64]).expect("a statement"));
    assert_eq!(end(&two.verify(&ONE)), (4, Some("not-registered")));
    let line = ["attach", "--statement", "transparent", "--receipt", "one", "--out", "more"];
    assert_eq!(end(&place.run(&line)), (3, Some("limit")));
    assert!(!place.has("more"));
    place.write("transparent", &cose.with_receipts(&[&b"x"[..]; 65]).expect("a statement"));
    for keys in [&ONE[..], &[]] {
        assert_eq!(end(&two.verify(keys)), (3, Some("limit")));
    }
    let shown = place.ok(&["inspect", "transparent"]);
    assert_eq!((&shown["receipts"], &shown["stated_receipts"]), (&json!(65), &Value::Null));
}

/// CLI-151: a critical header that `verify` understands.
#[test]
fn attach_takes_every_statement_that_verify_takes() {
    let place = Place::new();
    let case = vector("refusals.json", "statements_accept", "crit-258");
    let statement = bytes(&case, "statement");
    assert!(CoseStatement::read(&statement).is_err(), "it takes the rules of a statement");
    place.write("statement", &statement);
    place.write("key.pub", pem("keys", case["key"].as_str().expect("a name")).as_bytes());
    let log = Log::new(KeyType::MlDsa65);
    let entry = Statement::read(&statement).expect("a statement").cose().entry();
    place.write("receipt", &log.receipt_for(NAME, "s", &entry));
    place.write("one.pem", log.0.public_key().to_pem().as_bytes());
    place.ok(&[
        "attach",
        "--statement",
        "statement",
        "--receipt",
        "receipt",
        "--out",
        "transparent",
    ]);
    let ended = place.run(&[&VERIFY[..], &ONE, &["--allow-classical-signatures"]].concat());
    assert_eq!((ended.status, results(&ended)), (0, vec!["registered"]), "{ended:?}");
}

/// CLI-104 and CLI-109 with several receipts.
#[test]
fn a_classical_or_withdrawn_receipt_does_not_count_beside_others() {
    let two = Two::new();
    let place = &two.place;
    let statement = place.read("statement");
    let classical = Log::new(KeyType::P256);
    place.write("classical", &classical.receipt_as("https://classical.example", &statement));
    place.write("classical.pem", classical.0.public_key().to_pem().as_bytes());
    // Alone, it is the one that is needed.
    two.attach(&["classical"]);
    let ended = two.verify(&["--service-key", "classical.pem"]);
    assert_eq!(end(&ended), (11, Some("classical-signature")), "{ended:?}");
    assert_eq!(results(&ended), ["classical"]);
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature"]);

    two.attach(&["classical", "one"]);
    let keys = [&ONE[..], &["--service-key", "classical.pem"]].concat();
    let ended = two.verify(&keys);
    assert_eq!((ended.status, results(&ended)), (0, vec!["classical", "registered"]), "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "registered"]);
    let needed = [&keys[..], &["--require-receipts", "2"]].concat();
    let ended = two.verify(&needed);
    assert_eq!(end(&ended), (11, Some("classical-signature")), "{ended:?}");
    assert!(ended.stderr.contains("receipt (ES256)"), "{}", ended.stderr);
    assert!(!ended.stderr.contains("statement ("), "{}", ended.stderr);
    let ended = two.verify(&[&needed[..], &["--allow-classical-signatures"]].concat());
    assert_eq!((ended.status, results(&ended)), (0, vec!["registered"; 2]), "{ended:?}");

    // The first service withdrew its key, and the second did not.
    let (operator, new) = (Log::new(KeyType::MlDsa65), Log::new(KeyType::MlDsa65));
    let keys = [(&new, active()), (&two.logs[0], withdrawn(1_700_000_000, "stolen"))];
    place.write("keys", &signed(&keys_json(1, None, &keys), &operator));
    two.attach(&["one", "two"]);
    let states = [&BOTH[..], &["--keys-statement", "keys"]].concat();
    let ended = two.verify(&states);
    assert_eq!((ended.status, results(&ended)), (0, vec!["withdrawn-key", "registered"]));
    let ended = two.verify(&[&states[..], &["--require-receipts", "2"]].concat());
    assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
    assert!(ended.stderr.contains("in doubt since 1700000000"), "{}", ended.stderr);

    // CLI-155: a statement about keys that are not here.
    let ended = two.verify(&[
        "--service-key",
        "two.pem",
        "--service-key",
        "classical.pem",
        "--keys-statement",
        "keys",
    ]);
    assert_eq!(end(&ended), (4, Some("other-log")), "{ended:?}");
}

/// CLI-155.
#[test]
fn each_service_has_its_own_name() {
    let two = Two::new();
    two.attach(&["one", "two"]);
    let named = |names: &[&str]| {
        let names: Vec<&str> = names.iter().flat_map(|name| ["--service-name", *name]).collect();
        two.verify(&[&BOTH[..], &names].concat())
    };
    assert_eq!(named(&[NAME, OTHER]).status, 0);
    assert_eq!(end(&named(&[OTHER, NAME])), (4, Some("issuer")), "in the wrong order");
    assert_eq!(end(&named(&[NAME])), (3, Some("service-name")), "one of two");
}

fn vector(file: &str, list: &str, name: &str) -> Value {
    let path = format!("{}/../../docs/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors")).expect("JSON");
    let cases = file[list].as_array().expect("a list").iter();
    cases.into_iter().find(|case| case["name"] == name).expect(name).clone()
}

fn bytes(case: &Value, member: &str) -> Vec<u8> {
    let hex = case[member].as_str().expect("a text");
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).expect("two digits");
    (0..hex.len()).step_by(2).map(byte).collect()
}

fn pem(list: &str, name: &str) -> String {
    let key = PublicKey::from_cose_key(&bytes(&vector("keys.json", list, name), "cose_key"));
    key.expect("a key").to_pem()
}

/// CLI-150: what others sign can be checked, each weaker thing by its name.
#[test]
fn a_statement_of_somebody_else_is_checked_if_the_user_allows_it() {
    let place = Place::new();
    let (classical, other) = ("--allow-classical-signatures", "--allow-nonconforming");
    let run = |more: &[&str]| place.run(&[&VERIFY[..], more].concat());

    // PS384, as in the example of the working group.
    place.write("transparent", &bytes(&vector("rsa.json", "accept", "ps384-kid"), "statement"));
    place.write("key.pub", pem("rsa_keys", "issuer-rsa").as_bytes());
    assert_eq!(end(&run(&[])), (11, Some("classical-signature")));
    let ended = run(&[classical]);
    assert_eq!((ended.status, &ended.json["algorithm"]), (0, &json!("PS384")), "{ended:?}");
    assert_eq!(ended.json["conforming"], true);

    // Its time in a tag, and one without a kid.
    place.write("key.pub", pem("keys", "issuer-ed25519").as_bytes());
    for (list, name, rule) in [
        ("accept_cose_level", "iat-tagged", "iat is in a CBOR tag"),
        ("reject", "no-key-hint", "no kid"),
    ] {
        place.write("transparent", &bytes(&vector("statement.json", list, name), "statement"));
        let ended = run(&[classical]);
        assert_eq!(ended.status, 3, "{name}: {ended:?}");
        for text in [rule, other] {
            assert!(ended.stderr.contains(text), "{name}: {}", ended.stderr);
        }
        let ended = run(&[classical, other]);
        assert_eq!((ended.status, &ended.json["conforming"]), (0, &json!(false)), "{ended:?}");
        assert_eq!(ended.json["issued_at"], 1_798_000_000, "{name}");
        assert_eq!(ended.json["issuer"], "https://issuer.example", "{name}");
        assert_eq!(words(&ended.json, "proven"), ["issuer-signature"], "{name}");
        assert!(words(&ended.json, "not_proven").contains(&"conforming".to_owned()), "{name}");
        assert!(ended.stderr.contains(rule), "{name}: {}", ended.stderr);
        // The other options stay as strict as they were.
        assert_eq!(run(&[other]).status, 11, "{name}: a classical signature");

        let json = place.ok(&["inspect", "transparent"]);
        assert_eq!(json["kind"], "statement", "{name}");
        assert!(json["breaks"].as_str().is_some_and(|found| found.contains(rule)), "{json}");

        // Nothing like it is sent to a service.
        let line = ["register", "--url", "http://127.0.0.1:1", "--service-key", "pq.pem"];
        place.write("pq.pem", Log::new(KeyType::MlDsa65).0.public_key().to_pem().as_bytes());
        let ended = place.run(&[&line[..], &["--out", "receipt", "transparent"]].concat());
        assert_eq!(ended.status, 3, "{name}: {ended:?}");
        assert!(!place.has("receipt"), "{name}");
    }

    // A receipt with its root as the payload is signed by a log, for nobody.
    let refusal = vector("refusals.json", "statements", "receipt-as-statement");
    place.write("transparent", &bytes(&refusal, "statement"));
    place.write("key.pub", pem("keys", refusal["key"].as_str().expect("a name")).as_bytes());
    assert_eq!(run(&[classical, other]).status, 3, "a receipt is no statement");
}

/// A receipt of scitt-ccf-ledger, and one with a tree that is not known.
#[test]
fn receipts_with_other_trees_have_their_verdict() {
    let place = Place::new();
    let statement = bytes(&vector("statement.json", "accept", "ed25519-kid"), "statement");
    place.write("key.pub", pem("keys", "issuer-ed25519").as_bytes());
    let known = vector("ccf.json", "accept", "entry-4-of-7");
    let unknown = vector("receipt.json", "reject", "unknown-vds");
    place.write("service.pem", pem("keys", known["key"].as_str().expect("a name")).as_bytes());
    place.write("statement", &statement);
    place.write("known", &bytes(&known, "receipt"));
    place.write("unknown", &bytes(&unknown, "receipt"));
    let attach = ["attach", "--statement", "statement", "--out", "transparent"];
    place.ok(&[&attach[..], &["--receipt", "unknown", "--receipt", "known"]].concat());
    let usual = [&VERIFY[..], &["--allow-classical-signatures"]].concat();
    let ended = place.run(&[&usual[..], &["--service-key", "service.pem"]].concat());
    assert_eq!(
        (ended.status, results(&ended)),
        (0, vec!["unsupported", "registered"]),
        "{ended:?}"
    );
    let shown = place.ok(&["inspect", "transparent"]);
    assert_eq!(shown["receipts"], 2, "as in 0.1.0");
    assert_eq!(shown["stated_receipts"][1]["tree"], 2);
    assert_eq!(place.ok(&["inspect", "unknown"])["kind"], "receipt");

    let alone = ["--service-key", "service.pem", "--receipt", "unknown"];
    place.write("transparent", &statement);
    assert_eq!(end(&place.run(&[&usual[..], &alone].concat())), (4, Some("not-registered")));
    // The proof of such a receipt names its statement, so no key is needed to
    // see that it is of another one.
    let other = bytes(&vector("statement.json", "accept", "sha512-digest"), "statement");
    place.write("transparent", &other);
    let ended =
        place.run(&[&usual[..], &["--service-key", "service.pem", "--receipt", "known"]].concat());
    assert_eq!(end(&ended), (4, Some("proof")), "{ended:?}");
}

/// A receipt as scitt-ccf-ledger writes it: its `kid` is the SHA-256 of the
/// key's SPKI in hexadecimal digits. Made from one of the vectors.
fn ccf_receipt(log: &Log, case: &Value) -> Vec<u8> {
    let bytes = bytes(case, "receipt");
    let len = usize::from(bytes[3]);
    let (protected, rest) = bytes[4..].split_at(len);
    // alg -35 and a kid of 32 bytes come first.
    assert_eq!(protected[..7], [0xa4, 0x01, 0x38, 0x22, 0x04, 0x58, 0x20]);
    let id = common::hex(&HashAlgorithm::Sha256.digest(&log.0.public_key().to_spki()));
    let protected =
        [&[0xa4, 0x01, 0x26, 0x04, 0x58, 0x40], id.as_bytes(), &protected[39..]].concat();
    let len = u8::try_from(protected.len()).expect("a length");
    let root = self::bytes(case, "root");
    let signed =
        [&[0x84, 0x6a][..], b"Signature1", &[0x58, len], &protected, &[0x40, 0x58, 0x20], &root]
            .concat();
    let signature = log.0.sign(&signed).expect("a signature");
    let unprotected = &rest[..rest.len() - 99];
    assert_eq!(rest[rest.len() - 99..][..3], [0xf6, 0x58, 0x60], "no payload, and P-384");
    [&bytes[..2], &[0x58, len], &protected, unprotected, &[0xf6, 0x58, 0x40], &signature].concat()
}

/// CLI-152, CLI-154: no `kid` of such a receipt is the thumbprint of a key.
#[test]
fn a_receipt_of_scitt_ccf_ledger_is_checked_with_each_key_of_the_service() {
    let place = Place::new();
    let statement = bytes(&vector("statement.json", "accept", "ed25519-kid"), "statement");
    place.write("transparent", &statement);
    place.write("key.pub", pem("keys", "issuer-ed25519").as_bytes());
    let [old, new, other] = [(); 3].map(|()| Log::new(KeyType::P256));
    let good = ccf_receipt(&new, &vector("ccf.json", "accept", "entry-4-of-7"));
    let mut bad = good.clone();
    *bad.last_mut().expect("a signature") ^= 1;
    place.write("good", &good);
    place.write("bad", &bad);
    let file = |name: &str, logs: &[&Log]| {
        let keys: String = logs.iter().map(|log| log.0.public_key().to_pem()).collect();
        place.write(name, keys.as_bytes());
    };
    file("two.pem", &[&old, &new]);
    file("turned.pem", &[&new, &old]);
    file("one.pem", &[&new]);
    file("others.pem", &[&old, &other]);
    let run = |keys: &str, receipts: &[&str]| {
        let receipts = receipts.iter().flat_map(|receipt| ["--receipt", *receipt]);
        let more = ["--allow-classical-signatures", "--service-key", keys].into_iter();
        place.run(&VERIFY.into_iter().chain(more).chain(receipts).collect::<Vec<_>>())
    };
    for keys in ["one.pem", "two.pem", "turned.pem"] {
        let ended = run(keys, &["good"]);
        assert_eq!((ended.status, results(&ended)), (0, vec!["registered"]), "{keys}: {ended:?}");
        // The kid is that of a key which the user gave.
        let ended = run(keys, &["good", "bad"]);
        assert_eq!(end(&ended), (4, Some("signature")), "{keys}: {ended:?}");
        assert_eq!(results(&ended), ["registered", "invalid"], "{keys}");
    }
    let ended = run("others.pem", &["good"]);
    assert_eq!((end(&ended), results(&ended)), ((4, Some("signature")), vec!["no-key"]));
    let not = ended.json["not_proven"].to_string();
    assert!(not.contains("does not verify under any key that you gave"), "{not}");
    assert!(!not.contains("It was not checked"), "{not}");
}

/// CLI-156, CLI-157.
#[test]
fn a_digest_takes_the_place_of_the_file_and_is_said_to_be_given() {
    let place = Place::with_statement();
    let hex = |hash: HashAlgorithm, content: &[u8]| common::hex(&hash.digest(content));
    let content = place.read("file");
    let digest = hex(HashAlgorithm::Sha256, &content);
    let (given, as_registry) = (format!("sha-256:{digest}"), format!("sha256:{digest}"));
    let sign = |digest: &str, out: &str| {
        place.ok(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            "i",
            "--subject",
            "s",
            "--digest",
            digest,
            "--out",
            out,
        ])
    };
    let json = sign(&as_registry, "transparent");
    assert_eq!(json["digest"], json!({ "algorithm": "sha-256", "hex": digest }));
    let warnings = json["warnings"].to_string();
    assert!(warnings.contains("given, not computed") && !warnings.contains("no bytes"), "{json}");
    let run = |more: &[&str]| place.run(&[&VERIFY[..], more].concat());
    assert_eq!(run(&["--file", "file"]).status, 0, "it is the statement about the file");

    let ended = run(&["--digest", &given]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "digest"]);
    assert!(words(&ended.json, "not_proven").contains(&"file".to_owned()));
    assert!(ended.stderr.contains("given, not computed"), "{}", ended.stderr);
    assert!(ended.stderr.contains("Take it from the thing itself"), "{}", ended.stderr);
    let other = format!("sha-256:{}", hex(HashAlgorithm::Sha256, b"other"));
    assert_eq!(end(&run(&["--digest", &other])), (4, Some("digest")));
    let longer = format!("sha-512:{}", hex(HashAlgorithm::Sha512, &content));
    assert_eq!(end(&run(&["--digest", &longer])), (4, Some("digest-algorithm")));

    // What a pipeline gives if the program before it failed.
    let empty = format!("sha-384:{}", hex(HashAlgorithm::Sha384, b""));
    let json = sign(&empty, "empty");
    assert!(json["warnings"].to_string().contains("no bytes"), "{json}");
}

#[test]
fn a_file_that_is_missing_counts_only_after_the_signature() {
    let two = Two::new();
    let place = &two.place;
    let ended = place.run(&[
        "verify",
        "--issuer-key",
        "key.pub",
        "--statement",
        "statement",
        "--file",
        "none",
    ]);
    assert_eq!(end(&ended), (1, Some("file")));
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature"]);
    assert_eq!(ended.json["conforming"], true);
    // A signature of somebody else is the first failure.
    place.ok(&["keygen", "--out", "other"]);
    let ended = place.run(&[
        "verify",
        "--issuer-key",
        "other.pub",
        "--statement",
        "statement",
        "--file",
        "none",
    ]);
    assert_eq!(ended.status, 4, "{ended:?}");
}

#[test]
fn a_key_that_signs_no_statements_is_refused_before_the_file_is_read() {
    let place = Place::new();
    let key = Log::new(KeyType::MlDsa44);
    place.write("key.pub", key.0.public_key().to_pem().as_bytes());
    let ended = place.run(&[
        "sign",
        "--signer-command",
        "./none",
        "--public-key",
        "key.pub",
        "--issuer",
        "i",
        "--subject",
        "s",
        "--out",
        "out",
        "missing",
    ]);
    assert_eq!(end(&ended), (3, Some("unsupported")));
}
