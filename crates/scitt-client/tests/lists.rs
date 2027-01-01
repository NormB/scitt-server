// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The commands `list` and `verify --list-proof` (docs/spec.md, sections 20.7 and 24).
#![cfg(feature = "cli")]

mod common;

use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{Ended, Log, Place, command, words};
use scitt::key::KeyType;
use serde_json::{Value, json};

const FILES: [&str; 3] = ["call-1", "call-2", "call-3"];

/// `issuer` signs list `number` of a series.
fn sign(place: &Place, list: &str, number: &str, out: &str) -> Ended {
    let named = ["list", "sign", "--key", "key", "--issuer", "https://issuer.example"];
    let rest = ["--series", "urn:example:calls", "--number", number, "--list", list, "--out", out];
    place.run(&[&named[..], &rest].concat())
}

fn prove(place: &Place, name: &str, out: &str) -> Ended {
    place.run(&["list", "prove", "--list", "list", "--statement", "list.scitt", "--out", out, name])
}

const VERIFY: [&str; 5] = ["verify", "--issuer-key", "key.pub", "--service-key", "log.pem"];

fn verify(place: &Place, proof: &str, file: &str) -> Ended {
    place.run(&[&VERIFY[..], &["--list-proof", proof, "--file", file]].concat())
}

fn error(ended: &Ended) -> (i32, &str) {
    (ended.status, ended.json["error"].as_str().unwrap_or("none"))
}

/// Three files in the list `list`, its statement with a receipt in `list.scitt`, and a
/// proof for each.
fn with_list() -> Place {
    let place = Place::new();
    place.ok(&["keygen", "--out", "key"]);
    for name in FILES {
        place.write(name, format!("the content of {name}").as_bytes());
    }
    place.ok(&[&["list", "make", "--out", "list"], &FILES[..]].concat());
    assert_eq!(sign(&place, "list", "7", "statement").status, 0);
    let log = Log::new(KeyType::MlDsa65);
    place.write("log.pem", log.0.public_key().to_pem().as_bytes());
    place.write("receipt", &log.receipt(&place.read("statement")));
    let attach = ["attach", "--statement", "statement", "--receipt", "receipt"];
    place.ok(&[&attach[..], &["--out", "list.scitt"]].concat());
    for name in FILES {
        let ended = prove(&place, name, &format!("{name}.proof"));
        assert_eq!((ended.status, &ended.json["receipts"]), (0, &json!(1)), "{ended:?}");
    }
    place
}

/// CLI-170 to CLI-174: the whole way.
#[test]
fn each_file_of_a_list_is_checked_alone() {
    let place = with_list();
    for (at, name) in FILES.into_iter().enumerate() {
        let proof = format!("{name}.proof");
        let arguments = [&VERIFY[..], &["--list-proof", &proof, "--file", name]].concat();
        let (ended, text) = place.verify_for_people(&arguments);
        assert_eq!(ended.status, 0, "{ended:?}");
        for word in ["issuer-signature", "file", "registered"] {
            assert!(words(&ended.json, "proven").contains(&word.to_owned()), "{word}");
        }
        assert!(words(&ended.json, "not_proven").contains(&"whole-list".to_owned()));
        let list = &ended.json["list"];
        assert_eq!((&list["series"], &list["number"]), (&json!("urn:example:calls"), &json!(7)));
        assert_eq!((&list["name"], &list["line"]), (&json!(name), &json!(at + 1)));
        assert_eq!((&list["lines"], &list["closed_at"]), (&json!(3), &ended.json["issued_at"]));
        let first =
            "Signed, registered and not changed. The subject was NOT compared: none was given.";
        assert_eq!(text.lines().next(), Some(first), "{text}");
        let line = format!("\nlist: number 7 of urn:example:calls, line {} of 3\n", at + 1);
        assert!(text.contains(&line), "{text}");

        let sum = Command::new("sha256sum").arg(place.path(name)).output().expect("sha256sum");
        let sum = String::from_utf8(sum.stdout).expect("a text");
        let digest = format!("sha256:{}", &sum[..64]);
        let ended =
            place.run(&[&VERIFY[..], &["--list-proof", &proof, "--digest", &digest]].concat());
        assert_eq!(ended.status, 0, "{ended:?}");
        assert!(words(&ended.json, "proven").contains(&"digest".to_owned()));
        assert!(words(&ended.json, "not_proven").contains(&"file".to_owned()));
    }
    // Nothing about the other files is in a proof or in the statement.
    let proof = String::from_utf8(place.read("call-1.proof")).expect("a text");
    let proof: Value = serde_json::from_str(&proof).expect("JSON");
    let statement = URL_SAFE_NO_PAD.decode(proof["statement"].as_str().expect("a text"));
    let all = [proof.to_string().into_bytes(), statement.expect("base64url")].concat();
    assert!(!String::from_utf8_lossy(&all).contains("call-2"));
}

/// CLI-174.
#[test]
fn a_proof_of_something_else_is_refused() {
    let place = with_list();
    assert_eq!(error(&verify(&place, "call-1.proof", "call-2")), (4, "file-digest"));
    let digest = |hash: &str, len| format!("{hash}:{}", "1".repeat(len));
    for (digest, word) in
        [(digest("sha-256", 64), "digest"), (digest("sha-512", 128), "digest-algorithm")]
    {
        let given = ["--list-proof", "call-1.proof", "--digest", &digest];
        assert_eq!(error(&place.run(&[&VERIFY[..], &given].concat())), (4, word));
    }
    let nothing = place.run(&[&VERIFY[..], &["--list-proof", "call-1.proof"]].concat());
    assert_eq!(error(&nothing), (3, "file"));

    let proof: Value = serde_json::from_slice(&place.read("call-1.proof")).expect("JSON");
    let changed = |member: &str, value: Value| {
        let mut proof = proof.clone();
        proof[member] = value;
        place.write("changed", format!("{proof}\n").as_bytes());
        verify(&place, "changed", "call-1")
    };
    assert_eq!(changed("size", json!(3)).status, 0);
    assert_eq!(error(&changed("place", json!(1))), (4, "proof"));
    assert_eq!(error(&changed("size", json!(9))), (3, "proof"));
    assert_eq!(error(&changed("format", json!("other"))), (3, "unsupported"));
    // A statement about a file of its own.
    let about = ["--issuer", "https://issuer.example", "--subject", "a/1", "--out", "single"];
    place.ok(&[&["sign", "--key", "key"], &about[..], &["call-1"]].concat());
    let single = URL_SAFE_NO_PAD.encode(place.read("single"));
    assert_eq!(error(&changed("statement", json!(single))), (4, "header"));

    let mut other = VERIFY;
    other[2] = "other.pub";
    place.ok(&["keygen", "--out", "other"]);
    let ended =
        place.run(&[&other[..], &["--list-proof", "call-1.proof", "--file", "call-1"]].concat());
    assert_eq!(error(&ended), (4, "signature"));
}

/// CLI-174: without a receipt nothing says that a log has the list.
#[test]
fn a_proof_without_a_receipt_is_not_enough() {
    let place = with_list();
    let arguments = ["list", "prove", "--list", "list", "--statement", "statement"];
    let ended = place.run(&[&arguments[..], &["--out", "bare", "call-1"]].concat());
    assert_eq!((ended.status, &ended.json["receipts"]), (0, &json!(0)));
    assert!(ended.stderr.contains("no receipt"), "{}", ended.stderr);
    let ended = verify(&place, "bare", "call-1");
    assert_eq!(error(&ended), (4, "not-registered"));
    assert!(!words(&ended.json, "proven").contains(&"registered".to_owned()));
    // With one beside it.
    let beside = ["--list-proof", "bare", "--file", "call-1", "--receipt", "receipt"];
    assert_eq!(place.run(&[&VERIFY[..], &beside].concat()).status, 0);
    // A receipt that nobody can check is none.
    let unchecked = ["--list-proof", "call-1.proof", "--file", "call-1"];
    let ended = place.run(&[&VERIFY[..3], &unchecked].concat());
    assert_eq!(error(&ended), (4, "not-registered"));
}

/// Every file of the place, with its name.
fn all_files(place: &Place) -> Vec<(String, Vec<u8>)> {
    let entries = std::fs::read_dir(place.path("")).expect("a directory");
    let read = |entry: std::io::Result<std::fs::DirEntry>| {
        let name = entry.expect("an entry").file_name().into_string().expect("UTF-8");
        let content = place.read(&name);
        (name, content)
    };
    entries.map(read).collect()
}

/// CLI-175, CLI-176, LIB-931.
#[test]
fn a_removed_file_leaves_nothing_in_the_list_and_the_others_stay_good() {
    let place = with_list();
    let before = String::from_utf8(place.read("list")).expect("a text");
    let fields: Vec<_> = before.lines().nth(1).expect("a line").splitn(4, ' ').collect();

    let missing = place.run(&["list", "remove", "--list", "list", "call-2", "call-9", "call-1"]);
    assert_eq!(error(&missing), (3, "name"));
    assert!(missing.stderr.contains("name 2 of those"), "{}", missing.stderr);
    assert!(!missing.stderr.contains("call-"), "no name of a file: {}", missing.stderr);
    assert_eq!(place.read("list"), before.as_bytes(), "all of them or none");
    assert!(!place.has("list.new"));

    place.write("names", b"call-2\n");
    let names = ["--names-from", "names", "call-2"];
    let removed = place.run(&[&["list", "remove", "--list", "list"], &names[..]].concat());
    assert_eq!((removed.status, &removed.json["removed"]), (0, &json!(1)));
    assert!(!format!("{removed:?}").contains("call-2"), "the output is kept somewhere");
    std::fs::remove_file(place.path("names")).expect("the names");
    let mode = place.path("list").metadata().expect("the list").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // The user deletes these two.
    std::fs::remove_file(place.path("call-2")).expect("the file");
    let old = place.read("call-2.proof");
    std::fs::remove_file(place.path("call-2.proof")).expect("its proof");
    let raw = |digits: &str| hex::decode(digits).expect("hexadecimal digits");
    for secret in [
        fields[0].as_bytes().to_vec(),
        fields[2].as_bytes().to_vec(),
        fields[3].as_bytes().to_vec(),
        raw(fields[0]),
        raw(fields[2]),
        STANDARD.encode(raw(fields[0])).into_bytes(),
        STANDARD.encode(raw(fields[2])).into_bytes(),
    ] {
        for (name, content) in all_files(&place) {
            let found = content.windows(secret.len()).any(|part| part == secret);
            assert!(!found, "{} is in {name}", String::from_utf8_lossy(&secret));
        }
    }

    for name in ["call-1", "call-3"] {
        assert_eq!(verify(&place, &format!("{name}.proof"), name).status, 0, "the old proof");
        assert_eq!(prove(&place, name, &format!("{name}.again")).status, 0);
        assert_eq!(place.read(&format!("{name}.again")), place.read(&format!("{name}.proof")));
    }
    assert_eq!(error(&prove(&place, "call-2", "again")), (3, "name"));
    // Whoever kept a copy can still show it, as the documentation says.
    place.write("kept", &old);
    place.write("kept-file", b"the content of call-2");
    assert_eq!(verify(&place, "kept", "kept-file").status, 0);
}

/// CLI-175.
#[test]
fn a_list_is_not_replaced_beside_another_command_or_through_a_link() {
    let place = with_list();
    let before = place.read("list");
    place.write("list.new", b"");
    let ended = place.run(&["list", "remove", "--list", "list", "call-2"]);
    assert_eq!(error(&ended), (1, "exists"));
    assert!(ended.stderr.contains("list.new"), "{}", ended.stderr);
    assert!(place.has("list.new"), "it is of the other command");
    symlink("list", place.path("link")).expect("a link");
    let ended = place.run(&["list", "remove", "--list", "link", "call-2"]);
    assert_eq!(error(&ended), (3, "file"));
    assert_eq!(place.read("list"), before);
}

/// CLI-170, LIB-902.
#[test]
fn a_new_list_is_whole_private_and_never_the_same() {
    let place = Place::new();
    place.write("a", b"one");
    place.write("b", b"two");
    let make =
        |out: &str, files: &[&str]| place.run(&[&["list", "make", "--out", out], files].concat());
    assert_eq!(make("first", &["a", "b"]).json["lines"], 2);
    assert_eq!(make("second", &["a", "b"]).status, 0);
    let mode = place.path("first").metadata().expect("the list").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let lines = |name: &str| String::from_utf8(place.read(name)).expect("a text");
    let (first, second) = (lines("first"), lines("second"));
    for (one, other) in first.lines().zip(second.lines()) {
        assert_ne!(one[..64], other[..64], "another random number");
        assert_eq!(one[64..], other[64..], "the same file");
    }

    place.write("taken", b"mine");
    assert_eq!(error(&make("taken", &["a"])), (1, "exists"));
    assert_eq!(place.read("taken"), b"mine");
    std::fs::create_dir(place.path("directory")).expect("a directory");
    let pipe = Command::new("mkfifo").arg(place.path("pipe")).status().expect("mkfifo");
    assert!(pipe.success());
    for (files, ends) in [
        (&["a", "nothing"][..], (1, "file")),
        (&["a", "directory"], (1, "file")),
        (&["a", "pipe"], (1, "file")),
        (&["a", "third.new"], (1, "file")),
        (&["a", "b", "a"], (3, "note")),
    ] {
        assert_eq!(error(&make("third", files)), ends, "{files:?}");
        assert!(!place.has("third") && !place.has("third.new"), "{files:?}");
    }
}

/// CLI-172: the name of a file can be that of a person.
#[test]
fn a_proof_is_made_for_a_name_from_a_file() {
    let place = with_list();
    let from = |names: &str, out: &str| {
        place.write("names", names.as_bytes());
        let prove = ["list", "prove", "--list", "list", "--statement", "list.scitt"];
        place.run(&[&prove[..], &["--out", out, "--names-from", "names"]].concat())
    };
    assert_eq!(from("call-2\n", "again").status, 0);
    assert_eq!(place.read("again"), place.read("call-2.proof"));
    for names in ["", "call-1\ncall-2\n"] {
        assert_eq!(error(&from(names, "none")), (3, "name"));
        assert!(!place.has("none"));
    }
}

/// CLI-170: a directory can have the name of a person.
#[test]
fn only_the_last_part_of_a_name_gets_into_the_list() {
    let place = Place::new();
    for directory in ["anna", "bert"] {
        std::fs::create_dir(place.path(directory)).expect("a directory");
        place.write(&format!("{directory}/1"), directory.as_bytes());
    }
    let make = |out: &str, more: &[&str]| {
        let ended = place.run(&[&["list", "make", "--out", out], more].concat());
        let list = std::fs::read_to_string(place.path(out)).unwrap_or_default();
        let names = list.lines().filter_map(|line| line.splitn(4, ' ').nth(3).map(str::to_owned));
        (ended, names.collect::<Vec<_>>())
    };
    assert_eq!(make("one", &["./anna/1"]).1, ["1"]);
    let (twice, _) = make("two", &["anna/1", "bert/1"]);
    assert_eq!(error(&twice), (3, "note"));
    assert!(twice.stderr.contains("--keep-paths"), "{}", twice.stderr);
    assert_eq!(make("two", &["--keep-paths", "anna/1", "bert/1"]).1, ["anna/1", "bert/1"]);
    // Where the option changes nothing, nobody is sent to it.
    place.write("own", b"a file");
    for files in [&["--keep-paths", "anna/1", "anna/1"][..], &["own", "own"]] {
        let (twice, _) = make("three", files);
        assert_eq!(error(&twice), (3, "note"));
        assert!(!twice.stderr.contains("--keep-paths"), "{}", twice.stderr);
    }
}

fn make_from(place: &Place, names: &[u8], out: &str) -> (i32, Value) {
    let mut child = command(&place.path(""))
        .args(["list", "make", "--files-from", "-", "--out", out])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the command");
    child.stdin.take().expect("its input").write_all(names).expect("room in the pipe");
    let output = child.wait_with_output().expect("its end");
    let json = serde_json::from_slice(&output.stdout).expect("JSON");
    (output.status.code().expect("a status"), json)
}

/// CLI-170: an hour without a call has a list too.
#[test]
fn names_come_from_standard_input_also_none() {
    let place = Place::new();
    place.write("a b", b"one");
    place.write("é", b"two");
    assert_eq!(make_from(&place, "a b\né\n".as_bytes(), "list").1["lines"], 2);
    assert_eq!(make_from(&place, b"", "empty").1["lines"], 0);
    assert_eq!(place.read("empty"), b"");
    place.ok(&["keygen", "--out", "key"]);
    assert_eq!(sign(&place, "empty", "1", "statement").status, 0);
    assert_eq!(make_from(&place, b"a b\nnothing\n", "third").0, 1);
    assert!(!place.has("third") && !place.has("third.new"));
}

/// CLI-170.
#[test]
fn a_file_that_grows_while_it_is_read_is_in_no_list() {
    let place = Place::new();
    let mut file = std::fs::File::create(place.path("capture")).expect("a file");
    file.set_len(50_000_000).expect("a long file");
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        let pause = std::time::Duration::from_millis(1);
        while stopped.recv_timeout(pause) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            file.write_all(b"more").expect("room");
        }
    });
    let ended = place.run(&["list", "make", "--out", "list", "capture"]);
    drop(stop);
    writer.join().expect("the writer");
    assert_eq!(error(&ended), (1, "file"));
    assert!(ended.stderr.contains("changed while it was read"), "{}", ended.stderr);
    assert!(!place.has("list"));
}

/// CLI-171.
#[test]
fn a_list_is_signed_as_it_is_or_not_at_all() {
    let place = with_list();
    let json = sign(&place, "list", "8", "eight").json;
    assert_eq!((&json["subject"], &json["lines"]), (&json!("urn:example:calls/8"), &json!(3)));
    assert_eq!(error(&sign(&place, "list", "9", "eight")), (1, "exists"));
    let cut = place.read("list");
    place.write("cut", &cut[..cut.len() - 1]);
    let ended = sign(&place, "cut", "9", "nine");
    assert_eq!(error(&ended), (3, "note"));
    assert!(ended.stderr.contains("cut, line 3"), "{}", ended.stderr);
    assert!(!place.has("nine"));
    let personal = ["--series", "tel:+15550100199", "--number", "1", "--out", "nine"];
    let named = ["list", "sign", "--key", "key", "--issuer", "i", "--list", "list"];
    assert_eq!(error(&place.run(&[&named[..], &personal].concat())), (3, "personal-subject"));
    // CLI-179: a time in the name of the series.
    assert_eq!(json["warnings"], json!([]));
    let series = "urn:uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    let timed = ["--series", series, "--number", "1", "--out", "timed"];
    let warnings = &place.ok(&[&named[..], &timed].concat())["warnings"];
    assert_eq!(warnings.as_array().map(Vec::len), Some(1), "{warnings}");
    for number in ["0", "-1", "9223372036854775808"] {
        let rest = ["--series", "s", "--number", number, "--out", "nine"];
        let status = place.output(&[&named[..], &rest].concat()).status;
        assert_eq!(status.code(), Some(2), "{number}");
    }
}

/// CLI-172.
#[test]
fn no_proof_is_made_with_a_statement_about_another_list() {
    let place = with_list();
    place.ok(&["list", "make", "--out", "other", "call-1"]);
    assert_eq!(sign(&place, "other", "8", "eight").status, 0);
    let about = ["--issuer", "https://issuer.example", "--subject", "a/1", "--out", "single"];
    place.ok(&[&["sign", "--key", "key"], &about[..], &["call-1"]].concat());
    // The right digest, signed as something else.
    let statement = place.ok(&["inspect", "statement"]);
    let digest = format!("sha-256:{}", statement["digest"]["hex"].as_str().expect("a digest"));
    let about = ["--issuer", "https://issuer.example", "--subject", "a/1", "--out", "head"];
    place.ok(&[&["sign", "--key", "key"], &about[..], &["--digest", &digest]].concat());
    for statement in ["eight", "single", "head"] {
        let named = ["list", "prove", "--list", "list", "--statement", statement];
        let ended = place.run(&[&named[..], &["--out", "wrong", "call-1"]].concat());
        assert_eq!(error(&ended), (3, "proof"), "{statement}");
        assert!(!place.has("wrong"));
    }
}

/// A list that somebody changed by hand: the message says where.
#[test]
fn a_line_that_is_there_twice_is_named() {
    let place = with_list();
    let list = String::from_utf8(place.read("list")).expect("a text");
    let first = list.lines().next().expect("a line");
    place.write("list", format!("{first}\n{first}\n").as_bytes());
    let ended = prove(&place, "call-1", "again.proof");
    assert_eq!(error(&ended), (3, "note"));
    assert!(ended.stderr.contains("list, line 2: "), "{}", ended.stderr);
}

/// CLI-177.
#[test]
fn a_gap_in_a_series_and_a_number_with_two_lists_are_found() {
    let place = with_list();
    place.ok(&["list", "make", "--out", "other", "call-1"]);
    for (list, number, out) in [
        ("list", "8", "eight"),
        ("list", "10", "ten"),
        ("other", "8", "eight-b"),
        ("list", "12", "x"),
    ] {
        assert_eq!(sign(&place, list, number, out).status, 0);
    }
    let check = |statements: &[&str]| {
        place.run(&[&["list", "check", "--issuer-key", "key.pub"], statements].concat())
    };
    let good = check(&["eight", "list.scitt", "statement"]);
    assert_eq!(good.status, 0, "one of them twice, and in any order: {good:?}");
    assert_eq!((&good.json["first"], &good.json["last"]), (&json!(7), &json!(8)));
    assert_eq!(good.json["command"], "list check");
    assert!(good.stderr.contains("after the last one"), "{}", good.stderr);

    let gap = check(&["statement", "eight", "ten", "x"]);
    assert_eq!(error(&gap), (4, "list-missing"));
    assert_eq!(gap.json["missing"], json!([[9, 9], [11, 11]]));
    assert!(gap.stderr.contains("list 9 is missing, and more"), "{}", gap.stderr);
    let gap = check(&["statement", "ten"]);
    assert!(gap.stderr.contains("the lists 8 to 9 are missing"), "{}", gap.stderr);
    assert!(!gap.stderr.contains("and more"), "{}", gap.stderr);

    let twice = check(&["eight", "eight-b", "ten"]);
    assert_eq!(error(&twice), (4, "list-twice"));
    assert_eq!(twice.json["twice"], json!([{ "number": 8, "statements": ["eight", "eight-b"] }]));
    assert_eq!(twice.json["missing"], json!([[9, 9]]));

    place.ok(&["keygen", "--out", "next"]);
    let ended = place.run(&["list", "check", "--issuer-key", "next.pub", "eight"]);
    assert_eq!(error(&ended), (4, "signature"));
    // The issuer has a new key since.
    let keys = [place.read("next.pub"), place.read("key.pub")].concat();
    place.write("both.pub", &keys);
    assert_eq!(place.run(&["list", "check", "--issuer-key", "both.pub", "eight"]).status, 0);
}

/// CLI-177: as for `verify`.
#[test]
fn a_classical_signature_in_a_series_needs_an_option() {
    let place = Place::new();
    place.ok(&["keygen", "--algorithm", "es256", "--out", "key"]);
    place.ok(&["list", "make", "--out", "list", "key.pub"]);
    assert_eq!(sign(&place, "list", "1", "one").status, 0);
    let check = ["list", "check", "--issuer-key", "key.pub", "one"];
    assert_eq!(error(&place.run(&check)), (11, "classical-signature"));
    place.ok(&[&check[..], &["--allow-classical-signatures"]].concat());
}

/// LIB-905.
#[test]
fn a_name_that_turns_the_line_around_is_shown_escaped() {
    let place = with_list();
    let name = "a\u{202e}b";
    place.write(name, b"a file");
    place.ok(&["list", "make", "--out", "second", name]);
    assert_eq!(sign(&place, "second", "8", "eight").status, 0);
    let named = ["list", "prove", "--list", "second", "--statement", "eight", "--out", "p"];
    let made = place.output(&[&named[..], &[name]].concat());
    let missing = ["list", "prove", "--list", "list", "--statement", "statement", "--out", "q"];
    let missing = place.output(&[&missing[..], &[name]].concat());
    let verify = [&VERIFY[..], &["--text", "--list-proof", "p", "--file", name]].concat();
    let shown = place.output(&verify);
    for output in [made, missing, shown] {
        let all = [output.stdout, output.stderr].concat();
        let all = String::from_utf8(all).expect("UTF-8");
        assert!(all.contains("a\\u202eb") && !all.contains('\u{202e}'), "{all}");
    }
}

/// CLI-170, CLI-175: a stop at any moment leaves no list or a whole one.
#[test]
fn a_command_that_is_killed_leaves_a_whole_list() {
    let place = with_list();
    for at in 0..400 {
        place.write(&format!("f{at}"), format!("{at}").as_bytes());
    }
    let names: Vec<_> = (0..400).map(|at| format!("f{at}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let killed = |arguments: &[&str], after: u64| {
        let mut child = command(&place.path(""))
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the command");
        std::thread::sleep(std::time::Duration::from_micros(after));
        let _ = child.kill();
        child.wait().expect("its end");
        let _ = std::fs::remove_file(place.path("many.new"));
    };
    let lines = |name: &str| {
        String::from_utf8(place.read(name))
            .expect("a text")
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for step in 0..40 {
        killed(&[&["list", "make", "--out", "many"], &names[..]].concat(), step * 400);
        if place.has("many") {
            assert_eq!(lines("many").len(), 400, "step {step}");
            std::fs::remove_file(place.path("many")).expect("the list");
        }
    }
    place.ok(&[&["list", "make", "--out", "many"], &names[..]].concat());
    for (step, name) in (0..40).zip(&names) {
        let before = lines("many");
        killed(&["list", "remove", "--list", "many", name], step * 250);
        let after = lines("many");
        let changed = before.iter().zip(&after).filter(|(old, new)| old != new).count();
        assert!(after.len() == 400 && changed <= 1, "step {step}: {changed} lines");
    }
}

/// CLI-178: docs/lists/check-proof.sh, with none of our programs.
#[test]
fn a_proof_is_checked_by_hand() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/lists/check-proof.sh");
    let run = |place: &Place, proof: &str, file: &str| {
        let mut command = Command::new("bash");
        let output = command.arg(&script).args([proof, file]).current_dir(place.path("")).output();
        let output = output.expect("bash");
        (output.status.code(), String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let place = with_list();
    // The digest in the statement, as the program shows it.
    let payload = place.ok(&["inspect", "statement"])["digest"]["hex"].clone();
    for name in FILES {
        let (status, shown) = run(&place, &format!("{name}.proof"), name);
        assert_eq!(status, Some(0), "{shown}");
        assert!(shown.contains(payload.as_str().expect("a digest")), "{shown}");
    }
    assert_eq!(run(&place, "call-1.proof", "call-2").0, Some(1));
    let proof = String::from_utf8(place.read("call-1.proof")).expect("a text");
    place.write("moved", proof.replace("\"place\":0", "\"place\":1").as_bytes());
    assert_eq!(run(&place, "moved", "call-1").0, Some(1));

    // A program that is not there says nothing about the proof.
    let mut command = Command::new("/bin/bash");
    command.arg(&script).args(["call-1.proof", "call-1"]).current_dir(place.path(""));
    let output = command.env("PATH", place.path("")).output().expect("bash");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, b"NOT CHECKED: sha256sum is not installed\n");

    // Somebody else wrote the proof: what is no number or no hash is never computed with.
    let proof: Value = serde_json::from_str(&proof).expect("JSON");
    let command = "SECONDS[$(touch ran)]";
    for (member, value) in [
        ("size", json!(command)),
        ("size", json!(format!("3\n{command}"))),
        ("size", json!("99999999999999999999")),
        ("size", json!("0x3")),
        ("place", json!(command)),
        ("place", json!("last")),
        ("path", json!([command])),
        ("path", json!(["11"])),
    ] {
        let mut proof = proof.clone();
        proof[member] = value;
        place.write("changed", proof.to_string().as_bytes());
        let (status, shown) = run(&place, "changed", "call-1");
        assert_eq!(status, Some(1), "{proof}");
        assert!(shown.starts_with("NOT OK: ") && shown.contains("is no "), "{shown}");
        assert!(!place.has("ran"), "a command of the proof ran: {proof}");
    }
}
