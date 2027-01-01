// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The entries of a log: section 20.6 of docs/spec.md.
#![cfg(feature = "cli")]

mod common;

use common::{
    Ended, Log, ORIGIN, Place, Request, Server, answer, checkpoint_key, checkpoint_line, hex, words,
};
use scitt::checkpoint::{Checkpoint, KeyLine, SignedCheckpoint};
use scitt::key::KeyType;
use scitt::statement::CoseStatement;
use serde_json::{Value, json};

const COSE: [&str; 1] = ["Content-Type: application/cose"];

/// A place with a statement and the public key of `log`, and the name of the entry.
fn place(log: &Log) -> (Place, String) {
    let place = Place::with_statement();
    place.write("service.pem", log.0.public_key().to_pem().as_bytes());
    let cose = CoseStatement::read(&place.read("statement")).expect("a statement");
    let entry = hex(&cose.entry());
    (place, entry)
}

/// A service with one entry, whose receipts are of `log`.
fn one_entry(
    log: Log,
    entry: &str,
    statement: Vec<u8>,
) -> impl Fn(&Request, usize) -> Vec<u8> + Send + 'static {
    let path = format!("/entries/{entry}");
    move |request, _| match request.path.strip_prefix(&path) {
        Some("/statement") => answer("200 OK", &COSE, &statement),
        Some("") => answer("200 OK", &COSE, &log.receipt(&statement)),
        _ => answer("404 Not Found", &[], b""),
    }
}

fn fetch(place: &Place, url: &str, more: &[&str]) -> Ended {
    let usual = ["fetch-entry", "--url", url, "--service-key", "service.pem", "--out", "saved"];
    place.run(&[&usual[..], more].concat())
}

/// CLI-160: one file that `verify` takes as it is.
#[test]
fn an_entry_is_saved_with_a_receipt_that_verifies() {
    let log = Log::new(KeyType::MlDsa65);
    let (place, entry) = place(&log);
    let server = Server::start(one_entry(log, &entry, place.read("statement")));
    let ended = fetch(&place, &server.url(), &[&entry.to_uppercase()]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["registered"]);
    assert_eq!(words(&ended.json, "not_proven")[0], "issuer-signature");
    assert_eq!((&ended.json["entry"], &ended.json["statement"]), (&entry.into(), &"saved".into()));
    assert_eq!(ended.json["issuer"], "https://issuer.example");
    assert!(server.requests().iter().all(|request| request.method == "GET"), "nothing is sent");

    let verify = ["verify", "--statement", "saved", "--issuer-key", "key.pub", "--file", "file"];
    let found = place.ok(&[&verify[..], &["--service-key", "service.pem"]].concat());
    assert_eq!(words(&found, "proven")[..3], ["issuer-signature", "file", "registered"]);
}

/// CLI-162: the receipts that the user has stay.
#[test]
fn a_statement_in_place_of_the_name_keeps_its_receipts() {
    let log = Log::new(KeyType::MlDsa65);
    let (place, entry) = place(&log);
    let other =
        Log::new(KeyType::MlDsa65).receipt_as("https://b.example", &place.read("statement"));
    place.write("other", &other);
    place.ok(&["attach", "--statement", "statement", "--receipt", "other", "--out", "one"]);
    let server = Server::start(one_entry(log, &entry, place.read("statement")));
    let text = ["--text", "--statement", "one"];
    let url = server.url();
    let usual = ["fetch-entry", "--url", &url, "--service-key", "service.pem", "--out", "saved"];
    let output = place.output(&[&usual[..], &text].concat());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    let first = "Registered. The signature of the statement was NOT checked: verify does it.";
    assert_eq!(text.lines().next(), Some(first));
    assert!(text.contains("\nstatement: saved\n"), "{text}");

    let saved = CoseStatement::read(&place.read("saved")).expect("a statement");
    let receipts = saved.receipts().expect("receipts");
    assert_eq!((receipts.len(), receipts[0]), (2, other.as_slice()));
    assert_eq!(hex(&saved.entry()), entry);
}

/// The end with a service that answers like this. No file is left.
fn ends_with(
    status: i32,
    error: &str,
    name: Option<&str>,
    handler: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> Value {
    let log = Log::new(KeyType::MlDsa65);
    let (place, entry) = place(&log);
    let sent = handler(place.read("statement"));
    let server = Server::start(one_entry(Log::new(KeyType::MlDsa65), &entry, sent));
    let ended = fetch(&place, &server.url(), &["--timeout", "5", name.unwrap_or(&entry)]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (status, Some(error)), "{ended:?}");
    assert!(!place.has("saved"));
    ended.json
}

/// CLI-160, CLI-161.
#[test]
fn what_is_not_the_entry_or_not_proven_is_not_saved() {
    // The receipt is under another key than the one that the user gave.
    assert_eq!(ends_with(4, "signature", None, |statement| statement)["saved"], false);
    let another = |_| {
        let place = Place::with_statement();
        place.read("statement")
    };
    assert_eq!(ends_with(4, "other-entry", None, another)["saved"], false);
    ends_with(9, "not-a-statement", None, |_| b"<html>".to_vec());
    ends_with(10, "no-entry", Some(&"0".repeat(64)), |statement| statement);
    ends_with(3, "entry", Some("a/b"), |statement| statement);
}

/// The log has the entry, and too few witnesses signed: status 204.
#[test]
fn a_receipt_that_waits_for_witnesses_is_not_yet_there() {
    let log = Log::new(KeyType::MlDsa65);
    let (place, entry) = place(&log);
    let statement = place.read("statement");
    let server = Server::start(move |request, _| {
        if request.path.ends_with("/statement") {
            answer("200 OK", &COSE, &statement)
        } else {
            answer("204 No Content", &["Retry-After: 1"], b"")
        }
    });
    let ended = fetch(&place, &server.url(), &["--timeout", "2", &entry]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (6, Some("pending")), "{ended:?}");
    assert!(!place.has("saved"));
}

/// The time of every entry of [`shown_log`].
const TIME: u32 = 1_798_000_000;

/// The checkpoint of a log with so many entries.
fn checkpoint(size: u64) -> Vec<u8> {
    let checkpoint = Checkpoint::new(ORIGIN, size, [7; 32]).expect("a checkpoint");
    let mut signed = SignedCheckpoint::new(checkpoint);
    let line: KeyLine = checkpoint_line(ORIGIN).parse().expect("a key line");
    let message = signed.checkpoint().to_be_signed(&line, TIME.into());
    let signature = checkpoint_key().0.sign(&message).expect("a signature");
    signed.add_signature(&line, TIME.into(), &signature).expect("a checkpoint");
    signed.to_string().into_bytes()
}

/// A file with statements, as SRV-432 defines it.
fn file_of(entries: &[Option<&[u8]>]) -> Vec<u8> {
    let count = u16::try_from(entries.len()).expect("a few entries");
    let mut file = [&[0x99][..], &count.to_be_bytes()].concat();
    for entry in entries {
        file.extend([0x82, 0x1a]);
        file.extend(TIME.to_be_bytes());
        match entry {
            None => file.push(0xf6),
            Some(bytes) => {
                file.push(0x59);
                file.extend(u16::try_from(bytes.len()).expect("a length").to_be_bytes());
                file.extend(*bytes);
            }
        }
    }
    file
}

/// Two entries of `https://issuer.example` about `file`, among 600: number 5 with
/// SHA-256, and 300 with SHA-512 and another subject. Number 400 was removed.
/// `is_there` says which files the service gives.
fn shown_log(is_there: fn(usize) -> bool) -> (Place, Server) {
    let place = Place::with_statement();
    place.write("other", b"something else");
    let sign = ["sign", "--key", "key", "--hash", "sha-512", "--issuer"];
    let second =
        ["https://issuer.example", "--subject", "urn:example:2", "--out", "second", "file"];
    place.ok(&[&sign[..], &second].concat());
    let filler = ["https://filler.example", "--subject", "urn:other", "--out", "filler", "other"];
    place.ok(&[&sign[..], &filler].concat());

    let [first, second, filler] = ["statement", "second", "filler"].map(|name| place.read(name));
    let mut entries = vec![Some(filler.as_slice()); 600];
    (entries[5], entries[300], entries[400]) =
        (Some(first.as_slice()), Some(second.as_slice()), None);
    let files: Vec<_> = entries.chunks(256).map(file_of).collect();
    let (checkpoint, old) = (checkpoint(600), checkpoint(300));
    let server = Server::start(move |request, _| {
        let number = request.path.strip_prefix("/tlog/1/statements/");
        match number.map(|number| number.parse::<usize>().expect("a number")) {
            Some(number) if is_there(number) => answer("200 OK", &[], &files[number]),
            Some(_) => answer("500 Internal Server Error", &[], b""),
            None if request.path == "/tlog/1/checkpoint" => answer("200 OK", &[], &checkpoint),
            // It shows an old checkpoint of some sizes only.
            None if request.path == "/tlog/1/checkpoint/300" => answer("200 OK", &[], &old),
            None => answer("404 Not Found", &[], b""),
        }
    });
    (place, server)
}

fn find(place: &Place, server: &Server, more: &[&str]) -> Ended {
    place.run(&[&["find", "--url", &server.url()][..], more].concat())
}

fn indexes(json: &Value) -> Vec<u64> {
    let matches = json["matches"].as_array().expect("a list");
    matches.iter().map(|found| found["index"].as_u64().expect("an index")).collect()
}

/// CLI-163.
#[test]
fn a_search_finds_what_fits_all_that_is_given() {
    let (place, server) = shown_log(|_| true);
    let ended = find(&place, &server, &["--file", "file"]);
    assert_eq!((ended.status, indexes(&ended.json)), (0, vec![300, 5]), "{ended:?}");
    assert!(!ended.stderr.contains("reading"), "that line is for a terminal only: {ended:?}");
    let searched = &ended.json["searched"];
    assert_eq!((&searched["entries"], &searched["whole_log"]), (&600.into(), &true.into()));
    assert_eq!((&searched["not_readable"], &ended.json["next_before"]), (&1.into(), &Value::Null));
    assert_eq!(ended.json["checked"], false);
    let found = &ended.json["matches"][1];
    assert_eq!(
        (&found["subject"], &found["registered_at"]),
        (&"urn:example:1".into(), &TIME.into())
    );
    let paths: Vec<_> = server.requests().into_iter().map(|request| request.path).collect();
    let files = [2, 1, 0].map(|number| format!("/tlog/1/statements/{number}"));
    assert_eq!((paths[0].as_str(), &paths[1..]), ("/tlog/1/checkpoint", &files[..]));

    let issuer = ["--issuer", "https://issuer.example"];
    let of_first = found["digest"]["hex"].as_str().expect("a digest");
    let digest = format!("sha-256:{of_first}");
    for (more, expected) in [
        (&["--subject", "urn:example:*"][..], &[300, 5][..]),
        (&["--subject", "*"], &[300, 5]),
        (&["--subject", "urn:example:2"], &[300]),
        // Only one of them has a digest of this kind.
        (&["--digest", &digest], &[5]),
        (&["--subject", "urn:example:2", "--digest", &digest], &[]),
        (&["--subject", "urn:example"], &[]),
    ] {
        let ended = find(&place, &server, &[&issuer[..], more].concat());
        assert_eq!(indexes(&ended.json), expected, "{more:?}");
    }
    let output = place.output(&["find", "--url", &server.url()]);
    assert_eq!(output.status.code(), Some(2), "it has to know what to look for");
}

/// CLI-164: more than the 4,096 newest entries are read only on demand.
#[test]
fn all_of_a_long_log_is_read_with_an_option() {
    const SIZE: usize = 17 * 256;
    let place = Place::with_statement();
    let mut first = [None; 256];
    let statement = place.read("statement");
    first[5] = Some(statement.as_slice());
    let (first, other, checkpoint) =
        (file_of(&first), file_of(&[None; 256]), checkpoint(u64::try_from(SIZE).expect("a size")));
    let server = Server::start(move |request, _| match request.path.as_str() {
        "/tlog/1/checkpoint" => answer("200 OK", &[], &checkpoint),
        "/tlog/1/statements/0" => answer("200 OK", &[], &first),
        _ => answer("200 OK", &[], &other),
    });
    let ended = find(&place, &server, &["--file", "file"]);
    assert_eq!((ended.status, ended.json["searched"]["entries"].as_u64()), (10, Some(4096)));
    let ended = find(&place, &server, &["--file", "file", "--all"]);
    assert_eq!((ended.status, indexes(&ended.json)), (0, vec![5]), "{ended:?}");
}

/// CLI-164.
#[test]
fn a_search_says_which_part_of_the_log_was_read() {
    let (place, server) = shown_log(|_| true);
    let file = ["--file", "file"];
    for (more, expected, read, next) in [
        (&["--newest", "300"][..], &[300][..], 300, Some(300)),
        (&["--limit", "1"], &[300], 300, Some(300)),
        (&["--before", "300"], &[5], 300, None),
        (&["--all"], &[300, 5], 600, None),
    ] {
        let ended = find(&place, &server, &[&file[..], more].concat());
        assert_eq!((ended.status, indexes(&ended.json).as_slice()), (0, expected), "{more:?}");
        assert_eq!(ended.json["searched"]["entries"], read, "{more:?}");
        assert_eq!(ended.json["next_before"].as_u64(), next, "{more:?}");
    }
    for (more, word, next) in [
        (&["--all"][..], "no-match", None),
        (&["--newest", "100"], "not-all-read", Some(500)),
        (&["--before", "300"], "not-all-read", None),
    ] {
        let nobody = ["--issuer", "https://nobody.example"];
        let ended = find(&place, &server, &[&nobody[..], more].concat());
        assert_eq!((ended.status, ended.json["error"].as_str()), (10, Some(word)), "{ended:?}");
        assert_eq!(ended.json["next_before"].as_u64(), next);
        assert_eq!(ended.json["matches"], Value::Array(Vec::new()));
    }

    let output = place.output(&["find", "--url", &server.url(), "--file", "file", "--text"]);
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    let lines: Vec<_> = text.lines().collect();
    assert!(lines[0].starts_with("2 matches in all 600 entries. Nothing was checked"), "{text}");
    assert!(lines[1].starts_with("2026-12-23T04:26:40Z  "), "{text}");
    assert!(lines[2].ends_with("  https://issuer.example  urn:example:1"), "{text}");
    assert_eq!(lines.len(), 3, "{text}");
}

/// CLI-168: a timer sees each new entry, and is told if entries are gone.
#[test]
fn a_search_from_an_entry_on_shows_what_is_new() {
    let (place, server) = shown_log(|number| number != 1);
    let issuer = ["--issuer", "https://issuer.example"];
    let since = |index: &str, more: &[&str]| {
        find(&place, &server, &[&issuer[..], &["--since", index], more].concat())
    };
    let end = format!("600:{}", "07".repeat(32));
    // Nothing older is read: the second file is not there.
    let ended = since("512", &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (10, Some("nothing-new")));
    assert_eq!(
        (&ended.json["next_since"], &ended.json["next_before"]),
        (&json!(end), &Value::Null)
    );
    assert_eq!(ended.json["searched"]["entries"], 88);
    assert_eq!(since(&end, &[]).json["next_since"], json!(end));
    let broken = since("300", &[]);
    assert_eq!((broken.status, &broken.json["next_since"]), (9, &json!("300")), "not all was read");
    let fewer = since("601", &[]);
    assert_eq!((fewer.status, fewer.json["error"].as_str()), (4, Some("older-log")));
    assert_eq!(fewer.json.get("next_since"), None);

    let (place, server) = shown_log(|_| true);
    let since = |index: &str, more: &[&str]| {
        find(&place, &server, &[&issuer[..], &["--since", index], more].concat())
    };
    let end = end.as_str();
    for (index, more, expected, next) in [
        ("300", &[][..], &[300][..], end),
        ("301", &[], &[], end),
        ("0", &[], &[300, 5], end),
        // The older of the two was not shown, so the next run begins there again.
        ("5", &["--limit", "1"], &[300], "5"),
        ("5", &["--before", "300"], &[5], "5"),
    ] {
        let ended = since(index, more);
        assert_eq!(ended.status, if expected.is_empty() { 10 } else { 0 }, "{ended:?}");
        assert_eq!(
            (indexes(&ended.json).as_slice(), &ended.json["next_since"]),
            (expected, &next.into())
        );
    }
    let output =
        place.output(&["find", "--url", &server.url(), "--file", "file", "--text", "--since", "9"]);
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(text.contains("\nFor the next run: --since 600:"), "{text}");
}

/// CLI-168: the log is still the one of the run before.
#[test]
fn a_search_from_an_entry_on_compares_the_root() {
    let (place, server) = shown_log(|_| true);
    let since = |index: &str, root: &str| {
        let since = format!("{index}:{}", root.repeat(32));
        find(&place, &server, &["--file", "file", "--since", &since])
    };
    let warned = |ended: &Ended| ended.stderr.contains("Nobody compared");
    let same = since("300", "07");
    assert!(same.status == 0 && !warned(&same), "{same:?}");
    for index in ["300", "600"] {
        let other = since(index, "08");
        assert_eq!((other.status, other.json["error"].as_str()), (4, Some("other-log")));
        assert_eq!(other.json.get("next_since"), None);
    }
    let unknown = since("200", "08");
    assert!(unknown.status == 0 && warned(&unknown), "{unknown:?}");
    assert_eq!(unknown.json["newest"], format!("600:{}", "07".repeat(32)));
    for (index, is_warned) in [("0", false), ("5", true)] {
        let plain = find(&place, &server, &["--file", "file", "--since", index]);
        assert!(plain.status == 0 && warned(&plain) == is_warned, "{plain:?}");
    }
    for wrong in ["5:07", "x", "5:"] {
        let url = server.url();
        let output = place.output(&["find", "--url", &url, "--file", "file", "--since", wrong]);
        assert_eq!(output.status.code(), Some(2), "{wrong}");
    }
}

/// CLI-165.
#[test]
fn a_search_that_breaks_off_shows_what_it_found() {
    let (place, server) = shown_log(|number| number > 0);
    let ended = find(&place, &server, &["--file", "file"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (9, Some("status")), "{ended:?}");
    assert_eq!(indexes(&ended.json), [300]);
    assert_eq!(ended.json["next_before"], 256);
    assert!(ended.stderr.contains("Go on with --before 256"), "{ended:?}");
}

#[test]
fn a_service_without_a_log_to_read_is_named_as_that() {
    let place = Place::with_statement();
    let short = |request: &Request, _: usize| match request.path.as_str() {
        "/tlog/1/checkpoint" => answer("200 OK", &[], &checkpoint(2)),
        _ => answer("200 OK", &[], &file_of(&[None])),
    };
    let waits = |request: &Request, _: usize| match request.path.as_str() {
        "/tlog/1/checkpoint/newest" => answer("200 OK", &[], &checkpoint(2)),
        _ => answer("404 Not Found", &[], b""),
    };
    let none = |_: &Request, _: usize| answer("404 Not Found", &[], b"");
    for (server, status, word) in [
        (Server::start(short), 9, "statements"),
        (Server::start(waits), 6, "no-witnessed-checkpoint"),
        (Server::start(none), 9, "not-offered"),
    ] {
        let ended = find(&place, &server, &["--subject", "*"]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (status, Some(word)), "{ended:?}");
        assert!(ended.json.get("matches").is_none(), "nothing was read");
    }
}
