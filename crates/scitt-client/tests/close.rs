// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! `list close`: the next list of a series, for a timer.
#![cfg(feature = "cli")]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::sync::mpsc;

use common::{Ended, Log, Place, Server, answer, closed_port, command};
use scitt::key::KeyType;
use serde_json::json;

const SERIES: &str = "urn:example:calls";

/// A place with a key, the key of `log` and three files.
fn place(log: &Log) -> Place {
    let place = Place::new();
    place.ok(&["keygen", "--out", "key"]);
    place.write("log.pem", log.0.public_key().to_pem().as_bytes());
    for name in ["a", "b", "c"] {
        place.write(name, format!("the content of {name}").as_bytes());
    }
    place
}

fn arguments<'a>(url: &'a str, directory: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let who = ["--series", SERIES, "--key", "key", "--issuer", "https://issuer.example"];
    let service = ["--url", url, "--service-key", "log.pem", "--directory", directory];
    [&["list", "close"], &who[..], &service, more].concat()
}

fn close(place: &Place, url: &str, more: &[&str]) -> Ended {
    place.run(&arguments(url, "calls", more))
}

/// Status, word, the list that was closed, those that were registered, those that wait.
fn end(ended: &Ended) -> serde_json::Value {
    let json = &ended.json;
    json!([ended.status, json["error"], json["closed"], json["registered"], json["waiting"]])
}

/// A run while the service is away.
fn close_alone(place: &Place, more: &[&str]) -> Ended {
    let (address, _kept) = closed_port();
    close(place, &format!("http://{address}"), more)
}

/// CLI-190, CLI-191.
#[test]
fn each_run_makes_and_registers_the_next_list() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let server = Server::start(move |request, _| log.created(&request.body));
    let ended = close(&place, &server.url(), &["a", "b"]);
    assert_eq!(end(&ended), json!([0, null, 1, [1], []]), "{ended:?}");
    assert_eq!((&ended.json["lines"], &ended.json["series"]), (&json!(2), &json!(SERIES)));
    let output = place.output(&arguments(&server.url(), "calls", &["--text", "c"]));
    let text = String::from_utf8(output.stdout).expect("a text");
    let lines = "closed: list 2, with 1 files\nregistered now: 2\nwaiting for the service: none\n";
    assert_eq!(text, lines);

    // The other commands take the files as they are.
    let prove = ["list", "prove", "--list", "calls/1.list", "--statement", "calls/1.scitt"];
    let proven = place.ok(&[&prove[..], &["--out", "b.proof", "b"]].concat());
    assert_eq!((&proven["line"], &proven["receipts"]), (&json!(2), &json!(1)));
    let verify = ["verify", "--issuer-key", "key.pub", "--service-key", "log.pem"];
    let json = place.ok(&[&verify[..], &["--list-proof", "b.proof", "--file", "b"]].concat());
    assert_eq!((&json["list"]["series"], &json["list"]["number"]), (&json!(SERIES), &json!(1)));
    let check = ["list", "check", "--issuer-key", "key.pub", "calls/1.scitt", "calls/2.scitt"];
    assert_eq!(place.ok(&check)["last"], 2);

    // An hour without a file, and a run that has nothing to do.
    let empty = close(&place, &server.url(), &["--files-from", "/dev/null"]);
    assert_eq!((end(&empty), &empty.json["lines"]), (json!([0, null, 3, [3], []]), &json!(0)));
    let ended = close(&place, &server.url(), &[]);
    assert_eq!(end(&ended), json!([0, null, null, [], []]));
    assert_eq!(server.requests().len(), 3);

    let mode = |name: &str| place.path(name).metadata().expect(name).permissions().mode() & 0o777;
    assert_eq!((mode("calls"), mode("calls/1.list")), (0o700, 0o600));
}

/// CLI-192: the list is closed also if the service is away, and the same bytes are sent
/// until it takes them.
#[test]
fn a_list_waits_for_the_service() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let ended = close_alone(&place, &["a"]);
    assert_eq!(end(&ended), json!([7, "no-connection", 1, [], [1]]), "{ended:?}");
    assert_eq!(ended.json["number"], 1);
    assert_eq!(end(&close_alone(&place, &["b"])), json!([7, "no-connection", 2, [], [1, 2]]));
    let signed = [place.read("calls/1.statement"), place.read("calls/2.statement")];

    let server = Server::start(move |request, _| log.created(&request.body));
    let ended = close(&place, &server.url(), &["c"]);
    assert_eq!(end(&ended), json!([0, null, 3, [1, 2, 3], []]), "{ended:?}");
    let sent: Vec<_> = server.requests().into_iter().map(|request| request.body).collect();
    assert_eq!(sent[..2], signed);
    assert_eq!(sent[2], place.read("calls/3.statement"));
}

/// CLI-192: one that is refused does not hold up the others, and is not lost.
#[test]
fn a_refused_list_does_not_stop_the_next() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    close_alone(&place, &["a"]);
    let server = Server::start(move |request, number| match number {
        0 => {
            let headers = ["Content-Type: application/concise-problem-details+cbor"];
            answer("400 Bad Request", &headers, b"\xa2\x20\x68Rejected\x21\x64text")
        }
        _ => log.created(&request.body),
    });
    let ended = close(&place, &server.url(), &["b"]);
    assert_eq!(end(&ended), json!([5, "refused", 2, [2], [1]]), "{ended:?}");
    assert_eq!(ended.json["number"], 1);
    assert_eq!(end(&close(&place, &server.url(), &[])), json!([0, null, null, [1], []]));
}

/// CLI-192: a receipt that is not good is not kept.
#[test]
fn a_wrong_receipt_leaves_the_list_waiting() {
    let (log, other) = (Log::new(KeyType::MlDsa65), Log::new(KeyType::MlDsa65));
    let place = place(&log);
    let server = Server::start(move |request, _| other.created(&request.body));
    let ended = close(&place, &server.url(), &["a"]);
    assert_eq!((ended.status, &ended.json["waiting"]), (4, &json!([1])), "{ended:?}");
    assert!(!place.has("calls/1.scitt"));
}

/// CLI-193: what a run left that was interrupted.
#[test]
fn an_interrupted_run_is_finished() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    close_alone(&place, &["a"]);
    std::fs::remove_file(place.path("calls/1.statement")).expect("the statement");
    for name in ["1.statement.new", "2.list.new", "series.json.new"] {
        place.write(&format!("calls/{name}"), b"half of i");
    }
    let server = Server::start(move |request, _| log.created(&request.body));
    let ended = close(&place, &server.url(), &["b"]);
    assert_eq!(end(&ended), json!([0, null, 2, [1, 2], []]), "{ended:?}");
}

/// CLI-193: a file that cannot be read makes no list, and takes no number.
#[test]
fn a_missing_file_takes_no_number() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let server = Server::start(move |request, _| log.created(&request.body));
    let ended = close(&place, &server.url(), &["a", "missing"]);
    assert_eq!(end(&ended), json!([1, "file", null, [], []]), "{ended:?}");
    assert_eq!(end(&close(&place, &server.url(), &["a"])), json!([0, null, 1, [1], []]));
}

/// CLI-191: what stands in the way is named, and nothing is made in its place.
#[test]
fn a_directory_that_cannot_be_used_is_an_error() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let server = Server::start(move |request, _| log.created(&request.body));
    let ended = place.run(&arguments(&server.url(), "missing/calls", &["a"]));
    assert_eq!((ended.status, &ended.json["error"]), (1, &json!("file")), "{ended:?}");
    assert!(!ended.stderr.contains("lock"), "{ended:?}");

    std::fs::create_dir(place.path("calls")).expect("a directory");
    std::os::unix::fs::symlink("series.json", place.path("calls/series.json")).expect("a link");
    let ended = close(&place, &server.url(), &["a"]);
    assert_eq!((ended.status, &ended.json["error"]), (1, &json!("file")), "{ended:?}");
    assert!(ended.stderr.contains("series.json") && !place.has("calls/1.list"), "{ended:?}");
    std::fs::remove_file(place.path("calls/series.json")).expect("the link");

    std::fs::create_dir(place.path("calls/1.list.new")).expect("a directory");
    let ended = close(&place, &server.url(), &["a"]);
    assert_eq!(end(&ended), json!([1, "exists", null, [], []]), "{ended:?}");
}

/// CLI-191: the highest number is used, and none comes after it.
#[test]
fn a_series_ends_with_the_highest_number() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let server = Server::start(move |request, _| log.created(&request.body));
    let last = i64::MAX;
    let ended = close(&place, &server.url(), &["--next-number", &last.to_string(), "a"]);
    assert_eq!(end(&ended), json!([0, null, last, [last], []]), "{ended:?}");
    let ended = close(&place, &server.url(), &["b"]);
    assert_eq!(end(&ended), json!([3, "number", null, [], []]), "{ended:?}");
}

/// CLI-190: each warning is there once, for as many lists as the run has, also if it fails.
#[test]
fn a_run_says_each_warning_once() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let run = |url: &str, more: &[&str]| {
        let mut arguments = arguments(url, "calls", more);
        let series = arguments.iter_mut().find(|argument| **argument == SERIES);
        *series.expect("the series") = "urn:uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
        let ended = place.run(&arguments);
        let warnings = ended.json["warnings"].as_array().expect("a list").iter();
        let count = |words: &str| {
            let texts = warnings.clone().filter_map(|warning| warning.as_str());
            texts.filter(|text| text.contains(words)).count()
        };
        (ended.status, count("--allow-http"), count("holds the time"), warnings.len())
    };
    let (address, _kept) = closed_port();
    assert_eq!(run(&format!("http://{address}"), &["a"]), (7, 1, 1, 2));
    // The list of this run has the second one from signing, and both lists the first one.
    let server = Server::start(move |request, _| log.created(&request.body));
    assert_eq!(run(&server.url(), &["b"]), (0, 1, 1, 2));
    assert_eq!(server.requests().len(), 2);
}

/// CLI-194: a copy can be older than the log.
#[test]
fn a_copied_directory_needs_the_next_number() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let server = Server::start(move |request, _| log.created(&request.body));
    let url = server.url();
    close(&place, &url, &["a"]);
    std::fs::create_dir(place.path("copy")).expect("a directory");
    for name in ["series.json", "1.list", "1.statement", "1.scitt"] {
        place.write(&format!("copy/{name}"), &place.read(&format!("calls/{name}")));
    }
    let run = |more: &[&str]| end(&place.run(&arguments(&url, "copy", more)));
    assert_eq!(run(&["b"]), json!([3, "restored", null, null, null]));
    assert!(!place.has("copy/2.list"));
    assert_eq!(run(&["--next-number", "1", "b"]), json!([3, "number", null, null, null]));
    assert_eq!(run(&["--next-number", "7", "b"]), json!([0, null, 7, [7], []]));
    // The option is for one run.
    assert_eq!(run(&["--next-number", "7", "c"]), json!([3, "number", null, null, null]));
    assert_eq!(run(&["c"]), json!([0, null, 8, [8], []]));

    // Without the file that says it, nobody knows either.
    std::fs::remove_file(place.path("calls/series.json")).expect("the file");
    assert_eq!(end(&close(&place, &url, &["b"])), json!([3, "restored", null, null, null]));

    // A new directory for a series that has lists.
    let run = |more: &[&str]| end(&place.run(&arguments(&url, "new", more)));
    assert_eq!(run(&["--next-number", "30"]), json!([0, null, null, [], []]));
    assert_eq!(run(&["a"]), json!([0, null, 30, [30], []]));
}

/// CLI-191: one directory for each series, and one command at a time.
#[test]
fn a_directory_has_one_series_and_one_command() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let (path, (tell, told)) = (place.path(""), mpsc::channel());
    let server = Server::start(move |request, _| {
        // The first one waits for this answer.
        let (address, _kept) = closed_port();
        let url = format!("http://{address}");
        let second = command(&path).args(arguments(&url, "calls", &["--allow-http", "b"])).output();
        tell.send(second.expect("the command")).expect("a test that listens");
        log.created(&request.body)
    });
    let ended = close(&place, &server.url(), &["a"]);
    assert_eq!(end(&ended), json!([0, null, 1, [1], []]), "{ended:?}");
    let second = told.recv().expect("an end");
    assert_eq!(second.status.code(), Some(1), "{second:?}");
    assert!(String::from_utf8_lossy(&second.stdout).contains("\"busy\""), "{second:?}");
    assert!(!place.has("calls/2.list"));

    let other = ["--series", "urn:example:other", "--key", "key", "--directory", "calls"];
    let who = ["--issuer", "https://issuer.example", "--service-key", "log.pem", "a"];
    let ended = place.run(&[&["list", "close", "--url", &server.url()], &other[..], &who].concat());
    assert_eq!((ended.status, &ended.json["error"]), (3, &json!("series")), "{ended:?}");
}
