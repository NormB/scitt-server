// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! How a run goes, and how it ends.

mod common;

use std::net::TcpListener;

use std::time::{Duration, Instant};

use ciborium::Value;
use common::{Behavior, ISSUER, Reply, Service, cbor, run, set};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm};

/// The checks that an answer in one step cannot show.
const AT_ONCE: [&str; 5] =
    ["transport", "key-raw", "register-same-location", "resolve-no-store", "retry-after"];

#[test]
fn a_service_without_a_fault_passes_in_both_ways_of_registering() {
    let service = Service::start(Behavior::default());
    let ended = service.test(&["--strict"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert_eq!(ended.checks("not-tested"), [&AT_ONCE[..], &["rate-limit"]].concat());
    assert_eq!(service.entries(), 1);
    assert_eq!(ended.json["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(ended.json["requests"], service.requests().len());

    let service = Service::start(Behavior { running: true, ..Behavior::default() });
    let ended = service.test(&["--strict"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    let untested = ["transport", "key-raw", "register-media-type", "rate-limit"];
    assert_eq!(ended.checks("not-tested"), untested[..]);
    assert_eq!(service.entries(), 1);
}

#[test]
fn a_wrong_statement_can_be_refused_after_a_202() {
    let service = Service::start(Behavior { running: true, late: true, ..Behavior::default() });
    let ended = service.test(&[]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("pass").contains(&"refused-signature"));
    // It was not refused in the answer to the POST, so that says nothing.
    assert!(ended.checks("not-tested").contains(&"refused-4xx"), "{ended:#?}");
}

#[test]
fn without_a_statement_nothing_is_registered() {
    let service = Service::start(Behavior::default());
    let ended = run(&["--url", &service.url()]);
    assert_eq!((ended.status, service.entries()), (0, 0), "{ended:#?}");
    let passed = ended.checks("pass");
    assert!(passed.contains(&"keys-set") && passed.contains(&"refused-malformed"));
    assert!(
        !passed.iter().any(|name| name.starts_with("re")
            && *name != "refused-malformed"
            && *name != "refused-4xx"),
        "{passed:?}"
    );
    assert!(ended.stderr.contains("no entry in its log"), "{ended:?}");
}

#[test]
fn a_statement_of_the_user_is_sent_as_it_is() {
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let digest = HashAlgorithm::Sha256.digest(b"x");
    let statement = Draft::hash_envelope(ISSUER, "urn:x", HashAlgorithm::Sha256, &digest)
        .and_then(|draft| draft.key(issuer.public_key()).prepare(Algorithm::MlDsa65))
        .and_then(|unsigned| unsigned.sign(&issuer))
        .expect("a statement");
    let place = tempfile::tempdir().expect("a directory");
    let file = place.path().join("statement");
    std::fs::write(&file, &statement).expect("a file");
    let file = file.to_str().expect("a path");

    // The service does not know this issuer. That is its right.
    let service = Service::start(Behavior::default());
    let ended = run(&["--url", &service.url(), "--statement", file]);
    assert_eq!((ended.status, ended.checks("fail").len()), (5, 0), "{ended:#?}");
    assert!(ended.json["incomplete"].as_str().is_some_and(|why| why.contains("signature")));
    assert!(service.requests().iter().any(|request| request.body == statement));
    // Of a statement that it refuses, a change shows nothing.
    assert!(ended.checks("not-tested").contains(&"refused-signature"));

    let service = Service::start(Behavior { accepts: "signature", ..Behavior::default() });
    let ended = run(&["--url", &service.url(), "--statement", file]);
    assert_eq!((ended.status, ended.checks("fail")), (1, vec!["refused-signature"]), "{ended:#?}");
    assert!(ended.checks("not-tested").contains(&"refused-headers"));
    assert_eq!(ended.json["wrong_entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(service.entries(), 2);
}

#[test]
fn a_known_departure_can_be_allowed() {
    let service = Service::start(Behavior { kids: &[b"\xff"], ..Behavior::default() });
    // A SHOULD counts only if it is asked for.
    assert_eq!(service.test(&[]).status, 0);
    assert_eq!(service.test(&["--strict"]).status, 1);
    let options = ["--strict", "--allow", "keys-thumbprint", "--allow", "keys-set"];
    let ended = service.test(&options);
    assert_eq!((ended.status, ended.checks("allowed")), (0, vec!["keys-thumbprint"]));
    assert_eq!(ended.json["allowed_but_passed"], serde_json::json!(["keys-set"]));
    assert_eq!(service.test(&["--allow", "no-such-check"]).status, 2);
}

#[test]
fn the_rule_for_the_entry_is_found_or_said_to_be_unknown() {
    let of = |entry| Service::start(Behavior { entry, ..Behavior::default() });
    let ended = of(<[u8]>::to_vec).test(&[]);
    assert_eq!((ended.status, &ended.json["receipts"][1]["entry_rule"]), (0, &"bytes".into()));
    let another = of(|form| [b"x", form].concat());
    let ended = another.test(&[]);
    assert_eq!((ended.status, ended.checks("fail")), (1, vec!["receipt-verifies"]), "{ended:#?}");
    let ended = another.test(&["--entry-rule", "other"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("not-tested").contains(&"receipt-verifies"));
}

#[test]
fn no_request_goes_to_another_host() {
    // The port of the other host is in the path that the answer repeats.
    fn elsewhere(request: &common::Request, reply: &mut Reply) {
        if reply.status == 201 {
            let port = request.path.split("port=").nth(1).expect("the port").to_owned();
            reply.header("Location", format!("http://127.0.0.1:{port}/entries/1"));
        }
    }
    let other = Service::start(Behavior::default());
    let service = Service::start(Behavior { reply: elsewhere, ..Behavior::default() });
    let query = format!("port={}", other.address.port());
    let ended = service.test(&["--query", &query]);
    assert_eq!((ended.status, ended.checks("fail")), (1, vec!["register-location"]), "{ended:#?}");
    assert_eq!(other.requests().len(), 0);
    // If that is the service's own name for itself, its path is asked for here.
    let ended = service.test(&["--query", &query, "--public-url", &other.url()]);
    assert_eq!(ended.checks("fail"), ["resolve-status"], "{ended:#?}");
    assert_eq!(other.requests().len(), 0);
}

#[test]
fn a_token_is_sent_with_every_request() {
    let service = Service::start(Behavior {
        instead: |request| {
            let known = request.headers.contains(&"authorization: bearer secret".to_owned());
            (!known).then(|| Reply::problem(401, "Unauthorized"))
        },
        ..Behavior::default()
    });
    let place = tempfile::tempdir().expect("a directory");
    let file = place.path().join("token");
    std::fs::write(&file, "secret\n").expect("a file");
    let ended = service.test(&["--token-file", file.to_str().expect("a path")]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
}

#[test]
fn a_busy_service_is_asked_again_after_the_time_it_names() {
    let service = Service::start(Behavior {
        instead: |request| {
            (request.path == "/entries" && request.before == 0).then(|| {
                let mut reply = Reply::problem(429, "Too Many Requests");
                reply.header("Retry-After", "1");
                reply
            })
        },
        ..Behavior::default()
    });
    let start = Instant::now();
    let ended = service.test(&[]);
    assert!(start.elapsed().as_millis() >= 1000, "{:?}", start.elapsed());
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("pass").contains(&"rate-limit"));
}

#[test]
fn the_rate_limit_is_looked_for_only_on_request() {
    let service = Service::start(Behavior {
        instead: |request| (request.before > 5).then(|| Reply::problem(429, "Too Many Requests")),
        ..Behavior::default()
    });
    let ended = service.test(&["--rate-limit-requests", "20", "--allow", "refused-headers"]);
    assert!(ended.checks("pass").contains(&"rate-limit"), "{ended:#?}");
    let unlimited = Service::start(Behavior::default());
    let ended = unlimited.test(&["--rate-limit-requests", "20"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("not-tested").contains(&"rate-limit"));
}

#[test]
fn a_receipt_that_does_not_come_leaves_the_run_incomplete() {
    let service = Service::start(Behavior {
        running: true,
        reply: |request, reply| {
            if request.is_for_receipt(reply) {
                *reply = Reply { status: 204, headers: Vec::new(), body: Vec::new() };
                reply.header("Cache-Control", "no-store");
            }
        },
        ..Behavior::default()
    });
    let ended = service.test(&["--timeout", "1"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (5, 0), "{ended:#?}");
    assert!(ended.json["incomplete"].as_str().is_some_and(|why| why.contains("--timeout")));
}

#[test]
fn what_stops_a_run_has_a_status_of_its_own() {
    let closed = TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("one");
    let url = format!("http://{closed}");
    for (status, arguments) in [
        (2, vec![]),
        (2, vec!["--url", &url, "--key", "k"]),
        (3, vec!["--url", "ftp://a.example"]),
        (3, vec!["--url", &url, "--statement", "/does/not/exist"]),
        (3, vec!["--url", &url, "--statement", "Cargo.toml"]),
        (4, vec!["--url", &url]),
    ] {
        let ended = run(&arguments);
        assert_eq!(ended.status, status, "{arguments:?}: {ended:?}");
        assert_ne!(ended.stderr, "", "{arguments:?}");
    }
}

#[test]
fn the_report_is_text_and_json_and_cannot_control_a_terminal() {
    let service = Service::start(Behavior {
        reply: |request, reply| {
            if request.path == "/.well-known/scitt-keys" {
                reply.header("Content-Type", "a/b");
            }
            if reply.status == 201 {
                *reply = Reply::problem(403, "\u{1b}[2J\u{e9}");
            }
        },
        ..Behavior::default()
    });
    let place = tempfile::tempdir().expect("a directory");
    let key = service.write_key(&place);
    let json = place.path().join("report.json");
    let output = common::command(&["--url", &service.url(), "--issuer", ISSUER, "--allow-http"])
        .arg("--key")
        .arg(key)
        .arg("--json")
        .arg(&json)
        .output()
        .expect("it runs");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(text.bytes().all(|byte| matches!(byte, b'\n' | b' '..=b'~')), "{text}");
    assert!(text.contains("FAIL        keys-media-type"), "{text}");
    assert!(text.contains("MUST    RFC 10103 2.1\n"), "{text}");
    assert!(text.contains("INCOMPLETE: "), "{text}");
    let json = std::fs::read(json).expect("the report");
    assert!(json.iter().all(|byte| matches!(byte, b'\n' | b' '..=b'~')));
    let json: serde_json::Value = serde_json::from_slice(&json).expect("JSON");
    assert_eq!(json["status"], 1);
    assert!(json["incomplete"].as_str().is_some_and(|why| why.contains("\u{1b}[2J\u{e9}")));
}

#[test]
fn a_retry_after_of_any_length_is_only_a_long_wait() {
    let service = Service::start(Behavior {
        running: true,
        late: true,
        reply: |request, reply| {
            if request.path.starts_with("/entries/") && request.path != "/entries/no-such-entry" {
                *reply = Reply { status: 204, headers: Vec::new(), body: Vec::new() };
                reply.header("Cache-Control", "no-store");
                reply.header("Retry-After", "9".repeat(30));
            }
        },
        ..Behavior::default()
    });
    let ended = service.test(&["--timeout", "5"]);
    // The unknown entries and statements are not refused: that is the fault here.
    assert_eq!(ended.status, 1, "{ended:#?}");
    assert_eq!(ended.json["entries"].as_array().map(Vec::len), Some(1));
}

#[test]
fn a_service_that_stays_busy_gets_no_more_requests() {
    fn busy(wait: &str) -> Reply {
        let mut reply = Reply::problem(429, "Too Many Requests");
        reply.header("Retry-After", wait);
        reply
    }
    // From the first request, and it asks for more time than a run has.
    let service =
        Service::start(Behavior { instead: |_| Some(busy("600")), ..Behavior::default() });
    let ended = service.test(&[]);
    assert_eq!(service.requests().len(), 1);
    assert_eq!((ended.status, ended.checks("fail").len()), (5, 0), "{ended:#?}");
    let why = ended.json["incomplete"].as_str().expect("a reason");
    assert!(why.contains("429") && why.contains("600 seconds"), "{why}");
    assert!(ended.checks("not-tested").contains(&"keys-status"));

    // It asks for no time, and is still busy at the third try.
    let service = Service::start(Behavior { instead: |_| Some(busy("0")), ..Behavior::default() });
    let ended = service.test(&[]);
    assert_eq!((service.requests().len(), ended.status), (3, 5), "{ended:#?}");

    // While a receipt is waited for. The entry is there, so the report has it.
    let service = Service::start(Behavior {
        instead: |request| {
            let known = ["/entries", "/entries/no-such-entry"].contains(&request.path.as_str());
            let is_entry = request.path.starts_with("/entries/") && request.path.len() < 60;
            (!known && is_entry).then(|| busy("600"))
        },
        ..Behavior::default()
    });
    let ended = service.test(&[]);
    assert_eq!((ended.status, ended.checks("fail").len()), (5, 0), "{ended:#?}");
    assert!(service.requests().last().is_some_and(|last| last.path.starts_with("/entries/")));
    assert_eq!(ended.json["entries"].as_array().map(Vec::len), Some(1));
}

#[test]
fn the_entries_that_a_loose_service_can_make_are_announced() {
    let service = Service::start(Behavior { accepts: "headers", ..Behavior::default() });
    let ended = service.test(&[]);
    assert_eq!(ended.json["wrong_entries"].as_array().map(Vec::len), Some(3));
    assert!(ended.stderr.contains("up to 3 more"), "{}", ended.stderr);
}

#[test]
fn a_log_may_register_a_statement_twice() {
    let service = Service::start(Behavior { running: true, appends: true, ..Behavior::default() });
    let ended = service.test(&["--strict"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("not-tested").contains(&"register-same-location"));
    assert_eq!((service.entries(), ended.json["entries"].as_array().map(Vec::len)), (2, Some(2)));
}

#[test]
fn a_kind_of_tree_that_is_not_known_is_not_judged() {
    let service = Service::start(Behavior {
        protected: |header| set(header, 395, 3.into()),
        unprotected: |header| set(header, 396, Value::Map(vec![((-1).into(), 7.into())])),
        ..Behavior::default()
    });
    let ended = service.test(&["--strict"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    let untested = ended.checks("not-tested");
    assert!(untested.contains(&"receipt-proof") && untested.contains(&"receipt-verifies"));
}

#[test]
fn a_url_that_redirects_is_not_the_one_to_test() {
    let service = Service::start(Behavior {
        instead: |_| {
            let mut reply = Reply { status: 301, headers: Vec::new(), body: Vec::new() };
            reply.header("Location", "https://www.log.example/");
            Some(reply)
        },
        ..Behavior::default()
    });
    let ended = service.test(&[]);
    assert_eq!((ended.status, service.requests().len()), (3, 1), "{ended:#?}");
    assert!(ended.stderr.contains("redirects to https://www.log.example/"), "{}", ended.stderr);
}

#[test]
fn a_huge_key_set_does_not_hold_the_program() {
    // Many keys, and one key with many members. Neither is over 1 MiB.
    for body in [
        |number: u32| Value::Map(vec![(1.into(), 99.into()), (2.into(), kid(number))]),
        |number: u32| {
            let member = |label: u32| ((label + 100).into(), 0.into());
            let members = if number == 0 { 0..100_000 } else { 0..1 };
            Value::Map([(1.into(), 99.into())].into_iter().chain(members.map(member)).collect())
        },
    ] as [fn(u32) -> Value; 2]
    {
        let keys: Vec<_> = (0..50_000).map(body).collect();
        let service = Service::start(Behavior {
            key_set: Some(cbor(&Value::Array(keys))),
            ..Behavior::default()
        });
        let start = Instant::now();
        let ended = run(&["--url", &service.url()]);
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
        // This service does not know the keys of the set one by one.
        let others: Vec<_> =
            ended.checks("fail").into_iter().filter(|name| *name != "key-base64url").collect();
        assert!(others.is_empty(), "{others:?}");
        assert!(ended.json["notes"][0].as_str().is_some_and(|note| note.contains("50000 keys")));
    }
}

fn kid(number: u32) -> Value {
    Value::Bytes(number.to_be_bytes().to_vec())
}

#[test]
fn a_5xx_for_what_is_no_statement_breaks_nothing() {
    let service = Service::start(Behavior {
        reply: |request, reply| {
            if request.body == b"\xa0" {
                reply.status = 500;
            }
        },
        ..Behavior::default()
    });
    let ended = service.test(&["--strict"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
}

#[test]
fn only_a_201_has_a_receipt_with_it() {
    let service = Service::start(Behavior {
        reply: |_, reply| {
            if reply.status == 201 {
                reply.status = 200;
                reply.header("Content-Type", "text/plain");
                reply.body = b"done".to_vec();
            }
        },
        ..Behavior::default()
    });
    let ended = service.test(&[]);
    assert_eq!((ended.status, ended.checks("fail")), (1, vec!["register-status"]), "{ended:#?}");
}

#[test]
fn an_answer_that_is_too_long_is_said_to_be_too_long() {
    let service = Service::start(Behavior {
        reply: |request, reply| {
            if request.path == "/entries/no-such-entry" {
                reply.body = vec![0; (1 << 20) + 1];
            }
        },
        ..Behavior::default()
    });
    let ended = run(&["--url", &service.url()]);
    assert_eq!(ended.checks("fail"), ["problem-object"], "{ended:#?}");
    let note = ended.json["notes"][0].as_str().expect("a note");
    assert!(note.contains("longer than 1 MiB"), "{note}");
}

#[test]
fn a_dropped_connection_can_be_a_defence() {
    let service = Service::start(Behavior {
        reply: |request, reply| {
            if request.before > 10 {
                reply.status = 0;
            }
        },
        ..Behavior::default()
    });
    let ended = service.test(&["--rate-limit-requests", "20"]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("not-tested").contains(&"rate-limit"));
}
