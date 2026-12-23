// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command against services, good and hostile.
#![cfg(feature = "cli")]

mod common;

use std::time::{Duration, Instant};

use common::{Ended, Log, NAME, Place, Request, Server, answer, silent, tls, words};
use rustls::NamedGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use scitt::key::KeyType;

/// A place with a statement and the public key of `log`.
fn place(log: &Log) -> Place {
    let place = Place::with_statement();
    place.write("service.pem", log.0.public_key().to_pem().as_bytes());
    place
}

fn register(place: &Place, url: &str, more: &[&str]) -> Ended {
    let usual =
        ["register", "--url", url, "--service-key", "service.pem", "--out", "receipt", "statement"];
    place.run(&[&usual[..], more].concat())
}

/// Registers with a server that answers like this, and expects this end, no
/// receipt file, and an entry to look for.
fn ends_with(
    status: i32,
    error: &str,
    handler: impl Fn(&Request, usize) -> Vec<u8> + Send + 'static,
) -> (Ended, Server) {
    let place = place(&Log::new(KeyType::P256));
    let server = Server::start(handler);
    let ended = register(&place, &server.url(), &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (status, Some(error)), "{ended:?}");
    assert!(!place.has("receipt"), "no receipt is saved");
    assert_eq!(ended.json["entry"].as_str().map(str::len), Some(64));
    (ended, server)
}

#[test]
fn a_checked_receipt_is_saved_and_the_file_is_never_sent() {
    for kind in [KeyType::P256, KeyType::MlDsa65] {
        let log = Log::new(kind);
        let place = place(&log);
        let server = Server::start(move |request, _| log.created(&request.body));
        let ended = register(&place, &server.url(), &["--service-name", NAME]);
        assert_eq!(ended.status, 0, "{ended:?}");
        assert_eq!(words(&ended.json, "proven"), ["registered"]);
        assert_eq!(words(&ended.json, "not_proven")[0], "issuer-signature");
        assert_eq!(ended.json["service"]["name"], NAME);
        assert_eq!(ended.json["location"], format!("{}/entries/1", server.url()));

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!((requests[0].method.as_str(), requests[0].path.as_str()), ("POST", "/entries"));
        assert_eq!(requests[0].body, place.read("statement"), "the statement and nothing else");
        assert!(requests[0].headers.contains(&"content-type: application/cose".to_owned()));

        place.ok(&[
            "verify",
            "--statement",
            "statement",
            "--issuer-key",
            "key.pub",
            "--file",
            "file",
            "--receipt",
            "receipt",
            "--service-key",
            "service.pem",
        ]);
    }
}

#[test]
fn a_receipt_that_does_not_verify_is_not_saved() {
    // Signed with a key that is not the one given, then for another statement,
    // then from a log with another name.
    let (ended, _server) =
        ends_with(4, "signature", |request, _| Log::new(KeyType::P256).created(&request.body));
    assert_eq!(ended.json["saved"], false);
    assert!(ended.json["location"].is_string(), "where the service says that it is");

    let log = Log::new(KeyType::P256);
    let place = place(&log);
    place.ok(&[
        "sign",
        "--key",
        "key",
        "--issuer",
        "i",
        "--subject",
        "s",
        "--out",
        "second",
        "file",
    ]);
    let second = place.read("second");
    let server = Server::start(move |_, _| log.created(&second));
    let ended = register(&place, &server.url(), &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (4, Some("signature")));
    let ended = register(&place, &server.url(), &["--service-name", "another"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (4, Some("issuer")));
    assert!(!place.has("receipt"));
}

#[test]
fn an_answer_that_is_no_receipt_is_refused() {
    let cose = ["Content-Type: application/cose"];
    ends_with(4, "encoding", move |_, _| answer("201 Created", &cose, b"not CBOR"));
    ends_with(9, "not-a-receipt", move |_, _| answer("201 Created", &cose, b""));
    ends_with(9, "not-a-receipt", |_, _| {
        answer("201 Created", &["Content-Type: text/html"], b"<html>")
    });
}

#[test]
fn an_endless_answer_is_cut() {
    // The head promises 4 GB. What the server sends of it is more than a
    // receipt can have, and the client does not wait for the rest.
    ends_with(9, "not-a-receipt", |_, _| {
        let head = b"HTTP/1.1 201 Created\r\nContent-Length: 4294967296\r\n\r\n";
        [&head[..], &vec![0x40; 1_000_000]].concat()
    });
    ends_with(8, "unknown", |_, _| {
        let mut head = b"HTTP/1.1 201 Created\r\nX-Long: ".to_vec();
        head.resize(1_000_000, b'a');
        head
    });
    ends_with(8, "unknown", |_, _| {
        b"HTTP/1.1 201 Created\r\nContent-Length: 90\r\n\r\ncut".to_vec()
    });
}

#[test]
fn accepted_without_end_is_pending() {
    let accepted = |_: &Request, _: usize| {
        answer("202 Accepted", &["Location: /entries/7", "Retry-After: 0"], b"")
    };
    let (ended, server) = ends_with(6, "pending", accepted);
    assert_eq!(ended.json["location"], format!("{}/entries/7", server.url()));
    assert_eq!(server.requests().len(), 17, "one POST and sixteen GET");

    // A time that the service sets does not go past the user's.
    let start = Instant::now();
    ends_with(6, "pending", |_, _| {
        answer("202 Accepted", &["Location: /entries/7", "Retry-After: 86400"], b"")
    });
    assert!(start.elapsed() < Duration::from_secs(30), "it ends at once");
}

#[test]
fn a_receipt_that_comes_later_is_fetched_and_can_be_fetched_again() {
    let log = Log::new(KeyType::P256);
    let place = place(&log);
    let statement = place.read("statement");
    let server = Server::start(move |request, number| match number {
        0 => answer("202 Accepted", &["Location: /entries/7", "Retry-After: 0"], b""),
        1 => answer("204 No Content", &["Retry-After: 0"], b""),
        _ => {
            assert_eq!((request.method.as_str(), request.path.as_str()), ("GET", "/entries/7"));
            answer("200 OK", &["Content-Type: application/cose"], &log.receipt(&statement))
        }
    });
    let ended = register(&place, &server.url(), &[]);
    assert_eq!(ended.status, 0, "{ended:?}");

    std::fs::rename(place.path("receipt"), place.path("first")).expect("another name");
    let ended = register(&place, &server.url(), &["--resume", "/entries/7"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(server.requests().last().expect("a request").method, "GET");
    std::fs::remove_file(place.path("receipt")).expect("no receipt");
    let ended = register(&place, &server.url(), &["--resume", "https://other.example/7"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (3, Some("url")));
}

#[test]
fn a_second_receipt_is_asked_for_by_its_algorithm() {
    let (first, second) = (Log::new(KeyType::P256), Log::new(KeyType::MlDsa65));
    let place = Place::with_statement();
    let keys = first.0.public_key().to_pem() + &second.0.public_key().to_pem();
    place.write("service.pem", keys.as_bytes());
    let statement = place.read("statement");
    let server = Server::start(move |request, _| {
        let cose = ["Content-Type: application/cose"];
        match request.path.as_str() {
            "/entries/7?alg=-49" => answer("200 OK", &cose, &second.receipt(&statement)),
            // It does not know Ed25519 and answers as if nobody had asked.
            "/entries/7?alg=-19" => answer("200 OK", &cose, &first.receipt(&statement)),
            _ => answer("404 Not Found", &[], b"no such key"),
        }
    });
    let resume = |algorithm| ["--resume", "/entries/7", "--algorithm", algorithm];

    let ended = register(&place, &server.url(), &resume("ml-dsa-65"));
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["service"]["key"]["type"], "ml-dsa-65");
    assert_eq!(ended.json["location"], format!("{}/entries/7", server.url()), "for any receipt");
    std::fs::remove_file(place.path("receipt")).expect("no receipt");

    for algorithm in ["ed25519", "es384"] {
        let ended = register(&place, &server.url(), &resume(algorithm));
        assert_eq!((ended.status, ended.json["error"].as_str()), (10, Some("not-available")));
        let message = ended.json["message"].as_str().expect("a message");
        assert!(message.contains("nothing about whether the statement is registered"), "{message}");
        assert!(!place.has("receipt"), "no other receipt is saved instead");
    }

    let place_of_command = place.output(&[
        "register",
        "--url",
        &server.url(),
        "--service-key",
        "service.pem",
        "--algorithm",
        "es256",
        "--out",
        "receipt",
        "statement",
    ]);
    assert_eq!(place_of_command.status.code(), Some(2), "only with --resume");
}

#[test]
fn no_redirect_is_followed() {
    let other = Server::start(|_, _| answer("200 OK", &[], b""));
    let to = format!("Location: {}/entries", other.url());
    for status in ["301 Moved", "302 Found", "303 See Other", "307 Temporary", "308 Permanent"] {
        let to = to.clone();
        ends_with(9, "status", move |_, _| answer(status, &[&to], b""));
    }
    // Nor a place on another host where the receipt is said to be.
    ends_with(9, "location-origin", move |_, _| answer("202 Accepted", &[&to], b""));
    assert_eq!(other.requests().len(), 0, "nothing was asked of the other host");

    let same = Server::start(|_, _| answer("307 Temporary", &["Location: /elsewhere"], b""));
    let place = place(&Log::new(KeyType::P256));
    assert_eq!(register(&place, &same.url(), &[]).status, 9);
    assert_eq!(same.requests().len(), 1, "nor one on the same host");
}

#[test]
fn a_refusal_is_told_without_control_of_the_terminal() {
    let (ended, _server) = ends_with(5, "refused", |_, _| {
        // Problem details: {-1: "Rejected", -2: "issuer: \x1b]0;x"}
        let body = b"\xa2\x20\x68Rejected\x21\x6dissuer: \x1b]0;x";
        answer("400 Bad Request", &["Content-Type: application/concise-problem-details+cbor"], body)
    });
    let message = ended.json["message"].as_str().expect("a message");
    assert!(message.contains("400 Rejected: issuer: "), "{message}");
    assert!(ended.stderr.trim_end().chars().all(|c| matches!(c, ' '..='~')), "{:?}", ended.stderr);
}

#[test]
fn it_is_said_whether_the_statement_can_be_registered() {
    ends_with(7, "busy", |_, _| answer("503 Busy", &["Retry-After: 0"], b""));
    ends_with(8, "unknown", |_, _| answer("500 Internal", &[], b""));
    ends_with(8, "unknown", |_, _| Vec::new());

    let place = place(&Log::new(KeyType::P256));
    let closed = std::net::TcpListener::bind("127.0.0.1:0").and_then(|found| found.local_addr());
    let url = format!("http://{}", closed.expect("a port that was free"));
    let ended = register(&place, &url, &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (7, Some("no-connection")));

    let (address, _connection) = silent();
    let start = Instant::now();
    let ended = register(&place, &format!("http://{address}"), &["--timeout", "1"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (8, Some("unknown")), "{ended:?}");
    assert!(start.elapsed() < Duration::from_secs(20), "it does not wait for ever");
}

#[test]
fn nothing_is_sent_if_the_receipt_has_no_place() {
    let log = Log::new(KeyType::P256);
    let place = place(&log);
    place.write("receipt", b"mine");
    let server = Server::start(move |request, _| log.created(&request.body));
    let ended = register(&place, &server.url(), &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (1, Some("exists")));
    assert_eq!(place.read("receipt"), b"mine");
    assert!(server.requests().is_empty());
}

#[test]
fn plain_http_is_for_a_loopback_address_only() {
    let place = place(&Log::new(KeyType::P256));
    for url in [
        "http://log.example",
        "http://localhost:1",
        "http://192.0.2.1",
        "http://127.0.0.1.example",
        "http://127.0.0.1@log.example",
        "http://[2001:db8::1]:1",
        "ftp://127.0.0.1",
        "https://user:word@log.example",
        "log.example",
    ] {
        let ended = register(&place, url, &[]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (3, Some("url")), "{url}");
    }
    for url in ["http://127.0.0.1:1", "http://127.8.9.10:1", "http://[::1]:1/base"] {
        assert_eq!(register(&place, url, &[]).status, 7, "{url} is this machine");
    }
}

#[test]
fn fetched_keys_are_said_to_be_unchecked() {
    let log = Log::new(KeyType::P256);
    let place = Place::with_statement();
    let public = log.0.public_key().to_pem().into_bytes();
    let set = log.key_set();
    let server = Server::start(move |request, _| match request.path.as_str() {
        "/.well-known/scitt-keys" => answer("200 OK", &["Content-Type: application/cbor"], &set),
        _ => log.created(&request.body),
    });
    let ended = place.run(&["fetch-keys", "--url", &server.url(), "--out", "service.pem"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["checked"], false);
    assert!(ended.stderr.contains("NOT checked"), "{}", ended.stderr);
    assert_eq!(place.read("service.pem"), public);
    let shown = place.ok(&["inspect", "service.pem"]);
    assert_eq!(shown["keys"], ended.json["keys"], "the thumbprint to compare");
    assert_eq!(register(&place, &server.url(), &[]).status, 0);

    for (status, body) in [("200 OK", &b"\x80"[..]), ("200 OK", b"?"), ("404 Not Found", b"")] {
        let server = Server::start(move |_, _| answer(status, &[], body));
        let ended = place.run(&["fetch-keys", "--url", &server.url(), "--out", "keys"]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (9, Some("no-keys")));
        assert!(!place.has("keys"));
    }
}

#[test]
fn tls_is_checked_and_starts_with_the_post_quantum_exchange() {
    let log = Log::new(KeyType::P256);
    let place = place(&log);
    let (certificate, config) = tls(&[]);
    place.write("ca.pem", certificate.as_bytes());
    place.write("other-ca.pem", tls(&[]).0.as_bytes());
    let server = Server::start_tls(config, move |request, _| log.created(&request.body));
    let url = format!("https://{}", server.address);

    // Neither with another authority nor with those of the system.
    std::fs::copy(place.path("other-ca.pem"), place.path("system.pem")).expect("a copy");
    let ended = register(&place, &url, &["--ca", "other-ca.pem"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (7, Some("no-connection")));
    assert!(server.requests().is_empty(), "nothing was sent");
    let usual = ["register", "--url", &url, "--service-key", "service.pem", "--out", "receipt"];
    let output = common::command(&place.path(""))
        .env("SSL_CERT_FILE", place.path("system.pem"))
        .args(usual)
        .arg("statement")
        .output()
        .expect("the command");
    assert_eq!(output.status.code(), Some(7));
    assert!(server.requests().is_empty(), "nothing was sent");

    let ended = register(&place, &url, &["--ca", "ca.pem"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(server.key_exchange(), NamedGroup::X25519MLKEM768);
}

#[test]
fn a_server_without_post_quantum_exchange_gets_a_nist_curve() {
    for (group, status) in [(kx_group::SECP256R1, 0), (kx_group::X25519, 7)] {
        let log = Log::new(KeyType::P256);
        let place = place(&log);
        let (certificate, config) = tls(&[group]);
        place.write("ca.pem", certificate.as_bytes());
        let server = Server::start_tls(config, move |request, _| log.created(&request.body));
        let ended = register(&place, &format!("https://{}", server.address), &["--ca", "ca.pem"]);
        assert_eq!(ended.status, status, "{ended:?}");
    }
}

#[test]
fn a_file_without_an_authority_is_refused() {
    let place = place(&Log::new(KeyType::P256));
    let damaged = tls(&[]).0.replacen("-----\nM", "-----\nA", 1);
    place.write("damaged.pem", damaged.as_bytes());
    place.write("empty.pem", b"");
    for ca in ["damaged.pem", "empty.pem", "key"] {
        let ended = register(&place, "https://127.0.0.1:1", &["--ca", ca]);
        let expected = (3, Some("certificate-authority"));
        assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ca}");
    }
}
