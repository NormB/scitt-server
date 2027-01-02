// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command against services, good and hostile.
#![cfg(feature = "cli")]

mod common;

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use common::{
    Ended, Log, NAME, Place, Request, Server, answer, closed_port, command, silent, tls, tls_of,
    words,
};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::version::{TLS12, TLS13};
use rustls::{NamedGroup, SupportedProtocolVersion};
use scitt::client::Options;
use scitt::key::{KeyType, PublicKey};
use scitt::receipt::TrustedLog;
use scitt_client::{Client, Error, Roots, Settings};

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
    let place = place(&Log::new(KeyType::MlDsa65));
    let server = Server::start(handler);
    let ended = register(&place, &server.url(), &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (status, Some(error)), "{ended:?}");
    assert!(!place.has("receipt"), "no receipt is saved");
    assert_eq!(ended.json["entry"].as_str().map(str::len), Some(64));
    (ended, server)
}

/// CLI-122: a time from the future changes no result, and the user hears of it.
#[test]
fn a_receipt_from_the_future_is_said() {
    let now = std::time::UNIX_EPOCH.elapsed().expect("a clock").as_secs();
    for (time, is_said) in [(now + 3000, false), (now + 4000, true)] {
        let log = Log::new(KeyType::MlDsa65);
        let place = place(&log);
        let server = Server::start(move |request, _| {
            let headers = ["Content-Type: application/cose", "Location: /entries/1"];
            let receipt = common::certificates::receipt(&log, &request.body, time);
            answer("201 Created", &headers, &receipt)
        });
        let verify = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];
        let verify = [&verify[..], &["--receipt", "receipt", "--service-key", "service.pem"]];
        for ended in [register(&place, &server.url(), &[]), place.run(&verify.concat())] {
            assert_eq!(ended.status, 0, "{ended:?}");
            let words = "The receipt says that the statement was registered at ";
            assert_eq!(ended.json["warnings"].to_string().contains(words), is_said, "{ended:?}");
            assert_eq!(ended.stderr.contains(words), is_said, "{ended:?}");
        }
    }
}

/// CLI-123: the result stays, so that a newcomer learns the real commands.
#[test]
fn a_receipt_of_a_log_to_try_is_called_one() {
    let trial = format!("{}0b7c3f52-6d0e-4b0e-9a55-2f4f8c1d7e90", scitt_server::TRIAL_NAME);
    for (name, is_said) in [(NAME, false), (&trial, true)] {
        let log = Log::new(KeyType::MlDsa65);
        let place = place(&log);
        place.write("receipt", &log.receipt_as(name, &place.read("statement")));
        let verify = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];
        let verify = [&verify[..], &["--receipt", "receipt", "--service-key", "service.pem"]];
        let (ended, text) = place.verify_for_people(&verify.concat());
        assert_eq!(ended.status, 0, "{ended:?}");
        assert!(words(&ended.json, "proven").contains(&"registered".to_owned()));
        let said = words(&ended.json, "not_proven").contains(&"log-to-try".to_owned());
        assert_eq!(said, is_said, "{name}");
        assert_eq!(ended.stderr.contains("proves nothing to others"), is_said, "{ended:?}");
        let first = text.lines().next().expect("a line");
        assert_eq!(first.contains("this proves nothing to others"), is_said, "{first}");
    }
}

#[test]
fn a_checked_receipt_is_saved_and_the_file_is_never_sent() {
    for kind in [KeyType::MlDsa65, KeyType::MlDsa87] {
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
fn verify_and_register_say_it_to_people() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let server = Server::start(move |request, _| log.created(&request.body));
    let url = server.url();
    let register = ["register", "--url", &url, "--service-key", "service.pem", "--text"];
    let output = place.output(&[&register[..], &["--out", "receipt", "statement"]].concat());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    let (start, claims) = text.split_once("\nProven:\n").expect("what is proven");
    let start: Vec<&str> = start.lines().collect();
    // It is not a check of the statement, and does not look like one.
    assert_eq!(
        start[0],
        "Registered. The signature of the statement was NOT checked: verify does it."
    );
    assert!(start[1].starts_with("entry: ") && start[2].starts_with("location: http"), "{text}");
    let service_key = PublicKey::from_pem(&String::from_utf8_lossy(&place.read("service.pem")));
    let service_key = common::hex(&service_key.expect("a key").thumbprint());
    let service = [
        format!("service: {NAME}"),
        "registered at: 2026-12-23T04:26:40Z, by the clock of the service".to_owned(),
        format!("service key: {service_key} (ml-dsa-65)"),
    ];
    assert_eq!(start[3], "receipt: receipt");
    assert_eq!(start[4..], service);
    assert!(claims.contains("Not checked here: verify does it."), "{text}");

    let verify = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];
    let trusted = [&verify[..], &["--service-key", "service.pem"]].concat();
    let checked = [&trusted[..], &["--receipt", "receipt"]].concat();
    let about = ["--file", "file", "--subject", "urn:example:1"];
    let (ended, text) = place.verify_for_people(&[&checked[..], &about].concat());
    assert_eq!(ended.status, 0, "{ended:?}");
    let entry = ended.json["entry"].as_str().expect("an entry");
    let issuer_key = PublicKey::from_pem(&String::from_utf8_lossy(&place.read("key.pub")));
    let issuer_key = common::hex(&issuer_key.expect("a key").thumbprint());
    assert_eq!(ended.json["issuer_key"]["thumbprint"], issuer_key);
    let start = format!(
        "Signed, registered and not changed.\nissuer: https://issuer.example\n\
         subject: urn:example:1\nentry: {entry}\nissuer key: {issuer_key} (ml-dsa-65)\n{}\n\
         Proven:\n",
        service.join("\n")
    );
    assert!(text.starts_with(&start), "{text}");

    // Whatever was not given is named in the first line.
    let digest = ended.json["digest"]["hex"].as_str().expect("a digest");
    let digest = format!("sha256:{digest}");
    for (more, first) in [
        (
            &["--file", "file"][..],
            "Signed and not changed. Registration was NOT checked: no receipt was given. The \
             subject was NOT compared: none was given.",
        ),
        (
            &["--receipt", "receipt", "--service-key", "service.pem"],
            "Signed and registered. The file was NOT checked: no file was given. The subject was \
             NOT compared: none was given.",
        ),
        (
            &["--digest", &digest],
            "Signed. Registration was NOT checked: no receipt was given. The file was NOT \
             checked: only its digest was given. The subject was NOT compared: none was given.",
        ),
        (
            &["--file", "file", "--subject", "urn:example:1"],
            "Signed and not changed. Registration was NOT checked: no receipt was given.",
        ),
    ] {
        let (ended, text) = place.verify_for_people(&[&verify[..], more].concat());
        assert_eq!(ended.status, 0, "{ended:?}");
        assert_eq!(text.lines().next(), Some(first), "{text}");
    }

    place.write("changed", b"another content");
    let (ended, text) = place.verify_for_people(&[&checked[..], &["--file", "changed"]].concat());
    assert_eq!(ended.status, 4, "{ended:?}");
    let start = format!("NOT OK: file-digest\nissuer key: {issuer_key} (ml-dsa-65)\nProven:\n");
    assert!(text.starts_with(&start), "{text}");
    assert!(!text.contains("byte for byte"), "{text}");

    let (ended, text) = place.verify_for_people(&trusted);
    assert_eq!(ended.status, 4, "{ended:?}");
    assert!(text.starts_with("NOT OK: not-registered\n"), "{text}");
}

#[test]
fn a_receipt_that_does_not_verify_is_not_saved() {
    // Signed with a key that is not the one given, then for another statement,
    // then from a log with another name.
    let (ended, _server) =
        ends_with(4, "signature", |request, _| Log::new(KeyType::MlDsa65).created(&request.body));
    assert_eq!(ended.json["saved"], false);
    assert!(ended.json["location"].is_string(), "where the service says that it is");

    let log = Log::new(KeyType::MlDsa65);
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
    let log = Log::new(KeyType::MlDsa65);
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

/// CLI-180.
#[test]
fn a_subject_that_says_too_much_is_a_warning_when_it_is_sent() {
    const REFUSED: &[u8] = b"\xa2\x20\x68Rejected\x21\x64text";
    let time = "holds the time at which it was made";
    let person = "looks like a telephone number, an email address or a SIP address";
    // Without the one of --allow-http, which every run here has.
    let warnings = |ended: &Ended| -> Vec<String> {
        let all = ended.json["warnings"].as_array().expect("a list").iter();
        let texts = all.map(|warning| warning.as_str().expect("a text").to_owned());
        texts.filter(|text| !text.starts_with("--allow-http")).collect()
    };
    for (subject, expected) in [
        ("urn:example:alice@example.org", vec![person]),
        ("urn:uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f", vec![time]),
        ("alice@example.org/017f22e2-79b0-7cc3-98c4-dc0c0c07398f", vec![person, time]),
        ("urn:uuid:919108f7-52d1-4320-9bac-f847db4148a8", vec![]),
    ] {
        let log = Log::new(KeyType::MlDsa65);
        let place = place(&log);
        std::fs::remove_file(place.path("statement")).expect("the first one");
        let sign = ["sign", "--key", "key", "--issuer", "i", "--subject", subject];
        let rest = ["--allow-personal-subject", "--out", "statement", "file"];
        place.ok(&[&sign[..], &rest].concat());
        let statement = place.read("statement");
        let server = Server::start(move |_, number| match number {
            0 => answer(
                "400 Bad Request",
                &["Content-Type: application/concise-problem-details+cbor"],
                REFUSED,
            ),
            1 => log.created(&statement),
            _ => answer("200 OK", &["Content-Type: application/cose"], &log.receipt(&statement)),
        });
        // Also if the service refuses it: another one may not.
        for status in [5, 0] {
            let ended = register(&place, &server.url(), &[]);
            assert_eq!(ended.status, status, "{ended:?}");
            let found = warnings(&ended);
            assert_eq!(found.len(), expected.len(), "{found:?}");
            for (text, words) in found.iter().zip(&expected) {
                assert!(text.contains(words) && !text.contains("alice"), "{text}");
            }
        }
        std::fs::remove_file(place.path("receipt")).expect("a receipt");
        let ended = register(&place, &server.url(), &["--resume", "/entries/1"]);
        assert_eq!((ended.status, warnings(&ended)), (0, vec![]));
    }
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
            // It does not know ML-DSA-87 and answers as if nobody had asked.
            "/entries/7?alg=-50" => answer("200 OK", &cose, &first.receipt(&statement)),
            _ => answer("404 Not Found", &[], b"no such key"),
        }
    });
    let resume = |algorithm| ["--resume", "/entries/7", "--algorithm", algorithm];

    let ended = register(&place, &server.url(), &resume("ml-dsa-65"));
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["service"]["key"]["type"], "ml-dsa-65");
    assert_eq!(ended.json["location"], format!("{}/entries/7", server.url()), "for any receipt");
    std::fs::remove_file(place.path("receipt")).expect("no receipt");

    let ended = register(&place, &server.url(), &resume("es384"));
    assert_eq!((ended.status, ended.json["error"].as_str()), (3, Some("no-post-quantum-key")));

    for (algorithm, more) in [("ml-dsa-87", None), ("es384", Some("--allow-classical-receipt"))] {
        let more: Vec<&str> = resume(algorithm).into_iter().chain(more).collect();
        let ended = register(&place, &server.url(), &more);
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
    let place = place(&Log::new(KeyType::MlDsa65));
    assert_eq!(register(&place, &same.url(), &[]).status, 9);
    assert_eq!(same.requests().len(), 1, "nor one on the same host");

    // From https to http, with the option too.
    let to = format!("Location: {}/entries", other.url());
    let (certificate, config) = tls(&[]);
    place.write("ca.pem", certificate.as_bytes());
    let https = Server::start_tls(config, move |_, number| {
        answer(["307 Temporary", "202 Accepted"][number], &[&to], b"")
    });
    let url = format!("https://{}", https.address);
    for word in ["status", "location-origin"] {
        let ended = register(&place, &url, &["--ca", "ca.pem", "--allow-http"]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (9, Some(word)), "{ended:?}");
        assert!(!ended.stderr.contains("not encrypted"), "it is: {}", ended.stderr);
    }
    assert_eq!(other.requests().len(), 0, "nothing was sent without TLS");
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
    let mut shown = ended.stderr.lines().flat_map(str::chars);
    assert!(shown.all(|c| matches!(c, ' '..='~')), "{:?}", ended.stderr);
}

#[test]
fn it_is_said_whether_the_statement_can_be_registered() {
    ends_with(7, "busy", |_, _| answer("503 Busy", &["Retry-After: 0"], b""));
    ends_with(8, "unknown", |_, _| answer("500 Internal", &[], b""));
    ends_with(8, "unknown", |_, _| Vec::new());

    let place = place(&Log::new(KeyType::MlDsa65));
    let (address, _held) = closed_port();
    let url = format!("http://{address}");
    let ended = register(&place, &url, &[]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (7, Some("no-connection")));

    // A name with an error in it.
    place.write("ca.pem", tls(&[]).0.as_bytes());
    let ended = register(&place, "https://log.invalid", &["--ca", "ca.pem"]);
    let expected = (7, Some("no-connection"));
    assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
    assert!(ended.stderr.contains("was not sent: log.invalid: "), "{}", ended.stderr);

    let (address, _connection) = silent();
    let start = Instant::now();
    let ended = register(&place, &format!("http://{address}"), &["--timeout", "1"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (8, Some("unknown")), "{ended:?}");
    assert!(start.elapsed() < Duration::from_secs(20), "it does not wait for ever");
}

#[test]
fn nothing_is_sent_if_the_receipt_has_no_place() {
    let log = Log::new(KeyType::MlDsa65);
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
    let place = place(&Log::new(KeyType::MlDsa65));
    // A private network, and an address that is a loopback one but for a digit.
    for address in [[10, 0, 0, 1], [120, 0, 0, 1]].map(Ipv4Addr::from) {
        for url in [format!("http://{address}:1"), format!("http://[::ffff:{address}]:1")] {
            let ended = register(&place, &url, &[]);
            assert_eq!((ended.status, ended.json["error"].as_str()), (3, Some("url")), "{url}");
        }
    }
    for url in [
        "http://log.example",
        "http://localhost.example",
        "http://log.localhost:1",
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
    for url in [
        "http://127.0.0.1:1",
        "http://127.0.0.2:1",
        "http://[::1]:1/base",
        "http://[::ffff:127.0.0.1]:1",
        "http://localhost:1",
        "HTTP://LocalHost:1",
    ] {
        let fetch = |option: Option<&str>| {
            let mut command = command(&place.path(""));
            command.args(["fetch-keys", "--url", url, "--out", "keys"]).args(option);
            let output = command.output().expect("the command runs");
            (output.status.code(), String::from_utf8(output.stderr).expect("a text"))
        };
        let (status, errors) = fetch(None);
        assert!(status == Some(3) && errors.contains("--allow-http"), "{url}: {errors}");
        let (status, errors) = fetch(Some("--allow-http"));
        assert_eq!(status, Some(7), "{url} is this machine: {errors}");
        assert!(errors.contains("not encrypted"), "{url}: {errors}");
    }
}

/// The answer of a service that has a key set and no `keys` statement, as
/// scitt-server before 0.1.0-alpha.3.
fn only_keys(request: &Request, status: &str, set: &[u8]) -> Vec<u8> {
    match request.path.as_str() {
        "/.well-known/scitt-keys" => answer(status, &[], set),
        _ => answer("404 Not Found", &[], b"path"),
    }
}

#[test]
fn fetched_keys_are_said_to_be_unchecked() {
    let log = Log::new(KeyType::MlDsa65);
    let place = Place::with_statement();
    let public = log.0.public_key().to_pem().into_bytes();
    let set = log.key_set();
    let server = Server::start(move |request, _| match request.path.as_str() {
        "/.well-known/scitt-keys" => answer("200 OK", &["Content-Type: application/cbor"], &set),
        "/keys" => answer("404 Not Found", &[], b""),
        _ => log.created(&request.body),
    });
    let ended = place.run(&["fetch-keys", "--url", &server.url(), "--out", "service.pem"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["checked"], false);
    assert!(ended.stderr.contains("NOT checked"), "{}", ended.stderr);
    // The keys, no statement about them, and plain HTTP.
    assert_eq!(ended.json["warnings"].as_array().map(Vec::len), Some(3));
    assert_eq!(place.read("service.pem"), public);
    let shown = place.ok(&["inspect", "service.pem"]);
    assert_eq!(shown["keys"], ended.json["keys"], "the thumbprint to compare");
    assert_eq!(register(&place, &server.url(), &[]).status, 0);

    // An ML-DSA-44 key signs checkpoints and no receipts.
    let [classical, checkpoints] =
        [KeyType::P256, KeyType::MlDsa44].map(|kind| Log::new(kind).key_set());
    let both = [&[0x82], &classical[1..], &checkpoints[1..]].concat();
    for (name, set, kinds) in [("one.pem", classical, 1), ("two.pem", both, 2)] {
        let server = Server::start(move |request, _| only_keys(request, "200 OK", &set));
        let ended = place.run(&["fetch-keys", "--url", &server.url(), "--out", name]);
        assert_eq!(ended.json["keys"].as_array().map(Vec::len), Some(kinds), "{ended:?}");
        assert!(ended.stderr.contains("has no ML-DSA-65 or ML-DSA-87 key"), "{}", ended.stderr);
    }

    for (status, body) in [("200 OK", &b"\x80"[..]), ("200 OK", b"?"), ("404 Not Found", b"")] {
        let server = Server::start(move |_, _| answer(status, &[], body));
        let ended = place.run(&["fetch-keys", "--url", &server.url(), "--out", "keys"]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (9, Some("no-keys")));
        assert!(!place.has("keys"));
    }
}

#[test]
fn tls_is_checked_and_starts_with_the_post_quantum_exchange() {
    let log = Log::new(KeyType::MlDsa65);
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

/// The key exchanges with ML-KEM that the client has.
const POST_QUANTUM: &[&dyn SupportedKxGroup] = if cfg!(feature = "aws-lc") {
    &[kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024]
} else {
    &[kx_group::X25519MLKEM768]
};

/// Registers over TLS with a server of these key exchanges and versions.
fn register_with_tls(
    groups: &[&'static dyn SupportedKxGroup],
    versions: &[&'static SupportedProtocolVersion],
    more: &[&str],
) -> (Ended, Server) {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let (certificate, config) = tls_of(groups, versions);
    place.write("ca.pem", certificate.as_bytes());
    let server = Server::start_tls(config, move |request, _| log.created(&request.body));
    let url = format!("https://{}", server.address);
    let ended = register(&place, &url, &[&["--ca", "ca.pem"], more].concat());
    (ended, server)
}

#[test]
fn every_key_exchange_with_ml_kem_is_good_enough() {
    for group in POST_QUANTUM {
        let (ended, server) = register_with_tls(&[*group], &[&TLS13], &[]);
        assert_eq!(ended.status, 0, "{ended:?}");
        assert_eq!(ended.json["warnings"], serde_json::json!([]));
        assert_eq!(server.key_exchange(), group.name());
    }
}

#[test]
fn classical_tls_is_refused_unless_it_is_allowed_by_name() {
    let classical: &[&dyn SupportedKxGroup] = &[kx_group::SECP256R1];
    let every: &[&dyn SupportedKxGroup] = &[POST_QUANTUM[0], kx_group::SECP256R1];
    for (groups, versions) in
        [(classical, &[&TLS13][..]), (every, &[&TLS12][..]), (classical, rustls::ALL_VERSIONS)]
    {
        let (ended, server) = register_with_tls(groups, versions, &[]);
        let expected = (7, Some("no-post-quantum-tls"));
        assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
        let known = "TLS 1.3 with ML-KEM (FIPS 203) could not be agreed on, so nothing was sent";
        assert!(ended.stderr.contains(known), "{}", ended.stderr);
        assert!(ended.stderr.contains("Probably the service has no ML-KEM"), "{}", ended.stderr);
        assert!(server.requests().is_empty(), "nothing was sent");

        let (ended, _server) = register_with_tls(groups, versions, &["--allow-classical-tls"]);
        assert_eq!(ended.status, 0, "{ended:?}");
        assert!(ended.stderr.contains("warning: --allow-classical-tls"), "{}", ended.stderr);
        assert_eq!(ended.json["warnings"].as_array().map(Vec::len), Some(1));
    }
    // X25519 alone is no algorithm of NIST.
    let x25519: &[&dyn SupportedKxGroup] = &[kx_group::X25519];
    let (ended, server) = register_with_tls(x25519, &[&TLS13], &["--allow-classical-tls"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (7, Some("no-connection")));
    let message = ended.json["message"].as_str().expect("a message");
    assert!(!message.contains("ML-KEM"), "that is not the reason: {message}");
    assert!(server.requests().is_empty(), "nothing was sent");
}

#[test]
fn a_resume_and_the_keys_need_ml_kem_too_and_are_refused_at_once() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let (certificate, config) = tls_of(&[kx_group::SECP256R1], &[&TLS13]);
    place.write("ca.pem", certificate.as_bytes());
    let server = Server::start_tls(config, |_, _| answer("404 Not Found", &[], b""));
    let url = format!("https://{}", server.address);
    let resume =
        ["register", "--service-key", "service.pem", "statement", "--resume", "/entries/7"];
    let by_algorithm = [&resume[..], &["--algorithm", "ml-dsa-65"]].concat();
    for (number, command) in [&resume[..], &by_algorithm, &["fetch-keys"]].into_iter().enumerate() {
        let usual = ["--url", &url, "--ca", "ca.pem", "--out", "out"];
        let ended = place.run(&[command, &usual].concat());
        // Nothing is known about an entry that a resume could not ask for.
        let resumed = command[0] == "register";
        let expected = (if resumed { 8 } else { 7 }, Some("no-post-quantum-tls"));
        assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
        let location = format!("{url}/entries/7");
        assert_eq!(ended.json["location"].as_str(), resumed.then_some(location.as_str()));
        assert_eq!(ended.stderr.contains("the state of the entry is unknown"), resumed);
        assert!(ended.stderr.contains("nothing was sent"), "{}", ended.stderr);
        let output = ended.json.to_string() + &ended.stderr;
        for word in ["registered", "accepted"] {
            assert!(!output.contains(word), "nobody knows that here: {output}");
        }
        assert!(!place.has("out"));
        assert_eq!(server.connections(), number + 1, "one try and no more");
    }

    // Nor does the library try again if its caller lets it repeat the POST.
    let mut settings = Settings::default();
    settings.roots = Roots::Pem(certificate);
    let client = Client::new(&url, &settings).expect("a client");
    let mut options = Options::default();
    options.repeatable = true;
    let log = TrustedLog::with_key(log.0.public_key().clone());
    let ended = client.register(place.read("statement"), &log, &options);
    assert!(matches!(ended, Err(Error::NoPostQuantumTls { .. })), "{ended:?}");
    assert_eq!(server.connections(), 4);
    assert!(server.requests().is_empty(), "nothing was sent");
}

#[test]
fn a_resume_without_an_answer_says_that_the_state_is_unknown() {
    let place = place(&Log::new(KeyType::MlDsa65));
    let (closed, _held) = closed_port();
    let closed = format!("http://{closed}");
    let (address, _connection) = silent();
    let cut = Server::start(|_, _| Vec::new());
    // An answer that does not say whether there is an entry.
    let busy = Server::start(|_, _| answer("503 Busy", &["Retry-After: 0"], b""));
    place.write("ca.pem", tls(&[]).0.as_bytes());
    for (url, more) in [
        (closed.clone(), &[][..]),
        (closed, &["--algorithm", "ml-dsa-65"]),
        ("https://no-such-host.invalid".to_owned(), &["--ca", "ca.pem"]),
        (format!("http://{address}"), &[]),
        (cut.url(), &[]),
        (busy.url(), &[]),
    ] {
        let ended = register(&place, &url, &[RESUME, &["--timeout", "2"], more].concat());
        let expected = (8, Some("no-answer"));
        assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
        assert_eq!(ended.json["location"], format!("{url}/entries/7"));
        assert!(ended.stderr.contains("the state of the entry is unknown"), "{}", ended.stderr);
        for word in ["accepted", "registered"] {
            assert!(!ended.stderr.contains(word), "nobody knows that here: {}", ended.stderr);
        }
        assert!(!place.has("receipt"));
    }

    // One answer that it is on its way is enough to say so.
    let accepts = Server::start(|_, number| match number {
        0 => answer("202 Accepted", &["Location: /entries/7", "Retry-After: 0"], b""),
        _ => Vec::new(),
    });
    let ended = register(&place, &accepts.url(), &[RESUME, &["--timeout", "2"]].concat());
    assert_eq!((ended.status, ended.json["error"].as_str()), (6, Some("pending")), "{ended:?}");

    // And a refusal is told as one, not as the end of an accepted statement.
    let none = Server::start(|_, _| answer("404 Not Found", &[], b""));
    let ended = register(&place, &none.url(), RESUME);
    assert_eq!((ended.status, ended.json["error"].as_str()), (5, Some("failed")), "{ended:?}");
    assert!(!ended.stderr.contains("accepted"), "{}", ended.stderr);
}

#[test]
fn a_registered_statement_stays_so_if_the_second_request_has_no_answer() {
    let lost = |_: &Log, _: &Log, _: &[u8]| Vec::new();
    let more = ["--timeout", "3"];
    let (ended, place, _server) =
        register_with_classical_first(BOTH, &more, "Location: /entries/7", lost);
    let expected = (12, Some("classical-receipt"));
    assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
    assert!(ended.stderr.contains("the request for one had no answer"), "{}", ended.stderr);
    assert!(!ended.stderr.contains("unknown"), "it is registered: {}", ended.stderr);
    assert!(place.has("receipt"));
}

#[test]
fn a_receipt_that_cannot_be_saved_is_told_with_its_location_and_the_warnings() {
    let log = Log::new(KeyType::MlDsa65);
    let place = place(&log);
    let (certificate, config) = tls_of(&[kx_group::SECP256R1], &[&TLS13]);
    place.write("ca.pem", certificate.as_bytes());
    let server = Server::start_tls(config, move |request, _| log.created(&request.body));
    let url = format!("https://{}", server.address);
    // No file may grow, as on a full disk. The signal that would end the
    // program is ignored, so that the write fails.
    let output = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_scitt-client"))
        .args(["register", "--url", &url, "--ca", "ca.pem", "--allow-classical-tls"])
        .args(["--service-key", "service.pem", "--out", "receipt", "statement"])
        .current_dir(place.path(""))
        .output()
        .expect("a shell");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(server.requests().len(), 1, "it was registered");
    assert!(stderr.contains("warning: --allow-classical-tls"), "{stderr}");
    assert_eq!(json["warnings"].as_array().map(Vec::len), Some(1));
    assert_eq!(json["saved"], false);
    assert_eq!(json["location"], format!("{url}/entries/1"));
    assert_eq!(json["entry"].as_str().map(str::len), Some(64));
    assert!(!place.has("receipt"), "no empty file is left");
}

#[test]
fn a_statement_that_was_accepted_stays_so_if_tls_gets_classical() {
    let place = place(&Log::new(KeyType::MlDsa65));
    let (first, good) = tls_of(&[POST_QUANTUM[0]], &[&TLS13]);
    let (then, classical) = tls_of(&[kx_group::SECP256R1], &[&TLS13]);
    place.write("ca.pem", (first + &then).as_bytes());
    let server = Server::start_changing_tls(good, classical, |_, _| {
        answer("202 Accepted", &["Location: /entries/7", "Retry-After: 0"], b"")
    });
    let url = format!("https://{}", server.address);
    let ended = register(&place, &url, &["--ca", "ca.pem", "--timeout", "5"]);
    assert_eq!((ended.status, ended.json["error"].as_str()), (6, Some("pending")), "{ended:?}");
    assert_eq!(ended.json["location"], format!("{url}/entries/7"));
    assert_eq!(server.requests().len(), 1, "no GET got through");
    assert!(server.connections() > 1, "and one was tried");
}

#[test]
fn fetch_keys_warns_of_classical_tls_if_it_fails_too() {
    let place = Place::new();
    let (certificate, config) = tls_of(&[kx_group::SECP256R1], &[&TLS13]);
    place.write("ca.pem", certificate.as_bytes());
    let set = Log::new(KeyType::MlDsa65).key_set();
    for (status, body, exit) in
        [("200 OK", set, 0), ("200 OK", vec![0x80], 9), ("404 Not Found", Vec::new(), 9)]
    {
        let server =
            Server::start_tls(config.clone(), move |request, _| only_keys(request, status, &body));
        let url = format!("https://{}", server.address);
        let usual = ["fetch-keys", "--url", &url, "--ca", "ca.pem", "--out", "keys"];
        let ended = place.run(&[&usual[..], &["--allow-classical-tls"]].concat());
        assert_eq!(ended.status, exit, "{ended:?}");
        assert!(ended.stderr.contains("warning: --allow-classical-tls"), "{}", ended.stderr);
        let first = ended.json["warnings"][0].as_str().expect("a warning");
        assert!(first.starts_with("--allow-classical-tls"), "{first}");
        let _ = std::fs::remove_file(place.path("keys"));
    }
}

#[test]
fn nothing_is_sent_if_no_key_can_give_a_post_quantum_receipt() {
    let log = Log::new(KeyType::P256);
    let place = place(&log);
    // An ML-DSA-44 key signs checkpoints and no receipts.
    let checkpoints = Log::new(KeyType::MlDsa44).0.public_key().to_pem();
    let both = log.0.public_key().to_pem() + &checkpoints;
    let server = Server::start(move |request, _| log.created(&request.body));
    for keys in [place.read("service.pem"), checkpoints.into_bytes(), both.into_bytes()] {
        place.write("service.pem", &keys);
        for more in [&[][..], &["--resume", "/entries/7"]] {
            let ended = register(&place, &server.url(), more);
            let expected = (3, Some("no-post-quantum-key"));
            assert_eq!((ended.status, ended.json["error"].as_str()), expected);
            assert!(!place.has("receipt"));
        }
    }
    assert!(server.requests().is_empty(), "an entry cannot be taken back");

    let ended = register(&place, &server.url(), &["--allow-classical-receipt"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["signatures"][0]["algorithm"], "ES256");
    assert_eq!(ended.json["signatures"][0]["post_quantum"], false);
    assert!(words(&ended.json, "not_proven").contains(&"post-quantum".to_owned()));
    assert_eq!(server.requests().len(), 1, "it asks for no other");
}

/// Registers with a service whose first receipt is classical. `second` answers
/// the request for another. The user has the keys named in `keys`, and gives
/// the options in `more`, for example to resume.
fn register_with_classical_first(
    keys: &[KeyType],
    more: &[&str],
    location: &'static str,
    second: impl Fn(&Log, &Log, &[u8]) -> Vec<u8> + Send + 'static,
) -> (Ended, Place, Server) {
    let (kind, asked) = if keys.contains(&KeyType::MlDsa87) {
        (KeyType::MlDsa87, "/entries/7?alg=-50")
    } else {
        (KeyType::MlDsa65, "/entries/7?alg=-49")
    };
    let (first, other) = (Log::new(KeyType::P256), Log::new(kind));
    let place = Place::with_statement();
    let pem = [&first, &other].into_iter().map(|log| log.0.public_key());
    let pem: String =
        pem.filter(|key| keys.contains(&key.key_type())).map(PublicKey::to_pem).collect();
    place.write("service.pem", pem.as_bytes());
    let statement = place.read("statement");
    let server = Server::start(move |request, number| {
        let cose = "Content-Type: application/cose";
        if number == 0 {
            let status = if request.method == "POST" { "201 Created" } else { "200 OK" };
            return answer(status, &[cose, location], &first.receipt(&statement));
        }
        assert_eq!(request.path, asked);
        second(&first, &other, &statement)
    });
    let ended = register(&place, &server.url(), more);
    (ended, place, server)
}

const RESUME: &[&str] = &["--resume", "/entries/7"];

const BOTH: &[KeyType] = &[KeyType::P256, KeyType::MlDsa65];
const COSE: &[&str] = &["Content-Type: application/cose"];

#[test]
fn after_a_classical_receipt_a_post_quantum_one_is_asked_for() {
    for (keys, name) in [
        (BOTH, "ML-DSA-65"),
        (&[KeyType::MlDsa65], "ML-DSA-65"),
        (&[KeyType::P256, KeyType::MlDsa87], "ML-DSA-87"),
    ] {
        for (more, method) in [(&[][..], "POST"), (RESUME, "GET")] {
            let second = |_: &Log, other: &Log, statement: &[u8]| {
                answer("200 OK", COSE, &other.receipt(statement))
            };
            let (ended, _place, server) =
                register_with_classical_first(keys, more, "Location: /entries/7", second);
            assert_eq!(ended.status, 0, "{ended:?}");
            assert_eq!(ended.json["signatures"][0]["algorithm"], name);
            assert_eq!(ended.json["location"], format!("{}/entries/7", server.url()));
            let requests = server.requests();
            assert_eq!((requests.len(), requests[0].method.as_str()), (2, method));
        }
    }
}

#[test]
fn a_post_quantum_receipt_is_asked_for_under_each_ml_dsa_key() {
    let logs = [KeyType::P256, KeyType::MlDsa65, KeyType::MlDsa87].map(Log::new);
    let place = Place::with_statement();
    let keys: String = logs.iter().map(|log| log.0.public_key().to_pem()).collect();
    place.write("service.pem", keys.as_bytes());
    let statement = place.read("statement");
    let server = Server::start(move |request, _| match request.path.as_str() {
        "/entries" => logs[0].created(&request.body),
        "/entries/1?alg=-49" => answer("404 Not Found", &[], b""),
        _ => answer("200 OK", COSE, &logs[2].receipt(&statement)),
    });
    let ended = register(&place, &server.url(), &[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["signatures"][0]["algorithm"], "ML-DSA-87");
    let paths: Vec<String> = server.requests().into_iter().map(|request| request.path).collect();
    assert_eq!(paths, ["/entries", "/entries/1?alg=-49", "/entries/1?alg=-50"]);
}

#[test]
fn both_requests_for_a_receipt_share_one_deadline() {
    let (first, other) = (Log::new(KeyType::P256), Log::new(KeyType::MlDsa65));
    let place = Place::with_statement();
    let keys = first.0.public_key().to_pem() + &other.0.public_key().to_pem();
    place.write("service.pem", keys.as_bytes());
    let statement = place.read("statement");
    // Of 20 seconds at most 17 are left for the second receipt, too few to wait
    // for 18. With 20 of its own it would be asked for again.
    let server = Server::start(move |request, _| match request.path.as_str() {
        "/entries" => answer("202 Accepted", &["Location: /entries/7", "Retry-After: 3"], b""),
        "/entries/7" => answer("200 OK", COSE, &first.receipt(&statement)),
        _ => answer("202 Accepted", &["Location: /entries/7", "Retry-After: 18"], b""),
    });
    let ended = register(&place, &server.url(), &["--timeout", "20"]);
    assert_eq!(server.requests().len(), 3, "{ended:?}");
    let expected = (12, Some("classical-receipt"));
    assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
    assert!(ended.stderr.contains("no receipt came in time"), "{}", ended.stderr);
    assert!(place.has("receipt"), "the classical one is kept");
}

#[test]
fn a_first_receipt_under_an_unknown_algorithm_is_not_judged_at_once() {
    for (status, exit, error) in [("200 OK", 0, None), ("404 Not Found", 4, Some("unsupported"))] {
        let log = Log::new(KeyType::MlDsa65);
        let place = place(&log);
        let statement = place.read("statement");
        let mut unknown = Log::new(KeyType::P256).receipt(&statement);
        // The header `alg`, 1: -7 for ES256. No signature has the number -12.
        let at = unknown.windows(2).position(|found| found == [0x01, 0x26]).expect("ES256");
        unknown[at + 1] = 0x2b;
        let server = Server::start(move |request, number| {
            if number == 0 {
                let headers = ["Content-Type: application/cose", "Location: /entries/7"];
                return answer("201 Created", &headers, &unknown);
            }
            assert_eq!(request.path, "/entries/7?alg=-49");
            answer(status, COSE, &log.receipt(&statement))
        });
        let ended = register(&place, &server.url(), &[]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (exit, error), "{ended:?}");
        assert_eq!(server.requests().len(), 2);
        assert_eq!(place.has("receipt"), exit == 0);
    }
}

#[test]
fn a_classical_receipt_alone_is_saved_and_said() {
    let ignores =
        |first: &Log, _: &Log, statement: &[u8]| answer("200 OK", COSE, &first.receipt(statement));
    let has_none = |_: &Log, _: &Log, _: &[u8]| answer("404 Not Found", &[], b"");
    let forges = |_: &Log, _: &Log, statement: &[u8]| {
        answer("200 OK", COSE, &Log::new(KeyType::MlDsa65).receipt(statement))
    };
    // Signed with the right key, for a statement that is not the user's.
    let another = Place::with_statement().read("statement");
    let of_another =
        move |_: &Log, other: &Log, _: &[u8]| answer("200 OK", COSE, &other.receipt(&another));
    let location = "Location: /entries/7";
    let with_87: &[KeyType] = &[KeyType::P256, KeyType::MlDsa87];
    for (ended, place, _server) in [
        register_with_classical_first(BOTH, &[], location, ignores),
        register_with_classical_first(BOTH, &[], location, has_none),
        register_with_classical_first(BOTH, &[], location, forges),
        register_with_classical_first(BOTH, &[], location, of_another),
        register_with_classical_first(BOTH, &[], "X-No: location", has_none),
        register_with_classical_first(BOTH, RESUME, location, has_none),
        register_with_classical_first(with_87, &[], location, has_none),
    ] {
        let expected = (12, Some("classical-receipt"));
        assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
        assert!(ended.stderr.contains("the statement is registered"), "{}", ended.stderr);
        assert_eq!(words(&ended.json, "proven"), ["registered"]);
        assert_eq!(ended.json["saved"], true);
        assert_eq!(ended.json["signatures"][0]["algorithm"], "ES256");
        place.ok(&[
            "verify",
            "--allow-classical-signatures",
            "--statement",
            "statement",
            "--issuer-key",
            "key.pub",
            "--receipt",
            "receipt",
            "--service-key",
            "service.pem",
        ]);
    }
}

#[test]
fn a_classical_receipt_over_classical_tls_is_told_in_full() {
    let (first, other) = (Log::new(KeyType::P256), Log::new(KeyType::MlDsa65));
    let place = Place::with_statement();
    let keys = first.0.public_key().to_pem() + &other.0.public_key().to_pem();
    place.write("service.pem", keys.as_bytes());
    let (certificate, config) = tls_of(&[kx_group::SECP256R1], &[&TLS13]);
    place.write("ca.pem", certificate.as_bytes());
    let server = Server::start_tls(config, move |request, _| match request.path.as_str() {
        "/entries" => first.created(&request.body),
        _ => answer("404 Not Found", &[], b""),
    });
    let url = format!("https://{}", server.address);
    let ended = register(&place, &url, &["--ca", "ca.pem", "--allow-classical-tls"]);
    let expected = (12, Some("classical-receipt"));
    assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ended:?}");
    assert_eq!(ended.json["result"], "error");
    assert_eq!(ended.json["location"], format!("{url}/entries/1"));
    assert_eq!(ended.json["entry"].as_str().map(str::len), Some(64));
    assert_eq!(ended.json["receipt"], "receipt");
    assert_eq!(ended.json["signatures"][0]["post_quantum"], false);
    assert_eq!(ended.json["warnings"].as_array().map(Vec::len), Some(1));
    assert!(ended.stderr.contains("warning: --allow-classical-tls"), "{}", ended.stderr);
}

#[test]
fn a_receipt_that_cannot_be_checked_is_not_called_a_registration() {
    let has_none = |_: &Log, _: &Log, _: &[u8]| answer("404 Not Found", &[], b"");
    let (ended, place, _server) =
        register_with_classical_first(&[KeyType::MlDsa65], &[], "Location: /entries/7", has_none);
    assert_eq!((ended.status, ended.json["error"].as_str()), (4, Some("key")), "{ended:?}");
    assert!(ended.stderr.contains("nothing is proven, but there may be an entry"));
    assert!(!ended.stderr.contains("is registered"), "{}", ended.stderr);
    assert!(!place.has("receipt"));
}

#[test]
fn a_file_without_an_authority_is_refused() {
    let place = place(&Log::new(KeyType::MlDsa65));
    let damaged = tls(&[]).0.replacen("-----\nM", "-----\nA", 1);
    place.write("damaged.pem", damaged.as_bytes());
    place.write("empty.pem", b"");
    for ca in ["damaged.pem", "empty.pem", "key"] {
        let ended = register(&place, "https://127.0.0.1:1", &["--ca", ca]);
        let expected = (3, Some("certificate-authority"));
        assert_eq!((ended.status, ended.json["error"].as_str()), expected, "{ca}");
    }
}
