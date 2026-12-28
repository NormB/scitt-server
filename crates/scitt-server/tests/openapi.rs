// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! `contract/openapi.json` against a running service: SRV-433 of docs/spec.md. The
//! other way round, every answer of the other tests is looked up in it: see
//! `common/contract.rs`.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::contract::{CONTRACT, compare, resolve};
use common::{Log, Reply};
use scitt::client::FetchedKeys;
use scitt::key::Algorithm;

/// Each address of the contract is there, with the methods that it names.
#[test]
fn every_address_of_the_contract_answers() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let statement = log.statement("urn:example:1");
    let registered = server.post(&statement);
    let location = registered.header("location").expect("a location");
    let entry = location.rsplit('/').next().expect("a name").to_owned();
    let checkpoint = String::from_utf8(server.get("/tlog/1/checkpoint").body).expect("a text");
    let size = checkpoint.lines().nth(1).expect("a size").to_owned();
    let keys = FetchedKeys::read(&server.get("/.well-known/scitt-keys").body).expect("a key set");
    let kid = URL_SAFE_NO_PAD.encode(keys.into_trusted()[0].thumbprint());

    let values = [
        ("{id}", entry),
        ("{kid}", kid),
        ("{tile}", format!("0/000.p/{size}")),
        ("{size}", size),
        ("{n}", "0".to_owned()),
    ];
    for (template, item) in CONTRACT["paths"].as_object().expect("the paths") {
        let mut path = template.clone();
        for (name, value) in &values {
            path = path.replace(name, value);
        }
        assert!(!path.contains('{'), "{path}: this test has no value for it");
        // What is not in the contract, `send` says.
        if item.get("post").is_some() {
            assert_eq!(server.post(&statement).status, 201, "{path}");
            assert_eq!(server.get(&path).status, 405, "{path}");
        } else {
            assert_eq!(server.get(&path).status, 200, "{path}");
            assert_eq!(server.send("HEAD", &path, &[], b"").status, 200, "{path}");
            assert_eq!(server.send("DELETE", &path, &[], b"").status, 405, "{path}");
        }
    }
    assert_eq!(server.get("/nothing").status, 404);
}

/// The limit that the contract names is the one of the library.
#[test]
fn the_contract_has_the_longest_statement() {
    let body = &CONTRACT["paths"]["/entries"]["post"]["requestBody"]["content"];
    for (kind, media) in body.as_object().expect("the media types") {
        assert_eq!(media["schema"]["maxLength"], scitt::statement::MAX_LEN, "{kind}");
    }
}

/// Every `$ref` leads somewhere, and each status from 400 on has its words.
#[test]
fn the_contract_is_whole() {
    for (path, item) in CONTRACT["paths"].as_object().expect("the paths") {
        for (method, operation) in item.as_object().expect("the methods") {
            for (status, response) in operation["responses"].as_object().expect("the answers") {
                let response = resolve(response);
                let has_words =
                    response["x-words"].as_array().is_some_and(|words| !words.is_empty());
                assert_eq!(has_words, status.as_str() >= "400", "{method} {path}: {status}");
            }
            for parameter in operation["parameters"].as_array().into_iter().flatten() {
                assert!(resolve(parameter)["name"].is_string(), "{method} {path}");
            }
        }
    }
}

/// The comparison finds what is not in the contract.
#[test]
fn an_answer_that_is_not_in_the_contract_is_found() {
    const PROBLEM: &str = "Content-Type: application/concise-problem-details+cbor";
    let reply = |status: u16, headers: &[&str], word: &str| {
        // {-1: "t", -2: "<word>: x"}
        let detail = format!("{word}: x");
        let len = u8::try_from(detail.len()).expect("a short text");
        let body = [&b"\xa2\x20\x61t\x21\x78"[..], &[len], detail.as_bytes()].concat();
        let head = format!("HTTP/1.1 {status} x\r\n{}", headers.join("\r\n"));
        Reply { status, head, body }
    };
    let entry = format!("/entries/{}", "0".repeat(64));
    let cose = "Content-Type: application/cose";
    let good = reply(200, &[cose, "Location: x"], "");
    assert_eq!(compare("GET", &entry, &good), Ok(()));
    assert_eq!(compare("GET", &entry, &reply(404, &[PROBLEM], "entry")), Ok(()));
    let allow = "Allow: GET, HEAD";
    assert_eq!(compare("PUT", &entry, &reply(405, &[PROBLEM, allow], "method")), Ok(()));

    for (method, path, reply) in [
        // A status, a word, a header more and one less, and another media type.
        ("GET", entry.as_str(), reply(410, &[PROBLEM], "entry")),
        ("GET", &entry, reply(404, &[PROBLEM], "gone")),
        ("GET", &entry, reply(404, &[PROBLEM, "Retry-After: 1"], "entry")),
        ("GET", &entry, reply(200, &[cose], "")),
        ("GET", &entry, reply(200, &["Content-Type: text/plain", "Location: x"], "")),
        // A method and an address that the contract does not have.
        ("PUT", &entry, reply(200, &[cose, "Location: x"], "")),
        ("GET", "/entry", reply(200, &[cose], "")),
    ] {
        assert!(compare(method, path, &reply).is_err(), "{method} {path} {reply:?}");
    }
}
