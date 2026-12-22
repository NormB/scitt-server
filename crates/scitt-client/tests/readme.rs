// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The example in the README, as it is written there.
#![cfg(feature = "cli")]

mod common;

use std::path::Path;
use std::process::Command;

use common::{Log, Place, Server, answer, words};
use scitt::key::KeyType;
use serde_json::Value;

/// The code blocks in this language, in their order.
fn blocks(language: &str) -> Vec<&'static str> {
    let readme = include_str!("../README.md");
    let start = format!("```{language}\n");
    let blocks = readme.split(start.as_str()).skip(1);
    blocks.map(|rest| rest.split("```").next().expect("an end")).collect()
}

#[test]
fn the_example_works_and_its_output_is_the_one_shown() {
    let log = Log::new(KeyType::MlDsa65);
    let set = log.key_set();
    let server = Server::start(move |request, _| match request.method.as_str() {
        "GET" => answer("200 OK", &["Content-Type: application/cbor"], &set),
        _ => log.created(&request.body),
    });
    let place = Place::new();
    place.write("release.tar.gz", b"a release");

    let example = blocks("sh")[1];
    let service = "SERVICE=https://log.example\n";
    assert!(example.contains(service), "the one line that a reader changes");
    let script = example.replace(service, &format!("SERVICE={}\n", server.url()));
    let program = Path::new(env!("CARGO_BIN_EXE_scitt-client"));
    let directory = program.parent().expect("a directory").display();
    let path = format!("{directory}:{}", std::env::var("PATH").expect("a path"));
    let output = Command::new("sh")
        .args(["-euc", &script])
        .current_dir(place.path(""))
        .env("PATH", path)
        .output()
        .expect("a shell");
    assert!(output.status.success(), "{output:?}");

    let printed = serde_json::Deserializer::from_slice(&output.stdout).into_iter::<Value>();
    let printed: Vec<Value> = printed.collect::<Result<_, _>>().expect("JSON");
    let commands: Vec<&str> = printed.iter().filter_map(|json| json["command"].as_str()).collect();
    assert_eq!(commands, ["keygen", "fetch-keys", "sign", "register", "verify"]);
    let shown: Value = serde_json::from_str(blocks("json")[0]).expect("JSON");
    let last = printed.last().expect("the last command");
    for list in ["proven", "not_proven"] {
        assert_eq!(serde_json::json!(words(last, list)), shown[list]);
    }
}
