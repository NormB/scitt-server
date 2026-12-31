// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The example in the README, as it is written there.
#![cfg(feature = "cli")]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{Log, Place, Server, active, answer, keys_json, signed, withdrawn, words};
use scitt::key::KeyType;
use serde_json::Value;

/// The code blocks in this language, in their order.
fn blocks(language: &str) -> Vec<&'static str> {
    let readme = include_str!("../README.md");
    let start = format!("```{language}\n");
    let blocks = readme.split(start.as_str()).skip(1);
    blocks.map(|rest| rest.split("```").next().expect("an end")).collect()
}

/// The one block of commands that begins with this.
fn commands(start: &str) -> &'static str {
    let mut found = blocks("sh").into_iter().filter(|block| block.starts_with(start));
    let block = found.next().expect("a block that begins so");
    assert_eq!(found.next(), None, "one block alone begins so");
    block
}

/// Runs lines of a shell, up to the first command that fails. Returns its
/// status and what the commands printed.
fn run(place: &Place, server: &Server, script: &str) -> (Option<i32>, Vec<Value>) {
    let program = Path::new(env!("CARGO_BIN_EXE_scitt-client"));
    let directory = program.parent().expect("a directory").display();
    let path = format!("{directory}:{}", std::env::var("PATH").expect("a path"));
    let output = Command::new("sh")
        .args(["-euc", script])
        .current_dir(place.path(""))
        .env("PATH", path)
        .env("SERVICE", server.https_url())
        .env("SSL_CERT_FILE", place.path("roots.pem"))
        .output()
        .expect("a shell");
    let printed = serde_json::Deserializer::from_slice(&output.stdout).into_iter::<Value>();
    (output.status.code(), printed.collect::<Result<_, _>>().expect("JSON"))
}

/// CLI-151, CLI-153: one file with the receipts of two services.
#[test]
fn the_commands_for_several_receipts_work() {
    let place = Place::with_statement();
    for (from, to) in [
        ("statement", "release.statement"),
        ("key.pub", "issuer.pem.pub"),
        ("file", "release.tar.gz"),
    ] {
        place.write(to, &place.read(from));
    }
    let server = Server::start(|_, _| answer("404 Not Found", &[], b""));
    for name in ["first", "second"] {
        let log = Log::new(KeyType::MlDsa65);
        let receipt = log.receipt_as(&format!("https://{name}.example"), &place.read("statement"));
        place.write(&format!("{name}.receipt"), &receipt);
        place.write(&format!("{name}.pem"), log.0.public_key().to_pem().as_bytes());
    }
    let (status, printed) = run(&place, &server, commands("scitt-client attach"));
    assert_eq!(status, Some(0), "{printed:?}");
    let receipts = printed[1]["receipts"].as_array().expect("a list");
    let results: Vec<_> = receipts.iter().map(|receipt| receipt["result"].as_str()).collect();
    assert_eq!(results, [Some("registered"); 2]);
}

/// CLI-170 to CLI-175.
#[test]
fn the_commands_for_many_files_work() {
    let place = Place::with_statement();
    place.write("issuer.pem", &place.read("key"));
    place.write("issuer.pem.pub", &place.read("key.pub"));
    let private = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(place.path("issuer.pem"), private).expect("a mode");
    for name in ["call-1.vcon", "call-2.vcon", "call-3.vcon"] {
        place.write(name, name.as_bytes());
    }
    let log = Log::new(KeyType::MlDsa65);
    place.write("service.pem", log.0.public_key().to_pem().as_bytes());
    let server = place.serve(move |request, _| log.created(&request.body));
    let (status, printed) = run(&place, &server, commands("scitt-client list make"));
    assert_eq!(status, Some(0), "{printed:?}");
    assert_eq!(printed[5]["list"]["name"], "call-2.vcon");
    assert_eq!(printed[6]["removed"][0], "call-2.vcon");
}

/// CLI-108, CLI-109: the commands for later, after the key was withdrawn.
#[test]
fn the_commands_for_later_say_that_a_key_was_withdrawn() {
    let [operator, old, new] = [(); 3].map(|()| Log::new(KeyType::MlDsa65));
    let first = signed(&keys_json(1, None, &[(&old, active())]), &operator);
    let keys = [(&new, active()), (&old, withdrawn(1_700_000_000, "stolen"))];
    let second = signed(&keys_json(2, Some(&first), &keys), &operator);
    let sets = [Log::key_set_of(&[&old]), Log::key_set_of(&[&new, &old])];
    let place = Place::new();
    place.write("release.tar.gz", b"a release");
    place.write("operator.pem", operator.0.public_key().to_pem().as_bytes());
    let later = Arc::new(AtomicBool::new(false));
    let is_later = Arc::clone(&later);
    let server = place.serve(move |request, _| {
        let now = usize::from(is_later.load(Ordering::SeqCst));
        match request.path.as_str() {
            "/keys" => {
                answer("200 OK", &["Content-Type: application/cose"], [&first, &second][now])
            }
            "/.well-known/scitt-keys" => answer("200 OK", &[], &sets[now]),
            _ => old.created(&request.body),
        }
    });
    let example = commands("SERVICE=").replace("SERVICE=https://log.example\n", "");
    let (status, printed) = run(&place, &server, &example);
    assert_eq!(status, Some(0), "{printed:?}");
    later.store(true, Ordering::SeqCst);

    let (status, printed) = run(&place, &server, commands("scitt-client fetch-keys"));
    let ran: Vec<&str> = printed.iter().filter_map(|json| json["command"].as_str()).collect();
    assert_eq!(ran, ["fetch-keys", "verify"]);
    let last = &printed[1];
    assert_eq!((status, last["error"].as_str()), (Some(13), Some("withdrawn-key")), "{last}");
    assert_eq!(last["receipts"][0]["service"]["key_state"]["in_doubt_since"], 1_700_000_000);
    assert_eq!(last["keys_statements"][0]["operator_signature"], "verified");
    let message = last["message"].as_str().expect("a message");
    for text in ["in doubt since 1700000000", "A fresh receipt settles it"] {
        assert!(message.contains(text), "{message}");
    }
}

#[test]
fn the_example_works_and_its_output_is_the_one_shown() {
    let log = Log::new(KeyType::MlDsa65);
    let set = log.key_set();
    let place = Place::new();
    let server = place.serve(move |request, _| match request.path.as_str() {
        "/keys" => answer("404 Not Found", &[], b""),
        "/.well-known/scitt-keys" => answer("200 OK", &["Content-Type: application/cbor"], &set),
        _ => log.created(&request.body),
    });
    place.write("release.tar.gz", b"a release");

    let example = commands("SERVICE=");
    let service = "SERVICE=https://log.example\n";
    assert!(example.contains(service), "the one line that a reader changes");
    let script = example.replace(service, &format!("SERVICE={}\n", server.https_url()));
    let (status, printed) = run(&place, &server, &script);
    assert_eq!(status, Some(0), "{printed:?}");
    let ran: Vec<&str> = printed.iter().filter_map(|json| json["command"].as_str()).collect();
    assert_eq!(ran, ["keygen", "fetch-keys", "sign", "register", "verify"]);
    let shown: Value = serde_json::from_str(blocks("json")[0]).expect("JSON");
    let last = printed.last().expect("the last command");
    for list in ["proven", "not_proven"] {
        assert_eq!(serde_json::json!(words(last, list)), shown[list]);
    }
}
