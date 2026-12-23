// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The commands of RECIPES.md, as they are written there.
//!
//! Small scripts stand in for the other programs. With the real ones, and an
//! image in a registry under the tag 1.0:
//!
//! ```sh
//! SCITT_RECIPE_TOOLS=/a/directory SCITT_RECIPE_IMAGE=127.0.0.1:5000/app \
//!   cargo test -p scitt-client --test recipes
//! ```
#![cfg(feature = "cli")]

mod common;

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{Log, Place, Server, answer, words};
use scitt::key::KeyType;
use serde_json::Value;

/// Each stops at an option that is not in the recipe, and writes what the
/// recipe needs. They know nothing of formats.
const STAND_INS: [(&str, &str); 4] = [
    (
        "crane",
        r#"manifest() { printf '{"schemaVersion":2}'; }
case "$1 $2" in
  "digest registry.example/app:1.0") echo "sha256:$(manifest | sha256sum | cut -d ' ' -f 1)" ;;
  "manifest registry.example/app@sha256:"*) manifest ;;
  *) exit 64 ;;
esac"#,
    ),
    (
        "syft",
        r#"case "$*" in
  "scan registry:registry.example/app@sha256:"*" -o cyclonedx-json=sbom.cdx.json") ;;
  *) exit 64 ;;
esac
echo '{"bomFormat":"CycloneDX"}' > sbom.cdx.json"#,
    ),
    (
        "vexctl",
        r#"[ "$1" = create ] || exit 64
for last; do :; done
[ "$last" = vex.json ] || exit 64
echo '{"@context":"https://openvex.dev/ns/v0.2.0"}' > "$last""#,
    ),
    (
        "cosign",
        r#"case "$1" in
  generate-key-pair) echo key > cosign.key; echo key > cosign.pub ;;
  signing-config) echo '{}' ;;
  sign-blob) sha256sum release.tar.gz > release.sigstore.json ;;
  verify-blob) sha256sum --check --status release.sigstore.json ;;
  *) exit 64 ;;
esac"#,
    ),
];

fn blocks() -> Vec<&'static str> {
    let text = include_str!("../RECIPES.md");
    let blocks = text.split("```sh\n").skip(1);
    blocks.map(|rest| rest.split("```").next().expect("an end")).collect()
}

/// The directory with the other programs, and the image.
fn tools(place: &Place) -> (PathBuf, String) {
    if let Some(real) = env::var_os("SCITT_RECIPE_TOOLS") {
        return (real.into(), env::var("SCITT_RECIPE_IMAGE").expect("SCITT_RECIPE_IMAGE"));
    }
    let directory = place.path("tools");
    fs::create_dir(&directory).expect("a directory");
    for (name, script) in STAND_INS {
        let path = directory.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{script}\n")).expect("a file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("a mode");
    }
    (directory, "registry.example/app".to_owned())
}

/// Runs all lines in one shell. Returns the answers of scitt-client, which are
/// the lines on standard output that start like one.
fn run(place: &Place, script: &str) -> (bool, Vec<Value>, String) {
    let program = Path::new(env!("CARGO_BIN_EXE_scitt-client"));
    let (tools, image) = tools(place);
    let own = program.parent().expect("a directory");
    let path = env::var("PATH").expect("a path");
    let output = Command::new("sh")
        .args(["-euc", &script.replace("registry.example/app", &image)])
        .current_dir(place.path(""))
        .env("PATH", format!("{}:{}:{path}", own.display(), tools.display()))
        .env("COSIGN_PASSWORD", "a password")
        .env("SSL_CERT_FILE", place.path("roots.pem"))
        .output()
        .expect("a shell");
    let printed = String::from_utf8(output.stdout).expect("a text");
    let answers = printed
        .split_inclusive("\n}\n")
        .filter_map(|text| serde_json::from_str(&text[text.find('{')?..]).ok())
        .collect();
    (output.status.success(), answers, String::from_utf8_lossy(&output.stderr).into_owned())
}

fn service(place: &Place) -> Server {
    let log = Log::new(KeyType::MlDsa65);
    let set = log.key_set();
    place.serve(move |request, _| match request.path.as_str() {
        "/keys" => answer("404 Not Found", &[], b""),
        "/.well-known/scitt-keys" => answer("200 OK", &["Content-Type: application/cbor"], &set),
        _ => log.created(&request.body),
    })
}

#[test]
fn every_recipe_works() {
    let place = Place::new();
    let server = service(&place);
    place.write("release.tar.gz", b"a release");
    let line = "SERVICE=https://log.example\n";
    let script = blocks().concat();
    assert!(script.contains(line), "the line that a reader changes");
    let script = script.replace(line, &format!("SERVICE={}\n", server.https_url()));
    let (ended, answers, errors) = run(&place, &script);
    assert!(ended, "{errors}\n{answers:?}");

    let checks: Vec<&Value> =
        answers.iter().filter(|answer| answer["command"] == "verify").collect();
    let proven: Vec<Vec<String>> = checks.iter().map(|json| words(json, "proven")).collect();
    let file = ["issuer-signature", "file", "registered"];
    let digest = ["issuer-signature", "digest", "registered"];
    assert_eq!(proven, [digest, file, file, file, file, file], "{answers:?}");
    // The digest of the last recipe, and that of the file.
    let last = answers.last().expect("the last command");
    let content = scitt::statement::HashAlgorithm::Sha256.digest(b"a release");
    assert_eq!(last["digest"]["hex"], common::hex(&content));
}

/// What the text says about an image that is not the registered one.
#[test]
fn the_check_of_an_image_fails_for_another_one() {
    let place = Place::new();
    let server = service(&place);
    let blocks = blocks();
    let service = format!("SERVICE={}\n", server.https_url());
    let first = blocks[0].replace("SERVICE=https://log.example\n", &service);
    let other = "DIGEST=sha256:$(echo other | sha256sum | cut -d ' ' -f 1)\n";
    let (ended, answers, errors) = run(&place, &[&first, blocks[1], other, blocks[2]].concat());
    assert!(!ended, "{errors}");
    let last = answers.last().expect("the last command");
    assert_eq!((&last["command"], &last["error"]), (&"verify".into(), &"digest".into()), "{last}");
}
