// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! An operator key behind another program: docs/spec.md, sections 11.4 and 20.2.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;

use common::{Log, program};
use scitt::key::KeyType;
use scitt::signer::Signer;
use scitt::signer::SigningKey;
use scitt_server::{Change, WitnessAccess, sign_change, verify};

/// Makes a program that hands its input to this process and writes what `key`
/// signs, and the file with the public key. The program works once.
fn device(directory: &Path, key: SigningKey) -> (PathBuf, PathBuf) {
    std::fs::create_dir(directory).expect("a directory");
    let path = |name| directory.join(name);
    let pipes = [path("message"), path("signature")];
    assert!(Command::new("mkfifo").args(&pipes).status().expect("mkfifo").success());
    let lines = "#!/bin/sh\ncd \"${0%/*}\"\ncat > message\ncat signature\n";
    std::fs::write(path("signer"), lines).expect("a program");
    let mode = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(path("signer"), mode).expect("a mode");
    std::fs::write(path("public.pem"), key.public_key().to_pem()).expect("a file");
    thread::spawn(move || {
        let message = std::fs::read(&pipes[0]).expect("a message");
        let signature = key.sign(&message).expect("a signature");
        std::fs::write(&pipes[1], signature).expect("a signature");
    });
    (path("signer"), path("public.pem"))
}

fn copy(key: &SigningKey) -> SigningKey {
    SigningKey::from_pkcs8_pem(key.to_pkcs8_pem().expect("a text").as_str()).expect("a key")
}

fn run(command: &mut Command) -> Output {
    let output = command.output().expect("the program");
    assert!(output.status.success(), "{output:?}");
    output
}

/// SRV-291: the log ends up with an operator key that was never in a file here,
/// and with no other. Both statements are longer than a pipe or a KMS takes at
/// once.
#[test]
fn a_device_takes_over_as_the_only_operator() {
    let key = SigningKey::generate(KeyType::MlDsa87).expect("a key");
    let log = Log::with(|setup| setup.operator(key.public_key().clone()));
    let mut count = 0;
    let mut change = |what: &str, edit: &dyn Fn(&mut serde_json::Value)| {
        count += 1;
        let next = run(program().args([what, "next", "--data"]).arg(log.path())).stdout;
        let mut json: serde_json::Value = serde_json::from_slice(&next).expect("JSON");
        edit(&mut json);
        let (file, out) = (log.beside(what), log.beside(&format!("{what}.cose")));
        std::fs::write(&file, json.to_string()).expect("a file");
        let (signer, public) = device(&log.beside(&format!("device-{count}")), copy(&key));
        let mut sign = program();
        sign.args([what, "sign", "--signer-command"]).arg(signer);
        run(sign.arg("--public-key").arg(public).arg("--out").arg(&out).arg(file));
        run(program().args([what, "apply", "--data"]).arg(log.path()).arg(out));
    };
    change("policy", &|json| {
        let keys = json["operator_keys"].as_array_mut().expect("the operators");
        assert_eq!(keys.len(), 2, "that of the file and that of the device");
        keys.remove(0);
        // More than the 65,536 bytes of a pipe.
        let row = json["issuers"][0].clone();
        let rows = json["issuers"].as_array_mut().expect("the issuers");
        for number in 0..40 {
            let mut row = row.clone();
            row["iss"] = format!("https://issuer-{number}.example").into();
            rows.push(row);
        }
    });
    change("keys", &|_| {});
    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4);

    // The key in the file has no say any more.
    let next = run(program().args(["keys", "next", "--data"]).arg(log.path())).stdout;
    std::fs::write(log.beside("last"), next).expect("a file");
    let mut sign = program();
    sign.args(["keys", "sign", "--key"]).arg(log.path().join("operator-key.pem"));
    run(sign.arg("--out").arg(log.beside("last.cose")).arg(log.beside("last")));
    let mut apply = program();
    apply.args(["keys", "apply", "--data"]).arg(log.path()).arg(log.beside("last.cose"));
    let output = apply.output().expect("the program");
    let error = String::from_utf8(output.stderr).expect("a text");
    assert!(!output.status.success() && error.contains("no operator key"), "{error}");
}

/// CLI-141, SRV-291: nothing is written for a key that the program does not have,
/// or for one that no operator can have.
#[test]
fn a_change_with_a_wrong_signature_is_not_written() {
    let log = Log::with(|setup| setup);
    let next = run(program().args(["policy", "next", "--data"]).arg(log.path())).stdout;
    std::fs::write(log.beside("policy"), next).expect("a file");
    for (name, key_type, error) in [
        ("another", KeyType::MlDsa65, "the signature does not verify"),
        ("classical", KeyType::P256, "ML-DSA-65 or ML-DSA-87"),
    ] {
        let generate = || SigningKey::generate(key_type).expect("a key");
        let (signer, public) = device(&log.beside(name), generate());
        std::fs::write(&public, generate().public_key().to_pem()).expect("a file");
        let mut sign = program();
        sign.args(["policy", "sign", "--signer-command"]).arg(signer);
        sign.arg("--public-key").arg(public).arg("--out").arg(log.beside("signed"));
        let output = sign.arg(log.beside("policy")).output().expect("the program");
        let text = String::from_utf8(output.stderr).expect("a text");
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.contains(error), "{text}");
        assert!(!log.beside("signed").exists(), "{name}");
    }
}

/// A program that chooses at run time where the key is has a trait object.
#[test]
fn a_change_is_signed_by_any_signer() {
    let log = Log::with(|setup| setup);
    let json = run(program().args(["keys", "next", "--data"]).arg(log.path())).stdout;
    let file = log.path().join("operator-key.pem");
    let key: Box<dyn Signer<Error = scitt::Error>> =
        Box::new(scitt_server::read_private_key(&file).expect("the operator key"));
    let signed = sign_change(Change::Keys, &json, &*key).expect("a signature");
    scitt_server::apply(
        log.path(),
        None,
        &WitnessAccess::default(),
        Change::Keys,
        signed.statement(),
    )
    .expect("in the log");
}
