// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Signatures from another program: docs/spec.md, section 20.2.
#![cfg(feature = "cli")]

mod common;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use common::{Ended, Place, command};
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt::statement::Statement;

type Answer = Box<dyn FnOnce(&[u8]) -> Vec<u8> + Send>;

const SIGN: [&str; 7] = ["--issuer", "i", "--subject", "s", "--out", "statement", "file"];

/// A place with a file, and the public key of `key`.
fn place(key: &SigningKey) -> Place {
    let place = Place::new();
    place.write("file", b"content");
    place.write("public.pem", key.public_key().to_pem().as_bytes());
    place
}

fn program(place: &Place, name: &str, lines: &str) {
    place.write(name, format!("#!/bin/sh\n{lines}\n").as_bytes());
    let mode = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(place.path(name), mode).expect("a mode");
}

/// Makes the program `./signer`, which hands its input to this process and
/// writes what `sign` makes of it. Returns the input, once there was one.
fn device(
    place: &Place,
    sign: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
) -> JoinHandle<Vec<u8>> {
    let pipes = [place.path("message"), place.path("signature")];
    assert!(Command::new("mkfifo").args(&pipes).status().expect("mkfifo").success());
    program(place, "signer", "cat > message\ncat signature");
    thread::spawn(move || {
        let message = std::fs::read(&pipes[0]).expect("a message");
        std::fs::write(&pipes[1], sign(&message)).expect("a signature");
        message
    })
}

fn sign(place: &Place, signer: &str, more: &[&str]) -> Ended {
    let key = ["sign", "--signer-command", signer, "--public-key", "public.pem"];
    place.run(&[&key[..], more, &SIGN[..]].concat())
}

/// The DER form of r and s.
fn der(raw: &[u8]) -> Vec<u8> {
    let number = |bytes: &[u8]| {
        let start = bytes.iter().position(|byte| *byte != 0).expect("not 0");
        let zero: &[u8] = if bytes[start] >= 0x80 { &[0] } else { &[] };
        let bytes = [zero, &bytes[start..]].concat();
        [&[2, u8::try_from(bytes.len()).expect("short")], &bytes[..]].concat()
    };
    let (r, s) = raw.split_at(raw.len() / 2);
    let both = [number(r), number(s)].concat();
    [&[0x30, u8::try_from(both.len()).expect("short")], &both[..]].concat()
}

/// CLI-140, CLI-143: the program gets the bytes that RFC 9052 names, and an
/// ECDSA signature can have both forms.
#[test]
fn a_program_signs_a_statement() {
    for (key_type, as_der) in [
        (KeyType::MlDsa65, false),
        (KeyType::MlDsa87, false),
        (KeyType::Ed25519, false),
        (KeyType::P256, false),
        (KeyType::P256, true),
        (KeyType::P384, true),
    ] {
        let key = SigningKey::generate(key_type).expect("a key");
        let public = key.public_key().clone();
        let place = place(&key);
        let device = device(&place, move |message| {
            let signature = key.sign(message).expect("a signature");
            if as_der { der(&signature) } else { signature }
        });
        let ended = sign(&place, "./signer", &[]);
        assert_eq!(ended.status, 0, "{key_type:?}: {ended:?}");
        let bytes = place.read("statement");
        let statement = Statement::read(&bytes).expect("a statement");
        assert!(statement.verify(&public).is_ok(), "{key_type:?}");

        // ["Signature1", protected, h'', payload], put together from the file:
        // the tag and the array, the protected header, no other header.
        let message = device.join().expect("a message");
        let start = b"\x84\x6aSignature1";
        let protected = &message[start.len()..message.len() - 1 - 34];
        assert!(message.starts_with(start), "{key_type:?}");
        assert!(bytes[2..].starts_with(protected), "{key_type:?}: the protected header");
        let payload = &message[message.len() - 34..];
        assert!(bytes[2 + protected.len()..].starts_with(&[&[0xa0], payload].concat()));
    }
}

/// CLI-141: whatever comes back wrong, there is no statement.
#[test]
fn a_wrong_signature_makes_no_statement() {
    let other = || SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let by_another = other();
    let base64 = |_: &[u8]| "bm8gc2lnbmF0dXJl\n".repeat(200).into_bytes();
    let another = move |message: &[u8]| by_another.sign(message).expect("a signature");
    let cases: [(Answer, i32, &str, &str); 4] = [
        (Box::new(another), 4, "signature", "--public-key"),
        (Box::new(base64), 1, "signer-command", "gave 3400 bytes"),
        (Box::new(|_: &[u8]| Vec::new()), 1, "signer-command", "gave 0 bytes"),
        (Box::new(|_: &[u8]| vec![0; 20_000]), 1, "signer-command", "more than any signature"),
    ];
    for (answer, status, error, message) in cases {
        let place = place(&other());
        let device = device(&place, answer);
        let ended = sign(&place, "./signer", &[]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (status, Some(error)));
        assert!(ended.stderr.contains(message), "{ended:?}");
        assert!(!place.has("statement"), "{message}");
        // A pipe that breaks because nobody wants so much is no fault here.
        let _ = device.join();
    }
}

/// CLI-142, CLI-145: a program that fails is told as such, with its own words.
#[test]
fn a_program_that_fails_is_named() {
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let place = place(&key);
    program(&place, "fails", "echo the card is not there >&2\nexit 7");
    // An answer does not make up for the status.
    program(&place, "half", "cat > /dev/null\nhead -c 3309 /dev/zero\nexit 9");
    program(&place, "killed", "kill -9 $$");
    for (name, text) in [
        ("./fails", "exit status: 7"),
        ("./half", "exit status: 9"),
        ("./killed", "signal: 9"),
        ("./nothing", "could not be started"),
        ("./file", "could not be started"),
    ] {
        let ended = sign(&place, name, &[]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (1, Some("signer-command")));
        assert!(ended.stderr.contains(&format!("the signer command {name} ")), "{ended:?}");
        assert!(ended.stderr.contains(text), "{ended:?}");
        assert_eq!(ended.stderr.contains("the card is not there"), name == "./fails");
        assert!(!place.has("statement"), "{name}");
    }
}

/// Whether the process whose number is in the file `name` is gone, within a few
/// seconds. One that nobody has waited for yet has ended, too.
fn is_gone(place: &Place, name: &str) -> bool {
    let number = String::from_utf8(place.read(name)).expect("a text");
    let number = number.trim();
    assert!(!number.is_empty(), "{name}: the program ran");
    let runs = || {
        let output = Command::new("sh").args(["-c", "kill -0 \"$0\"", number]).output();
        let stat = std::fs::read_to_string(format!("/proc/{number}/stat")).unwrap_or_default();
        output.expect("sh").status.success() && !stat.contains(") Z ")
    };
    let start = Instant::now();
    while runs() {
        if start.elapsed() > Duration::from_secs(5) {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}

/// CLI-142: the program is ended, also if it has closed its output. Without a
/// terminal that is so for everything it started, and nothing holds standard
/// error open: `output` returns when the last one has closed it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "it needs setsid and /proc")]
fn a_program_that_hangs_is_ended() {
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let place = place(&key);
    program(&place, "hangs", "echo $$ > pid\nexec sleep 40");
    program(&place, "closes", "echo $$ > pid\nexec >&-\nexec sleep 40");
    program(&place, "waits", "sleep 40 &\necho $! > pid\nwait");
    program(&place, "leaves", "sleep 40 &\necho $! > pid\nexit 0");
    for name in ["./hangs", "./closes", "./waits", "./leaves"] {
        let start = Instant::now();
        // A session of its own has no terminal, wherever the test runs.
        let mut command = Command::new("setsid");
        command.arg("--wait").arg(env!("CARGO_BIN_EXE_scitt-client"));
        command.args(["sign", "--signer-command", name, "--public-key", "public.pem"]);
        command.args(["--signer-timeout", "1"]).args(SIGN).current_dir(place.path(""));
        let output = command.output().expect("setsid");
        assert!(start.elapsed() < Duration::from_secs(20), "{name}");
        assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
        let errors = String::from_utf8(output.stderr).expect("a text");
        assert!(errors.contains("did not end within 1 s"), "{name}: {errors}");
        assert!(is_gone(&place, "pid"), "{name}");
        assert!(!place.has("statement"), "{name}");
    }
}

/// CLI-142, CLI-145: at a terminal the program can ask for a PIN, and is ended
/// all the same.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "it needs script of util-linux and /proc")]
fn a_program_can_use_the_terminal() {
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let place = place(&key);
    program(&place, "asks", "read -r pin < /dev/tty\necho \"$pin\" > pin\nexit 7");
    program(&place, "hangs", "echo $$ > pid\nexec sleep 40");
    for (name, text) in [("./asks", "exit status: 7"), ("./hangs", "did not end within 5 s")] {
        let line = format!(
            "{} sign --signer-command {name} --public-key public.pem --signer-timeout 5 {}",
            env!("CARGO_BIN_EXE_scitt-client"),
            SIGN.join(" ")
        );
        let mut command = Command::new("script");
        command.args(["--quiet", "--return", "--command", &line, "/dev/null"]);
        command.current_dir(place.path("")).stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut terminal = command.spawn().expect("script");
        let mut keyboard = terminal.stdin.take().expect("the keyboard");
        keyboard.write_all(b"1234\n").expect("the PIN");
        let output = terminal.wait_with_output().expect("script");
        let shown = String::from_utf8(output.stdout).expect("a text");
        assert_eq!(output.status.code(), Some(1), "{name}: {shown}");
        assert!(shown.contains(text), "{name}: {shown}");
        drop(keyboard);
    }
    assert_eq!(place.read("pin"), b"1234\n");
    assert!(is_gone(&place, "pid"));
}

/// CLI-140: the name of the program is a name, and no line for a shell.
#[test]
fn there_is_no_shell() {
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let place = place(&key);
    program(&place, "a; touch made", "echo it ran >&2\nexit 1");
    let ended = sign(&place, "./a; touch made", &[]);
    assert!(ended.stderr.contains("it ran"), "{ended:?}");
    for line in ["touch made", "true; touch made", "$(touch made)"] {
        assert!(sign(&place, line, &[]).stderr.contains("could not be started"), "{line}");
    }
    assert!(!place.has("made"));
}

/// CLI-144: one key, and the public one with a program.
#[test]
fn the_options_go_together() {
    let place = place(&SigningKey::generate(KeyType::MlDsa65).expect("a key"));
    for options in [
        &[][..],
        &["--signer-command", "./signer"],
        &["--public-key", "public.pem"],
        &["--key", "key", "--public-key", "public.pem"],
        &["--key", "key", "--signer-timeout", "5"],
        &["--key", "key", "--signer-command", "./signer", "--public-key", "public.pem"],
        &["--signer-command", "./signer", "--public-key", "public.pem", "--signer-timeout", "0"],
    ] {
        let output = place.output(&[&["sign"], options, &SIGN[..]].concat());
        assert_eq!(output.status.code(), Some(2), "{options:?}");
    }
}

fn openssl(place: &Place, arguments: &[&str]) -> bool {
    let mut command = Command::new("openssl");
    let output = command.args(arguments).current_dir(place.path("")).output();
    output.expect("openssl").status.success()
}

/// Runs a program of docs/signers with the key `key.pem` and its public key.
fn example(place: &Place, name: &str, path: &Path) -> Ended {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/signers").join(name);
    let path = format!("{}:{}", path.display(), std::env::var("PATH").expect("a path"));
    let mut command = command(&place.path(""));
    command.args(["sign", "--public-key", "public.pem", "--signer-command"]).arg(script);
    command.env("SIGNER_KEY", "key.pem").env("PATH", path);
    command.env("AWS_KMS_KEY", "the-key").env("AWS_KMS_PUBLIC_KEY", "public.pem");
    let output = command.args(SIGN).output().expect("the command");
    Ended {
        status: output.status.code().expect("a status"),
        json: serde_json::from_slice(&output.stdout).expect("JSON"),
        stderr: String::from_utf8(output.stderr).expect("a text"),
    }
}

/// The examples of docs/signers, as they are there. ML-DSA needs OpenSSL 3.5,
/// which is there when the crate is built on it.
#[test]
fn the_examples_sign() {
    let mut found = 0;
    for options in [
        &["ED25519"][..],
        &["EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        &["ML-DSA-65"],
        &["ML-DSA-87"],
    ] {
        let place = Place::new();
        place.write("file", b"content");
        let make = [&["genpkey", "-out", "key.pem", "-algorithm"], options].concat();
        if !openssl(&place, &make) {
            assert!(options[0].starts_with("ML-DSA") && !cfg!(feature = "openssl"), "{options:?}");
            continue;
        }
        found += 1;
        let public = ["pkey", "-in", "key.pem", "-pubout", "-out", "public.pem"];
        assert!(openssl(&place, &public), "the public key");
        let ended = example(&place, "openssl.sh", &place.path(""));
        assert_eq!(ended.status, 0, "{options:?}: {ended:?}");

        if options[0].starts_with("ML-DSA") {
            // In place of AWS KMS a program that signs the message
            // representative, and is particular about its options.
            std::fs::remove_file(place.path("statement")).expect("a statement");
            let expected = "kms sign --key-id the-key --message fileb:///dev/stdin --message-type \
                            EXTERNAL_MU --signing-algorithm ML_DSA_SHAKE_256 --query Signature \
                            --output text";
            let lines = format!(
                "test \"$*\" = '{expected}' || exit 1\ncat > mu\n\
                 openssl pkeyutl -sign -inkey key.pem -in mu -pkeyopt mu:1 | base64 -w 0"
            );
            program(&place, "aws", &lines);
            let ended = example(&place, "aws-kms.sh", &place.path(""));
            assert_eq!(ended.status, 0, "{options:?}: {ended:?}");
        }
    }
    assert!(found >= 2, "openssl made keys");
}
