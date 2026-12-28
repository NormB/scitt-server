// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Files that the user of the program may not use, for example after a restore by
//! somebody else.

mod common;

use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;

use common::{Log, mode, program};
use scitt::key::Algorithm;

/// What a command says that has to fail.
fn refusal(command: &mut Command) -> String {
    let ended = command.output().expect("it ends");
    assert!(!ended.status.success(), "it does not fail");
    String::from_utf8(ended.stderr).expect("a text")
}

/// SRV-313.
#[test]
fn what_may_not_be_used_is_not_called_missing() {
    let log = Log::new(Algorithm::MlDsa65);
    let tls = log.beside("tls");
    let mut command = program();
    command.args(["cert", "create", "--name", "log.example", "--dir"]).arg(&tls);
    assert!(command.output().expect("it ends").status.success(), "a certificate");
    let (certificate, key) = (tls.join("cert.pem"), tls.join("key.pem"));
    let serve = |data: &Path| {
        let mut command = program();
        command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(data);
        command.arg("--tls-cert").arg(&certificate).arg("--tls-key").arg(&key);
        refusal(&mut command)
    };
    let next = |data: &Path| refusal(program().args(["policy", "next", "--data"]).arg(data));

    // This one is missing, and is called so.
    let missing = serve(&log.beside("lgo"));
    assert!(missing.contains("lgo: there is no log here"), "{missing}");
    assert!(!missing.contains("belongs to"), "{missing}");

    mode(&key, 0);
    if File::open(&key).is_ok() {
        // Root may use every file.
        return;
    }
    mode(&key, 0o600);
    let own = format!("user {}", log.path().metadata().expect("the directory").uid());
    let (directory, database) = (log.path(), log.database());
    let told = |what: &str, text: &str, place: &Path| {
        assert!(text.contains("Permission denied"), "{what}: {text}");
        assert!(text.contains(&place.display().to_string()), "{what}: {text}");
        assert!(text.contains("with the mode 0000, and this runs as "), "{what}: {text}");
        // Whose it is, and who asks. Here that is the same user.
        assert_eq!(text.matches(&own).count(), 2, "{what}: {text}");
        assert!(!text.contains("no log here"), "{what}: {text}");
    };
    for (what, place, usual) in [
        ("the directory of the log", directory, 0o700),
        ("the database", &database, 0o600),
        ("the key for TLS", &key, 0o600),
        ("the certificate", &certificate, 0o644),
    ] {
        mode(place, 0);
        let text = serve(directory);
        mode(place, usual);
        told(what, &text, place);
    }
    for (what, place, usual) in
        [("the directory", directory, 0o700), ("the database", &database, 0o600)]
    {
        mode(place, 0);
        let text = next(directory);
        mode(place, usual);
        told(what, &text, place);
    }
}
