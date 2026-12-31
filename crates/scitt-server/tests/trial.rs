// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `try` (SRV-909, SRV-910). The page `server.md` runs what it prints.

mod common;

use std::io::{BufRead as _, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Output, Stdio};

use common::{Directory, Log, program};
use scitt::key::Algorithm;
use scitt_server::{Service, TRIAL_NAME};

/// The command, until it has said all.
struct Trial {
    child: Child,
    said: String,
}

impl Trial {
    fn start(directory: &Path, port: u16) -> Self {
        let mut command = program();
        command.arg("try").arg(directory).args(["--port", &port.to_string()]);
        let mut child = command.stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let output = child.as_mut().expect("a process").stdout.take().expect("the output");
        let mut said = String::new();
        for line in BufReader::new(output).lines() {
            said += &(line.expect("a text") + "\n");
            if said.ends_with("starts it again.\n") {
                return Self { child: child.expect("a process"), said };
            }
        }
        panic!("it ended: {said}");
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    listener.local_addr().expect("an address").port()
}

fn refused(directory: &Path, port: u16) -> String {
    let mut command = program();
    command.arg("try").arg(directory).args(["--port", &port.to_string()]);
    let Output { status, stderr, .. } = command.output().expect("the command runs");
    assert_eq!(status.code(), Some(1));
    String::from_utf8(stderr).expect("a text")
}

#[test]
fn one_command_makes_a_log_and_starts_it_again() {
    let place = Directory::new();
    let directory = place.path().join("it's a try");
    let port = free_port();
    let first = Trial::start(&directory, port);
    let mode = directory.metadata().expect("the directory").permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(first.said.contains(&format!("listening on 127.0.0.1:{port}, https\n")));
    assert!(first.said.contains("worth nothing to others"), "{}", first.said);
    assert!(first.said.contains(r"/it'\''s a try'/issuer.pem "), "{}", first.said);
    assert!(first.said.contains(&format!("--url https://localhost:{port} ")), "{}", first.said);
    for file in ["issuer.pem", "issuer.pem.pub", "tls/ca.pem", "log/receipt-public-key.pem"] {
        assert!(directory.join(file).is_file(), "{file}");
        assert!(first.said.contains(file), "{file}: {}", first.said);
    }
    drop(first);
    let key = Service::open(&directory.join("log")).expect("a log").receipt_key().thumbprint();

    // The port is that of the log, whatever is said now.
    let again = Trial::start(&directory, free_port());
    assert!(again.said.contains(&format!("listening on 127.0.0.1:{port}, https\n")));
    drop(again);
    let log = Service::open(&directory.join("log")).expect("a log");
    assert_eq!(log.receipt_key().thumbprint(), key, "the same log");
}

#[test]
fn a_directory_with_something_and_a_port_that_is_taken_are_left_alone() {
    let place = Directory::new();
    let other = place.path().join("other");
    std::fs::create_dir(&other).expect("a directory");
    std::fs::write(other.join("mine"), "mine").expect("a file");
    assert!(refused(&other, free_port()).contains("other"));
    assert_eq!(other.read_dir().expect("a directory").count(), 1);
    // The log of somebody is under the name that it would have.
    let real = Log::new(Algorithm::MlDsa65);
    std::os::unix::fs::symlink(real.path(), other.join("log")).expect("a link");
    assert!(refused(&other, free_port()).contains("not one to try"));

    let taken = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = taken.local_addr().expect("an address").port();
    let new = place.path().join("new");
    assert!(refused(&new, port).contains("This one is free: --port "));
    assert!(!new.exists(), "nothing is made for an address that cannot be used");
}

/// SRV-910.
#[test]
fn a_log_to_try_is_taken_for_no_other() {
    let place = Directory::new();
    let directory = place.path().join("try");
    std::fs::create_dir(&directory).expect("an empty directory");
    drop(Trial::start(&directory, free_port()));
    let log = directory.join("log");
    let name = Service::open(&log).expect("a log").name().to_owned();
    let id = name.strip_prefix(TRIAL_NAME).expect("the name of a log to try");
    assert!(id.len() == 36 && id.as_bytes()[14] == b'4', "a random UUID: {id}");

    let run = |arguments: &[&str]| {
        let output = program().args(arguments).current_dir(&directory).output();
        let Output { status, stdout, stderr } = output.expect("the command runs");
        let text = [stdout, stderr].concat();
        (status.code(), String::from_utf8(text).expect("a text"))
    };
    let tls = ["serve", "--data", "log", "--tls-cert", "tls/cert.pem", "--tls-key", "tls/key.pem"];
    for (start, more) in [
        (&tls[..], &["--listen", "0.0.0.0:0"][..]),
        (&tls, &["--listen", "127.0.0.1:0", "--trusted-proxy", "127.0.0.1"]),
        (&tls[..3], &["--listen", "127.0.0.1:0", "--plain-http"]),
        (&tls[..3], &["--listen", "127.0.0.1:0", "--insecure-plain-http-on-network"]),
    ] {
        let (status, text) = run(&[start, more].concat());
        assert_eq!(status, Some(1), "{more:?}: {text}");
        assert!(text.contains("log to try"), "{more:?}: {text}");
    }
    let (status, text) = run(&["verify", "--data", "log"]);
    assert_eq!(status, Some(0), "{text}");
    assert!(text.contains("This is a log to try"), "{text}");

    let named = ["init", "--data", "real", "--url", "https://log.example", "--name"];
    let issuer = ["--issuer", "https://issuer.example", "issuer.pem.pub"];
    for name in [name.as_str(), "URN:scitt-server:Try:mine"] {
        let (status, text) = run(&[&named[..], &[name], &issuer].concat());
        assert_eq!(status, Some(2), "{name}: {text}");
        assert!(text.contains("log to try"), "{name}: {text}");
        assert!(!directory.join("real").exists(), "{name}");
    }
}
