// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Signals that come while a service starts, and what systemd is told.

mod common;

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixDatagram;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::witness::{TestLog, TestWitness};

/// A witness in the middle of its start: it reads the file of logs, which ends when
/// `logs` is closed.
struct Starting {
    /// Its directory goes away with it.
    _witness: TestWitness,
    child: Child,
    logs: File,
}

impl Starting {
    fn new(change: impl FnOnce(&TestWitness, &mut Command)) -> Self {
        let witness = TestWitness::new();
        let pipe = witness.beside("logs");
        let made = Command::new("mkfifo").arg(&pipe).status().expect("mkfifo");
        assert!(made.success(), "a pipe");
        let mut command = witness.command();
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        change(&witness, &mut command);
        let child = command.spawn().expect("a process");
        // This waits until the program has opened the pipe, too.
        let logs = OpenOptions::new().write(true).open(pipe).expect("the pipe");
        Self { _witness: witness, child, logs }
    }

    fn signal(&self, name: &str) {
        let id = self.child.id().to_string();
        let sent = Command::new("kill").args([name, &id]).status().expect("a signal");
        assert!(sent.success(), "a signal");
    }
}

impl Drop for Starting {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_service_that_is_stopped_while_it_starts_ends_well() {
    for name in ["-TERM", "-INT"] {
        let mut starting = Starting::new(|_, _| {});
        starting.signal(name);
        assert_eq!(starting.child.wait().expect("an end").code(), Some(0), "{name}");
        let mut text = String::new();
        let errors = starting.child.stderr.as_mut().expect("the errors");
        errors.read_to_string(&mut text).expect("a text");
        assert!(text.contains("before it had started"), "{name}: {text}");
    }
}

/// A SIGHUP says that there is a new certificate. The start goes on, and systemd is
/// told of its end and not before.
#[test]
fn a_reload_does_not_end_the_start() {
    let mut socket = None;
    let mut starting = Starting::new(|witness, command| {
        let path = witness.beside("notify");
        socket = Some(UnixDatagram::bind(&path).expect("a socket"));
        command.env("NOTIFY_SOCKET", path);
    });
    let socket = socket.expect("a socket");
    starting.signal("-HUP");
    let mut text = [0; 64];
    socket.set_read_timeout(Some(Duration::from_millis(300))).expect("a limit");
    assert!(socket.recv(&mut text).is_err(), "it has not started yet");
    assert!(starting.child.try_wait().expect("a status").is_none(), "it still runs");

    let log = TestLog::new("log.example/1", 1);
    writeln!(starting.logs, "log {}", log.line).expect("a line");
    starting.logs = File::open("/dev/null").expect("a file");
    socket.set_read_timeout(Some(Duration::from_secs(30))).expect("a limit");
    let len = socket.recv(&mut text).expect("a message");
    assert_eq!(&text[..len], b"READY=1");
    starting.signal("-TERM");
    assert_eq!(starting.child.wait().expect("an end").code(), Some(0), "it ends when told");
}
