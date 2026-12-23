// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The key that a command signs with: in a file, or behind another program that
//! gives signatures (docs/spec.md, section 20.2).
//!
//! `scitt-client` and `scitt-server` have this one file: in the second it is a
//! symbolic link.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use clap::Args;
use rustix::process::{Pid, Signal, kill_process_group};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::signer::{Signer, SigningKey, ecdsa_from_der};
use scitt::{Category, Error};

/// The most that a program can answer, in bytes: more than any signature.
const MAX_ANSWER_LEN: usize = 16_384;

/// Between two looks at whether a program has ended that closed its output.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// Where the private key is.
#[derive(Debug, Args)]
pub(crate) struct KeyOptions {
    /// The file with the private key. This or --signer-command is needed.
    #[arg(long, value_name = "FILE", required_unless_present = "signer_command")]
    key: Option<PathBuf>,
    /// Get the signature from this program and not from a key in a file: for a
    /// key in a key management service, an HSM or a smart card. It gets the
    /// bytes to sign on standard input and writes the signature to standard
    /// output. It is started without a shell and without arguments. How to write
    /// one: <https://github.com/NormB/scitt-server/tree/main/docs/signers>
    #[arg(long, value_name = "PROGRAM", conflicts_with = "key", requires = "public_key")]
    signer_command: Option<PathBuf>,
    /// The public key of --signer-command. Every signature is checked with it
    /// before it is used.
    #[arg(long, value_name = "PEM", requires = "signer_command", conflicts_with = "key")]
    public_key: Option<PathBuf>,
    /// The longest time for --signer-command, in seconds. A person may have to
    /// type a PIN.
    #[arg(long, value_name = "SECONDS", conflicts_with = "key", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    signer_timeout: u64,
}

impl KeyOptions {
    /// The key, with the functions that read a private and a public one.
    pub(crate) fn open<E>(
        &self,
        read_private: impl FnOnce(&Path) -> Result<SigningKey, E>,
        read_public: impl FnOnce(&Path) -> Result<PublicKey, E>,
    ) -> Result<Key, E> {
        match (&self.key, &self.signer_command, &self.public_key) {
            (Some(file), _, _) => read_private(file).map(Key::File),
            (None, Some(program), Some(public)) => {
                let timeout = Duration::from_secs(self.signer_timeout);
                Ok(Key::Program(Program::new(program.clone(), read_public(public)?, timeout)))
            }
            _ => unreachable!("the command line has a key, or a program and its public key"),
        }
    }
}

/// Something to sign with.
#[derive(Debug)]
pub(crate) enum Key {
    File(SigningKey),
    Program(Program),
}

impl Signer for Key {
    type Error = SignerError;

    fn public_key(&self) -> &PublicKey {
        match self {
            Self::File(key) => key.public_key(),
            Self::Program(program) => &program.public_key,
        }
    }

    fn sign_as(&self, algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        match self {
            Self::File(key) => Ok(key.sign_as(algorithm, message)?),
            Self::Program(program) => program.sign(message),
        }
    }
}

/// A program that signs with one key.
#[derive(Debug)]
pub(crate) struct Program {
    path: PathBuf,
    public_key: PublicKey,
    timeout: Duration,
}

impl Program {
    pub(crate) const fn new(path: PathBuf, public_key: PublicKey, timeout: Duration) -> Self {
        Self { path, public_key, timeout }
    }

    /// The signature that the program gives for `message`, in the form of COSE.
    /// Only its length is checked.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let answer = self.run(message)?;
        let key_type = self.public_key.key_type();
        let (name, len) = match key_type {
            KeyType::P256 => ("P-256", 64),
            KeyType::P384 => ("P-384", 96),
            KeyType::Ed25519 => ("Ed25519", 64),
            KeyType::MlDsa65 => ("ML-DSA-65", 3309),
            KeyType::MlDsa87 => ("ML-DSA-87", 4627),
            // Whoever prepared the message had an algorithm for the key.
            _ => return Err(self.failed("cannot be used with a public key of this type")),
        };
        if answer.len() == len {
            return Ok(answer);
        }
        // Most devices give an ECDSA signature so.
        ecdsa_from_der(key_type, &answer).map_err(|_| {
            self.failed(format_args!(
                "gave {} bytes, and a signature with {name} has {len}. It has to write the bytes \
                 of the signature and nothing else: no base64, no hexadecimal, no line feed",
                answer.len()
            ))
        })
    }

    /// What the program writes to standard output if it gets `message`.
    fn run(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let deadline = Instant::now() + self.timeout;
        // Its standard error is that of this process, so that it can say what is
        // wrong, and ask for a PIN.
        let mut command = Command::new(&self.path);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        // With a group of its own, everything that the program started can be ended
        // with it. At a terminal it cannot have one: the system stops a process
        // that asks for a PIN there from another group than that of the command.
        let has_group = File::open("/dev/tty").is_err();
        if has_group {
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|error| self.failed(format_args!("could not be started: {error}")))?;
        // The threads are not waited for: another process that the program left
        // behind can hold the pipes open.
        if let Some(mut input) = child.stdin.take() {
            let message = message.to_vec();
            // A program that ends before it has read everything is judged by its
            // signature.
            thread::spawn(move || input.write_all(&message));
        }
        let (send, answer) = mpsc::channel();
        if let Some(output) = child.stdout.take() {
            thread::spawn(move || {
                let mut bytes = Vec::new();
                let read = output.take(MAX_ANSWER_LEN as u64 + 1).read_to_end(&mut bytes);
                send.send(read.map(|_| bytes))
            });
        }
        match self.wait(&mut child, &answer, deadline) {
            Ok((status, answer)) if status.success() => Ok(answer),
            Ok((status, _)) => Err(self.failed(format_args!("gave no signature: {status}"))),
            Err(error) => {
                // Nobody has waited for the program yet, so its number is still its
                // own and that of its group. It may have ended by itself.
                if has_group {
                    let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    /// The end of the program, and what it wrote. After an error it can still run.
    fn wait(
        &self,
        child: &mut Child,
        answer: &mpsc::Receiver<io::Result<Vec<u8>>>,
        deadline: Instant,
    ) -> Result<(ExitStatus, Vec<u8>), SignerError> {
        let too_slow = || {
            let limit = self.timeout.as_secs();
            self.failed(format_args!("did not end within {limit} s (--signer-timeout)"))
        };
        let broken = |error: io::Error| self.failed(format_args!("could not be read: {error}"));
        let left = deadline.saturating_duration_since(Instant::now());
        let answer = answer.recv_timeout(left).map_err(|_| too_slow())?.map_err(broken)?;
        if answer.len() > MAX_ANSWER_LEN {
            return Err(self.failed("wrote more than any signature has"));
        }
        loop {
            match child.try_wait().map_err(broken)? {
                Some(status) => return Ok((status, answer)),
                None if Instant::now() >= deadline => return Err(too_slow()),
                None => thread::sleep(EXIT_POLL),
            }
        }
    }

    fn failed(&self, what: impl fmt::Display) -> SignerError {
        SignerError::Program(format!("the signer command {} {what}", self.path.display()))
    }
}

/// Why there is no signature.
#[derive(Debug)]
pub(crate) enum SignerError {
    /// The program of --signer-command gave none.
    Program(String),
    /// A rule of the library is broken. A signature that does not verify is one.
    Rule(Error),
}

impl From<Error> for SignerError {
    fn from(error: Error) -> Self {
        Self::Rule(error)
    }
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(text) => f.write_str(text),
            Self::Rule(error) if error.category() == Category::Signature => write!(
                f,
                "{error}. A signer command has to use the key of --public-key, and to sign the \
                 bytes that it gets as they are: ML-DSA pure and with an empty context, ECDSA \
                 over their hash"
            ),
            Self::Rule(error) => error.fmt(f),
        }
    }
}
