// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `mcp`: a server of the Model Context Protocol on standard input and
//! output, for an AI agent of the user. Section 20.4 of the specification.

mod bundle;
mod definitions;
mod foreign;
mod places;
mod tools;
mod wire;

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use clap::{ArgGroup, Args};
use scitt::certificate::KeyPurpose;
use scitt::signer::Signer as _;
use serde_json::Value;

use self::places::Places;
use self::tools::{Server, Trusted, Writer};
use self::wire::{Call, Protocol, Step};
use crate::commands::{Connection, read_own_certificates, signing_algorithm};
use crate::files;
use crate::issuer::Issuer;
use crate::keys::KeyStates;
use crate::receipts::TrustOptions;
use crate::report::{Exit, Failure, Members};
use crate::signer_command::{Key, Program};

/// The most calls that wait for the one that runs.
const MAX_WAITING: usize = 32;

/// What the tools can do, which no tool can change.
#[derive(Args)]
#[command(group = ArgGroup::new("signing_key").args(["key", "signer_command"]))]
pub(crate) struct Mcp {
    /// A directory whose files the tools can read, with all below it. A symbolic
    /// link in it is not followed. The option can be there several times. Without it
    /// no file is read
    #[arg(long = "dir", value_name = "DIR")]
    directories: Vec<PathBuf>,
    /// An issuer that you trust: its name, as statements have it, and the file with
    /// its public key, or several keys in one file. The keys must have come to you in
    /// a way you trust. The option can be there several times
    #[arg(long = "trust-issuer", num_args = 2, value_names = ["NAME", "PEM"])]
    issuers: Vec<String>,
    /// An issuer that you trust by certificate: its name, as statements have it, and
    /// the certificate, or several in one file, under which the one in a statement has
    /// to be. They must have come to you in a way you trust. The option can be there
    /// several times
    #[arg(long = "issuer-root", num_args = 2, value_names = ["NAME", "PEM"])]
    issuer_roots: Vec<String>,
    /// Require a certificate for this purpose, an object identifier such as
    /// 1.3.6.1.5.5.7.3.36. Can be repeated: one of them is enough
    #[arg(long, value_name = "OID", requires = "issuer_roots",
          value_parser = |text: &str| text.parse::<KeyPurpose>().map(|_| text.to_owned()))]
    issuer_purpose: Vec<String>,
    #[command(flatten)]
    trust: TrustOptions,
    /// Let signatures count that are not post-quantum (ML-DSA, FIPS 204), of issuers
    /// and of services
    #[arg(long)]
    allow_classical_signatures: bool,
    /// The service that the tools ask. Its keys are those of the first
    /// --service-key. Without it the tools use no network
    #[arg(long, requires = "service_keys")]
    url: Option<String>,
    #[command(flatten)]
    connection: Connection,

    /// Let the agent sign statements in your name and register them. AN ENTRY IS FOR
    /// EVER. It needs --url, --issuer, --allow-subject, --statements-dir, and --key
    /// or --signer-command
    #[arg(long, requires_all = ["url", "issuer", "subjects", "statements_dir", "signing_key"])]
    allow_register: bool,
    /// Your name in these statements. Your key is then trusted for this name, too
    #[arg(long, value_name = "NAME", requires = "allow_register")]
    issuer: Option<String>,
    /// How the subject of such a statement has to begin. End it with a separator,
    /// for example urn:example:agent: The option can be there several times
    #[arg(long = "allow-subject", value_name = "PREFIX", requires = "allow_register",
          value_parser = clap::builder::NonEmptyStringValueParser::new())]
    subjects: Vec<String>,
    /// Let the agent take a subject that looks like a telephone number, an email
    /// address or a SIP address. It is public for ever, too
    #[arg(long, requires = "allow_register")]
    allow_personal_subject: bool,
    /// Where the registered statements are kept, each with its receipt
    #[arg(long, value_name = "DIR", requires = "allow_register")]
    statements_dir: Option<PathBuf>,
    /// The most statements that are sent until the server ends
    #[arg(long, value_name = "N", default_value_t = 10,
          value_parser = clap::value_parser!(u32).range(1..))]
    max_entries: u32,
    /// The longest time for one registration, in seconds. Many clients give up after 60
    #[arg(long, value_name = "SECONDS", default_value_t = 45,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// The file with your private key
    #[arg(long, value_name = "FILE", requires = "allow_register")]
    key: Option<PathBuf>,
    /// Get the signatures from this program and not from a key in a file, as with
    /// the command sign. It must not need this terminal
    #[arg(long, value_name = "PROGRAM", conflicts_with = "key",
          requires_all = ["public_key", "allow_register"])]
    signer_command: Option<PathBuf>,
    /// Your certificate, for a service that knows you by it, and those between it and
    /// the root, in this order in one file. All are public for ever
    #[arg(long, value_name = "PEM", requires = "allow_register")]
    certificates: Option<PathBuf>,
    /// The public key of --signer-command
    #[arg(long, value_name = "PEM", requires = "signer_command")]
    public_key: Option<PathBuf>,
    /// The longest time for --signer-command, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    signer_timeout: u64,
}

/// Why a tool has no result.
#[derive(Debug)]
struct ToolError {
    /// One word for programs.
    word: &'static str,
    /// A sentence of this program.
    text: String,
    /// What the service said, or the client asked for: text of others.
    said: Option<String>,
    /// What the system or the library said.
    detail: Option<String>,
}

impl ToolError {
    fn new(word: &'static str, text: impl Into<String>) -> Self {
        Self { word, text: text.into(), said: None, detail: None }
    }

    fn detail(self, detail: &impl ToString) -> Self {
        Self { detail: Some(detail.to_string()), ..self }
    }

    /// `failure` with its own text apart, because others can have written it.
    fn from_failure(failure: &Failure, text: &str) -> Self {
        let said = Some(failure.message().to_owned());
        Self { said, ..Self::new(failure.kind().1, text) }
    }
}

impl Mcp {
    /// Reads everything that the tools rest on, once: a file that somebody changes
    /// later changes nothing.
    fn open(&self) -> Result<Server, Failure> {
        let mut issuers = Vec::new();
        for pair in self.issuers.chunks_exact(2) {
            for key in files::read_public_keys(pair[1].as_ref())? {
                issuers.push(Trusted { name: pair[0].clone(), known_by: Issuer::Key(key) });
            }
        }
        let purposes = self.issuer_purpose.iter().map(|text| text.parse());
        let purposes = purposes.collect::<Result<Vec<KeyPurpose>, _>>();
        let purposes = purposes.map_err(|error| Failure::input("--issuer-purpose", error))?;
        for pair in self.issuer_roots.chunks_exact(2) {
            let known_by = Issuer::read(None, Some(pair[1].as_ref()), &purposes)?;
            // Any certificate for a name is enough, as with several in one file.
            let same = issuers.iter_mut().filter(|issuer| issuer.name == pair[0]);
            let same = same.map(|issuer| &mut issuer.known_by);
            let known = same.filter_map(|issuer| match issuer {
                Issuer::Roots(roots, _) => Some(roots),
                Issuer::Key(_) => None,
            });
            match (known.last(), known_by) {
                (Some(known), Issuer::Roots(more, _)) => known.extend(more),
                (_, known_by) => issuers.push(Trusted { name: pair[0].clone(), known_by }),
            }
        }
        let services = self.trust.services()?;
        let client = match (&self.url, services.first()) {
            (Some(url), Some(service)) => {
                let withdrawn = service.states.as_ref().map(KeyStates::withdrawn_keys);
                let classical = self.allow_classical_signatures;
                let withdrawn = withdrawn.unwrap_or_default();
                Some((url.clone(), self.connection.client(url, classical, withdrawn)?))
            }
            _ => None,
        };
        let writer = if self.allow_register { Some(self.writer()?) } else { None };
        if let Some(writer) = &writer {
            let known_by = Issuer::Key(writer.key.public_key().clone());
            issuers.push(Trusted { name: writer.issuer.clone(), known_by });
        }
        Ok(Server {
            places: Places::open(&self.directories)?,
            issuers,
            purposes: self.issuer_purpose.clone(),
            services,
            // Without a service that is trusted nothing can be proven.
            required: self.trust.required().max(1),
            allow_classical: self.allow_classical_signatures,
            client,
            writer,
        })
    }

    fn writer(&self) -> Result<Writer, Failure> {
        let missing =
            || Failure::new(Exit::Input, "options", "--allow-register needs more options");
        let key = match (&self.key, &self.signer_command, &self.public_key) {
            (Some(file), _, _) => Key::File(files::read_private_key(file)?),
            (None, Some(program), Some(public)) => {
                let timeout = Duration::from_secs(self.signer_timeout);
                let public = files::read_public_key(public)?;
                Key::Program(Program::new(program.clone(), public, timeout))
            }
            _ => return Err(missing()),
        };
        let directory = self.statements_dir.as_ref().ok_or_else(missing)?;
        let real = directory.canonicalize().ok().filter(|path| path.is_dir());
        let directory = real.ok_or_else(|| {
            let message =
                format!("--statements-dir {}: there is no directory", directory.display());
            Failure::new(Exit::File, "file", message)
        })?;
        let issuer = self.issuer.clone().ok_or_else(missing)?;
        let (certificates, warnings) = match &self.certificates {
            Some(path) => {
                let (found, warnings) = read_own_certificates(path, &issuer, key.public_key())?;
                (Some(found), warnings)
            }
            None => (None, Vec::new()),
        };
        let writer = Writer {
            algorithm: signing_algorithm(key.public_key())?,
            key,
            certificates,
            warnings,
            issuer,
            subjects: self.subjects.clone(),
            allow_personal_subject: self.allow_personal_subject,
            directory,
            left: self.max_entries.into(),
            sent: Vec::new(),
            timeout: Duration::from_secs(self.timeout),
        };
        writer.check_certificates()?;
        Ok(writer)
    }

    fn warnings(&self, server: &Server) -> Vec<String> {
        let mut out: Vec<String> = self
            .connection
            .warnings(self.url.as_deref().unwrap_or_default())
            .into_iter()
            .map(str::to_owned)
            .collect();
        let classical = "--allow-classical-signatures: signatures count that are not post-quantum \
                         (ML-DSA, FIPS 204).";
        out.extend(self.allow_classical_signatures.then(|| classical.to_owned()));
        if server.issuers.is_empty() || server.services.is_empty() {
            let text = "Without --service-key, and --trust-issuer or --issuer-root, no statement can \
                        be verified.";
            out.push(text.to_owned());
        }
        if let Some(writer) = &server.writer {
            out.extend(writer.warnings.iter().map(|&warning| warning.to_owned()));
            out.push(format!(
                "--allow-register: the agent can register up to {} statements in the name of {}, \
                 for ever.",
                self.max_entries, writer.issuer
            ));
        }
        out
    }
}

/// Writes one line for the user to standard error. A service can have written a part of
/// `text`, and makes no second line with it.
fn log(text: &str) {
    eprintln!("scitt-client mcp: {}", crate::report::ascii(text).replace('\n', "\\n"));
}

/// The calls that wait or run, by their id. `true` is one that the client does not
/// want any more.
#[derive(Default)]
struct Calls(Mutex<HashMap<String, bool>>);

impl Calls {
    fn all(&self) -> MutexGuard<'_, HashMap<String, bool>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `false` if there is one with this id already.
    fn add(&self, id: &Value) -> bool {
        let mut all = self.all();
        let is_new = !all.contains_key(&id.to_string());
        if is_new {
            all.insert(id.to_string(), false);
        }
        is_new
    }

    fn cancel(&self, id: &Value) {
        if let Some(is_cancelled) = self.all().get_mut(&id.to_string()) {
            *is_cancelled = true;
        }
    }

    fn cancel_all(&self) {
        self.all().values_mut().for_each(|is_cancelled| *is_cancelled = true);
    }

    fn is_cancelled(&self, id: &Value) -> bool {
        self.all().get(&id.to_string()).copied().unwrap_or(true)
    }

    fn remove(&self, id: &Value) -> bool {
        self.all().remove(&id.to_string()).unwrap_or(true)
    }
}

/// Serves until the input ends.
pub(crate) fn run(options: &Mcp) -> Result<Members, Failure> {
    let server = options.open()?;
    for warning in options.warnings(&server) {
        log(&format!("warning: {warning}"));
    }
    let tools = definitions::all(server.writer.is_some());
    let instructions = definitions::INSTRUCTIONS.to_owned();
    let protocol = Protocol::new(env!("CARGO_PKG_VERSION"), instructions, tools);
    let calls = Calls::default();
    let (send, waiting) = sync_channel(MAX_WAITING);
    let ended = std::thread::scope(|scope| {
        let calls = &calls;
        // One call after the other. The messages are read all the time, so that a
        // call that waits can still be cancelled.
        let thread = scope.spawn(move || work(server, &waiting, calls));
        let read = read(protocol, &send, calls);
        drop(send);
        // Nobody gets the answers any more. The call that runs comes to its end, so
        // that a registration does not stop halfway.
        calls.cancel_all();
        let worked = thread.join().unwrap_or_else(|_| Err(io::Error::other("a call failed")));
        read.and(worked)
    });
    ended.map(|()| Members::new()).map_err(|error| {
        let message = format!("standard input or output: {error}");
        Failure::new(Exit::File, "file", message)
    })
}

fn read(mut protocol: Protocol, send: &SyncSender<Call>, calls: &Calls) -> io::Result<()> {
    let mut input = io::stdin().lock();
    while let Some(line) = wire::next_line(&mut input)? {
        match protocol.step(&line) {
            Step::Reply(reply) => write(&reply)?,
            Step::Cancel(id) => calls.cancel(&id),
            Step::Nothing => {}
            Step::Call(call) if !calls.add(&call.id) => {
                write(&call.refuse("a request with this id is still open"))?;
            }
            Step::Call(call) => match send.try_send(call) {
                Ok(()) => {}
                Err(TrySendError::Full(call)) => {
                    calls.remove(&call.id);
                    write(&call.refuse("too many calls are waiting"))?;
                }
                // It could not write, and says so itself.
                Err(TrySendError::Disconnected(_)) => return Ok(()),
            },
        }
    }
    Ok(())
}

fn work(mut server: Server, waiting: &Receiver<Call>, calls: &Calls) -> io::Result<()> {
    for call in waiting {
        let id = call.id.clone();
        if calls.is_cancelled(&id) {
            calls.remove(&id);
            continue;
        }
        let is_cancelled = || calls.is_cancelled(&id);
        let (found, is_error) = server.call(&call.name, call.arguments.clone(), &is_cancelled);
        if !calls.remove(&id) {
            write(&call.result(&found, is_error))?;
        }
    }
    Ok(())
}

/// Writes one message. JSON has no line feed in it.
fn write(message: &Value) -> io::Result<()> {
    let mut line = message.to_string();
    line.push('\n');
    let mut output = io::stdout().lock();
    output.write_all(line.as_bytes())?;
    output.flush()
}
