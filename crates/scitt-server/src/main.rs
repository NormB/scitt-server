// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The program `scitt-server`: see the README of the crate.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use scitt::key::{Algorithm, PublicKey};
use scitt_server::{Change, ErrorKind, PolicyChanges, Service, Setup, Tls};

const WARNING: &str = "EXPERIMENTAL: do not rely on it. Nobody independent has reviewed this \
    program, its log format will change, and users have to trust the operator.";

const MISSING: &str = "\
This version has no witnesses for its checkpoints, no certificates \
of issuers, no rate limits, and no way to change the keys of a log.";

/// A SCITT transparency service: records signed statements in a log that can
/// only grow, and answers with receipts that can be checked offline.
#[derive(Debug, Parser)]
#[command(version, before_help = WARNING, after_help = MISSING)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Make a new log: database, keys, and a policy that names the issuers.
    #[command(before_help = WARNING)]
    Init {
        /// The directory of the log. It must be empty or not exist.
        #[arg(long)]
        data: PathBuf,
        /// The address at which clients reach the service.
        #[arg(long)]
        url: String,
        /// The name of the log in its receipts, a URI, for ever [default: the URL]
        #[arg(long)]
        name: Option<String>,
        /// Where to keep the anchor file, best on another disk: it shows at a
        /// start that the log is not an older copy [default: beside the
        /// directory of the log, with .anchor added to its name]
        #[arg(long, value_name = "FILE")]
        anchor: Option<PathBuf>,
        /// The algorithm of FIPS 204 that signs the receipts and the statements
        /// of the operator.
        #[arg(long, value_enum, default_value = "ml-dsa-65")]
        algorithm: SigningAlgorithm,
        /// Sign checkpoints with Ed25519 too, for readers and witnesses that do
        /// not know ML-DSA-44. Whoever trusts that key trusts a classical
        /// signature.
        #[arg(long)]
        classical_checkpoint_key: bool,
        #[command(flatten)]
        issuers: Issuers,
    },
    /// Run the service.
    #[command(before_help = WARNING)]
    Serve(ServeOptions),
    /// Check every entry of a log and its tree, without a network. The exit
    /// code is 0 for a good log, 3 if a checkpoint shows that entries are
    /// lost, 4 if it shows a fork, and 1 for any other fault.
    #[command(before_help = WARNING)]
    Verify {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        /// A file with a checkpoint that you kept or got from somebody else.
        /// The log must continue it. Can be repeated.
        #[arg(long, value_name = "FILE")]
        checkpoint: Vec<PathBuf>,
    },
    /// Copy the log to a new directory while the service runs. The private
    /// keys are not in the copy.
    #[command(before_help = WARNING)]
    Backup {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        /// The directory of the copy. It must be empty or not exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Change who may register, in three steps: next, sign, apply.
    #[command(before_help = WARNING, subcommand)]
    Policy(PolicyCommand),
    /// Let a log go on although no anchor file confirms that it is the newest
    /// state, in three steps: next, sign, apply. If the log ever had more
    /// entries, it then contradicts receipts that are out.
    #[command(before_help = WARNING, subcommand)]
    Override(OverrideCommand),
}

#[derive(Debug, Args)]
struct ServeOptions {
    /// The directory of the log.
    #[arg(long)]
    data: PathBuf,
    /// The address and port to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// A PEM file with the certificate of the service, and those between it
    /// and the root. With it the service speaks TLS. It is read again at a
    /// SIGHUP.
    #[arg(long, value_name = "FILE", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// A PEM file with the private key of the certificate.
    #[arg(long, value_name = "FILE", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Let TLS clients in that have no post-quantum key exchange (ML-KEM), and
    /// TLS 1.2. Whoever records such a connection now can read it once a
    /// quantum computer can break elliptic curves.
    #[arg(long, requires = "tls_cert")]
    allow_classical_tls: bool,
    /// Serve numbers about the service at /metrics on this loopback address.
    #[arg(long, value_name = "ADDRESS")]
    metrics: Option<SocketAddr>,
    /// The anchor file, if it is not where it was at `init`.
    #[arg(long, value_name = "FILE")]
    anchor: Option<PathBuf>,
    /// Register nothing while less space than this is free on the disk of
    /// the log, in MiB. Receipts are given all the same.
    #[arg(long, value_name = "MIB", default_value_t = 256)]
    min_free_disk: u32,
    /// Listen on an address that is not loopback although nothing is
    /// encrypted: anybody on the way can read and change every request and
    /// every answer.
    #[arg(long, conflicts_with = "tls_cert")]
    insecure_plain_http_on_network: bool,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Print the policy in force as JSON, with the number of the next one, to
    /// be edited.
    Next {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        #[command(flatten)]
        issuers: Issuers,
        /// Take an issuer out, with all its keys. Can be repeated.
        #[arg(long, value_name = "NAME")]
        remove_issuer: Vec<String>,
    },
    /// Sign the JSON of a policy, and show what it says. This needs neither
    /// the log nor a network: do it where the operator key is.
    Sign(SignOptions),
    /// Log a signed policy. It is in force from the next statement on. The
    /// service must be stopped.
    Apply(ApplyOptions),
}

#[derive(Debug, Subcommand)]
enum OverrideCommand {
    /// Print the JSON for the state that the log has now, and why nothing
    /// confirms it. The service must be stopped.
    Next {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        /// The anchor file, if it is not where it was at `init`.
        #[arg(long, value_name = "FILE")]
        anchor: Option<PathBuf>,
    },
    /// Sign the JSON of an override, and show what it says. This needs neither
    /// the log nor a network: do it where the operator key is.
    Sign(SignOptions),
    /// Log a signed override, and start a new anchor file. The service must be
    /// stopped.
    Apply(ApplyOptions),
}

#[derive(Debug, Args)]
struct SignOptions {
    /// The file with the operator's private key.
    #[arg(long)]
    key: PathBuf,
    /// Where to write the signed statement. An existing file is not written
    /// over.
    #[arg(long)]
    out: PathBuf,
    /// The file with the JSON.
    json: PathBuf,
}

#[derive(Debug, Args)]
struct ApplyOptions {
    /// The directory of the log.
    #[arg(long)]
    data: PathBuf,
    /// The anchor file, if it is not where it was at `init`.
    #[arg(long, value_name = "FILE")]
    anchor: Option<PathBuf>,
    /// The file with the signed statement.
    statement: PathBuf,
}

/// Who may register.
#[derive(Debug, Args)]
struct Issuers {
    /// Who may register: the issuer's name (`iss`) and a file with its public
    /// key for ML-DSA in PEM. Can be repeated, also for one more key.
    #[arg(long, num_args = 2, value_names = ["NAME", "KEY_FILE"])]
    issuer: Vec<String>,
    /// The same for an issuer that cannot use ML-DSA yet: ECDSA, Ed25519 or
    /// RSA. Its signatures are not post-quantum, and the signed policy in the
    /// log says so.
    #[arg(long, num_args = 2, value_names = ["NAME", "KEY_FILE"])]
    classical_issuer: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SigningAlgorithm {
    /// Security category 3 of NIST.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// Security category 5 of NIST, with larger receipts.
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl From<SigningAlgorithm> for Algorithm {
    fn from(algorithm: SigningAlgorithm) -> Self {
        match algorithm {
            SigningAlgorithm::MlDsa65 => Self::MlDsa65,
            SigningAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

/// Exit codes besides 0, 1 for an error, and 2 for wrong options.
const ENTRIES_LOST: u8 = 3;
const FORK: u8 = 4;

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    let done = match arguments.command {
        Command::Init { data, url, name, anchor, algorithm, classical_checkpoint_key, issuers } => {
            let mut setup = Setup::new(&url).algorithm(algorithm.into());
            if classical_checkpoint_key {
                setup = setup.classical_checkpoint_key();
            }
            if let Some(name) = name {
                setup = setup.name(&name);
            }
            if let Some(anchor) = anchor {
                setup = setup.anchor(&anchor);
            }
            init(&data, setup, &issuers)
        }
        Command::Serve(options) => serve(options),
        Command::Verify { data, checkpoint } => verify(&data, &checkpoint),
        Command::Backup { data, out } => backup(&data, &out),
        Command::Policy(PolicyCommand::Next { data, issuers, remove_issuer }) => {
            next_policy(&data, &issuers, &remove_issuer)
        }
        Command::Policy(PolicyCommand::Sign(options)) => sign(Change::Policy, &options),
        Command::Policy(PolicyCommand::Apply(options)) => apply(Change::Policy, &options),
        Command::Override(OverrideCommand::Next { data, anchor }) => {
            next_override(&data, anchor.as_deref())
        }
        Command::Override(OverrideCommand::Sign(options)) => sign(Change::Override, &options),
        Command::Override(OverrideCommand::Apply(options)) => apply(Change::Override, &options),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("scitt-server: {}", printable(&error.to_string()));
            match error.downcast_ref().map(scitt_server::Error::kind) {
                Some(ErrorKind::EntriesLost) => ENTRIES_LOST.into(),
                Some(ErrorKind::Fork) => FORK.into(),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

type Outcome = Result<(), Box<dyn std::error::Error>>;

/// Like `println!`, which panics when it cannot write.
macro_rules! say {
    ($($text:tt)*) => { print_line(format_args!($($text)*))? };
}

/// Prints a line on standard output. That nobody reads it any more, as after
/// `| head -n 1`, is no error: it changes nothing about what the command does.
fn print_line(line: std::fmt::Arguments<'_>) -> std::io::Result<()> {
    match writeln!(std::io::stdout(), "{line}") {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        done => done,
    }
}

fn init(data: &Path, mut setup: Setup, issuers: &Issuers) -> Outcome {
    for (name, key) in read_issuers(&issuers.issuer)? {
        setup = setup.issuer(&name, key);
    }
    for (name, key) in read_issuers(&issuers.classical_issuer)? {
        setup = setup.classical_issuer(&name, key);
    }
    scitt_server::init(data, &setup)?;
    let service = Service::open(data)?;
    let data = data.display();
    eprintln!("{WARNING}");
    warn(&service);
    say!("log:         {}", service.name());
    say!("receipt key: {}", hex(&service.receipt_key().thumbprint()));
    say!("Give {data}/receipt-public-key.pem to those who check receipts, and");
    say!("{data}/checkpoint-public-keys.txt to those who follow the log.");
    say!(
        "Move {data}/operator-key.pem off this machine and keep it. The service does not need it;\n\
         whoever has it can speak for the log."
    );
    say!("Start the service with: scitt-server serve --data {data}");
    Ok(())
}

/// Reads pairs of a name and a file with a public key.
fn read_issuers(pairs: &[String]) -> Result<Vec<(String, PublicKey)>, String> {
    let read = |[name, file]: &[String; 2]| {
        let pem = std::fs::read_to_string(file).map_err(|error| format!("{file}: {error}"))?;
        let key = PublicKey::from_pem(&pem).map_err(|error| format!("{file}: {error}"))?;
        Ok((name.clone(), key))
    };
    pairs.as_chunks::<2>().0.iter().map(read).collect()
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn next_policy(data: &Path, issuers: &Issuers, remove: &[String]) -> Outcome {
    let mut changes = PolicyChanges::default();
    for name in remove {
        changes = changes.without_issuer(name);
    }
    for (name, key) in read_issuers(&issuers.issuer)? {
        changes = changes.issuer(&name, key);
    }
    for (name, key) in read_issuers(&issuers.classical_issuer)? {
        changes = changes.classical_issuer(&name, key);
    }
    let json = scitt_server::next_policy(data, &changes)?;
    let classical = scitt_server::classical_issuers(json.as_bytes())?;
    warn_about_classical(classical.iter().map(String::as_str));
    say!("{json}");
    Ok(())
}

fn next_override(data: &Path, anchor: Option<&Path>) -> Outcome {
    let service = Service::open_with_anchor(data, anchor)?;
    let json = service.next_override()?;
    eprintln!("The log is not confirmed: {}.", service.read_only().unwrap_or_default());
    eprintln!("Go on only if you are sure that it never had more entries than now.");
    say!("{json}");
    Ok(())
}

/// Text from somewhere else, with everything that is not plain written out, so
/// that it cannot control the terminal.
fn printable(text: &str) -> String {
    let plain = |c| matches!(c, '\n' | '"' | '\'' | '\\');
    text.chars().fold(String::new(), |mut out, c| {
        if plain(c) {
            out.push(c);
        } else {
            out.extend(c.escape_debug());
        }
        out
    })
}

fn sign(change: Change, options: &SignOptions) -> Outcome {
    let key = scitt_server::read_private_key(&options.key)?;
    let signed = scitt_server::sign_change(change, &read(&options.json)?, &key)?;
    let place = |error| format!("{}: {error}", options.out.display());
    let mut file = File::create_new(&options.out).map_err(place)?;
    file.write_all(signed.statement()).and_then(|()| file.sync_all()).map_err(place)?;
    say!("{}", printable(signed.summary()));
    say!("signed: {}", options.out.display());
    Ok(())
}

fn apply(change: Change, options: &ApplyOptions) -> Outcome {
    let statement = read(&options.statement)?;
    let mut service = Service::open_with_anchor(&options.data, options.anchor.as_deref())?;
    let number = service.apply(change, &statement)?;
    warn_about_classical(service.classical_issuers());
    say!("in the log as entry {number}, and in force from the next one on");
    Ok(())
}

fn backup(data: &Path, out: &Path) -> Outcome {
    scitt_server::backup(data, out)?;
    say!("copied to {}; the private keys are not in the copy", out.display());
    Ok(())
}

fn warn_about_classical<'a>(issuers: impl Iterator<Item = &'a str>) {
    for name in issuers {
        eprintln!(
            "CLASSICAL ISSUER: the policy lets {} sign without ML-DSA.",
            printable(&format!("{name:?}"))
        );
    }
}

fn warn(service: &Service) {
    warn_about_classical(service.classical_issuers());
    if service.anchor_is_beside_log() {
        eprintln!(
            "The anchor file is on the same file system as the log. If a snapshot of it is \
             restored, nothing shows that the log is older: keep the file elsewhere (--anchor)."
        );
    }
}

fn listen(address: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(address).map_err(|error| format!("{address}: {error}"))
}

fn serve(options: ServeOptions) -> Outcome {
    eprintln!("{WARNING}");
    let address = options.listen;
    let tls = options.tls_cert.zip(options.tls_key).map(|(cert, key)| Tls::new(&cert, &key));
    let tls = if options.allow_classical_tls { tls.map(Tls::allow_classical) } else { tls };
    if tls.is_none() && !address.ip().is_loopback() {
        if !options.insecure_plain_http_on_network {
            let text = "is not a loopback address. Use TLS (--tls-cert, --tls-key), or listen on \
                127.0.0.1 behind a proxy with TLS, or accept that anybody on the way can read \
                and change everything, with --insecure-plain-http-on-network";
            return Err(format!("{address} {text}").into());
        }
        eprintln!("INSECURE: plain HTTP on {address}: anybody on the way can change everything.");
    }
    if tls.is_none() {
        eprintln!(
            "Plain HTTP: a proxy in front of the service has to require a post-quantum key \
             exchange (TLS 1.3 with ML-KEM). The service cannot see whether it does."
        );
    }
    if options.allow_classical_tls {
        eprintln!(
            "CLASSICAL TLS ALLOWED: clients without a post-quantum key exchange are let in. \
             Their traffic can be recorded now and read later."
        );
    }
    let service = Service::open_with_anchor(&options.data, options.anchor.as_deref())?;
    if let Some(why) = service.read_only() {
        eprintln!("READ-ONLY: {why}. Receipts are given, and nothing is registered.");
    }
    warn(&service);
    let behind = service.clock_behind()?;
    if behind > 300 {
        eprintln!(
            "CLOCK: the newest entry is {behind} seconds ahead of the clock of this machine. New \
             entries get its time until the clock has passed it."
        );
    }
    let service = service.min_free_disk(u64::from(options.min_free_disk) << 20);
    say!("log:         {}, {} entries", service.name(), service.size()?);
    say!("receipt key: {}", hex(&service.receipt_key().thumbprint()));

    let mut more = scitt_server::Options::default();
    let scheme = if tls.is_some() { "https" } else { "http" };
    if let Some(tls) = tls {
        more = more.tls(tls);
    }
    if let Some(address) = options.metrics {
        if !address.ip().is_loopback() {
            return Err(format!("{address}: metrics are served on a loopback address only").into());
        }
        let listener = listen(address)?;
        say!("metrics on {}", listener.local_addr()?);
        more = more.metrics(listener);
    }
    let listener = listen(address)?;
    say!("listening on {}, {scheme}", listener.local_addr()?);
    scitt_server::serve(service, listener, more)?;
    Ok(())
}

fn verify(data: &Path, checkpoints: &[PathBuf]) -> Outcome {
    let known = checkpoints.iter().map(|path| read(path));
    let known: Vec<Vec<u8>> = known.collect::<Result<_, _>>()?;
    let verified = scitt_server::verify(data, &known)?;
    say!("ok: {}, {} entries", verified.name(), verified.size());
    say!("checkpoints: {}, all signed by the log", verified.checkpoints());
    let mut all = true;
    for (issuer, entries) in verified.classical() {
        all = false;
        let issuer = printable(&format!("{issuer:?}"));
        say!("CLASSICAL: {entries} entries of {issuer} are signed without ML-DSA");
    }
    if all {
        say!("signatures: post-quantum, every statement is signed with ML-DSA (FIPS 204)");
    }
    say!("root: {}", hex(verified.root()));
    if known.is_empty() {
        say!(
            "Every entry follows the policy and is in the tree. This does not show that others\n\
             saw the same log: compare it with a checkpoint that somebody kept (--checkpoint)."
        );
    } else {
        say!("The log continues each of the {} checkpoints given.", known.len());
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string does not fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}
