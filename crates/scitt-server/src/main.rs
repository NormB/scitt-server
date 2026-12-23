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
use scitt_server::{Change, ErrorKind, Service, Setup, Tls};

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
        /// The algorithm that signs the receipts.
        #[arg(long, value_enum, default_value = "es256")]
        algorithm: ReceiptAlgorithm,
        /// Who may register: the issuer's name (`iss`) and a file with its
        /// public key in PEM. Can be repeated.
        #[arg(long, num_args = 2, value_names = ["NAME", "KEY_FILE"], required = true)]
        issuer: Vec<String>,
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
        /// Add an issuer: its name (`iss`) and a file with its public key in
        /// PEM. One that is there gets a further key. Can be repeated.
        #[arg(long, num_args = 2, value_names = ["NAME", "KEY_FILE"])]
        issuer: Vec<String>,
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReceiptAlgorithm {
    /// ECDSA with P-256 and SHA-256, which every verifier knows.
    Es256,
    /// ML-DSA-65, meant to resist quantum computers. Few verifiers know it.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
}

impl From<ReceiptAlgorithm> for Algorithm {
    fn from(algorithm: ReceiptAlgorithm) -> Self {
        match algorithm {
            ReceiptAlgorithm::Es256 => Self::Es256,
            ReceiptAlgorithm::MlDsa65 => Self::MlDsa65,
        }
    }
}

/// Exit codes besides 0, 1 for an error, and 2 for wrong options.
const ENTRIES_LOST: u8 = 3;
const FORK: u8 = 4;

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    let done = match arguments.command {
        Command::Init { data, url, name, anchor, algorithm, issuer } => {
            let mut setup = Setup::new(&url, algorithm.into());
            if let Some(name) = name {
                setup = setup.name(&name);
            }
            if let Some(anchor) = anchor {
                setup = setup.anchor(&anchor);
            }
            init(&data, setup, &issuer)
        }
        Command::Serve(options) => serve(options),
        Command::Verify { data, checkpoint } => verify(&data, &checkpoint),
        Command::Backup { data, out } => backup(&data, &out),
        Command::Policy(PolicyCommand::Next { data, issuer, remove_issuer }) => {
            next_policy(&data, &issuer, &remove_issuer)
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

fn init(data: &Path, mut setup: Setup, issuers: &[String]) -> Outcome {
    for (issuer, key) in read_issuers(issuers)? {
        setup = setup.issuer(&issuer, key);
    }
    scitt_server::init(data, &setup)?;
    let service = Service::open(data)?;
    let data = data.display();
    eprintln!("{WARNING}");
    warn_about_anchor(&service);
    println!("log:         {}", service.name());
    println!("receipt key: {}", hex(&service.receipt_key().thumbprint()));
    println!("Give {data}/receipt-public-key.pem to those who check receipts, and");
    println!("{data}/checkpoint-public-keys.txt to those who follow the log.");
    println!(
        "Move {data}/operator-key.pem off this machine and keep it. The service does not need it;\n\
         whoever has it can speak for the log."
    );
    println!("Start the service with: scitt-server serve --data {data}");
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

fn next_policy(data: &Path, issuers: &[String], remove: &[String]) -> Outcome {
    println!("{}", scitt_server::next_policy(data, &read_issuers(issuers)?, remove)?);
    Ok(())
}

fn next_override(data: &Path, anchor: Option<&Path>) -> Outcome {
    let service = Service::open_with_anchor(data, anchor)?;
    let json = service.next_override()?;
    eprintln!("The log is not confirmed: {}.", service.read_only().unwrap_or_default());
    eprintln!("Go on only if you are sure that it never had more entries than now.");
    println!("{json}");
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
    println!("{}", printable(signed.summary()));
    println!("signed: {}", options.out.display());
    Ok(())
}

fn apply(change: Change, options: &ApplyOptions) -> Outcome {
    let statement = read(&options.statement)?;
    let mut service = Service::open_with_anchor(&options.data, options.anchor.as_deref())?;
    let number = service.apply(change, &statement)?;
    println!("in the log as entry {number}, and in force from the next one on");
    Ok(())
}

fn backup(data: &Path, out: &Path) -> Outcome {
    scitt_server::backup(data, out)?;
    println!("copied to {}; the private keys are not in the copy", out.display());
    Ok(())
}

fn warn_about_anchor(service: &Service) {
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
    if tls.is_none() && !address.ip().is_loopback() {
        if !options.insecure_plain_http_on_network {
            let text = "is not a loopback address. Use TLS (--tls-cert, --tls-key), or listen on \
                127.0.0.1 behind a proxy with TLS, or accept that anybody on the way can read \
                and change everything, with --insecure-plain-http-on-network";
            return Err(format!("{address} {text}").into());
        }
        eprintln!("INSECURE: plain HTTP on {address}: anybody on the way can change everything.");
    }
    let service = Service::open_with_anchor(&options.data, options.anchor.as_deref())?;
    if let Some(why) = service.read_only() {
        eprintln!("READ-ONLY: {why}. Receipts are given, and nothing is registered.");
    }
    warn_about_anchor(&service);
    let service = service.min_free_disk(u64::from(options.min_free_disk) << 20);
    println!("log:         {}, {} entries", service.name(), service.size()?);
    println!("receipt key: {}", hex(&service.receipt_key().thumbprint()));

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
        println!("metrics on {}", listener.local_addr()?);
        more = more.metrics(listener);
    }
    let listener = listen(address)?;
    println!("listening on {}, {scheme}", listener.local_addr()?);
    scitt_server::serve(service, listener, more)?;
    Ok(())
}

fn verify(data: &Path, checkpoints: &[PathBuf]) -> Outcome {
    let known = checkpoints.iter().map(|path| read(path));
    let known: Vec<Vec<u8>> = known.collect::<Result<_, _>>()?;
    let verified = scitt_server::verify(data, &known)?;
    println!("ok: {}, {} entries", verified.name(), verified.size());
    println!("checkpoints: {}, all signed by the log", verified.checkpoints());
    println!("root: {}", hex(verified.root()));
    if known.is_empty() {
        println!(
            "Every entry follows the policy and is in the tree. This does not show that others\n\
             saw the same log: compare it with a checkpoint that somebody kept (--checkpoint)."
        );
    } else {
        println!("The log continues each of the {} checkpoints given.", known.len());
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
