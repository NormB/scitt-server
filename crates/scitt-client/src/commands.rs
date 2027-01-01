// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The commands and their options.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use scitt::Category;
use scitt::certificate::{self, KeyPurpose};
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::client::Options as Limits;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::list::Proof as ListProof;
use scitt::post_quantum::Part;
use scitt::receipt::{Receipt, TrustedLog};
use scitt::signer::{Signer as _, SigningKey};
use scitt::statement::{
    self, CoseStatement, Draft, HashAlgorithm, HashOnlyProfile, ProfileError, Statement,
};
use scitt_client::{
    Client, Error, MAX_KEYS_STATEMENT_LEN, Registered, Roots, Settings, signs_post_quantum_receipts,
};
use serde_json::{Value, json};

use crate::attach::{self, Attach};
use crate::digest::{self, GivenDigest, hash_name};
use crate::entry::{self, FetchEntry};
use crate::files::{self, NewFile};
use crate::find::{self, Find};
use crate::issuer::{Issuer, Signed};
use crate::keys::{self, KeyStates, KeysStatement, Newness, State, StatesOptions};
use crate::list::{self, ListCommand};
use crate::proof::{self, FetchProof, FetchWitnessPolicy, ProofFile, ProofOptions, Proven};
use crate::receipts::{self, Checked, MAX_RECEIPTS, Outcome, ReceiptOptions, Registration, Source};
use crate::report::{Exit, Failure, Form, Members, cbor_to_json, hex, map_to_json, members};
use crate::signer_command::{Key, KeyOptions};

const CLASSICAL_TLS: &str = "--allow-classical-tls: the connection may be without ML-KEM \
    (FIPS 203), and then who records it may read it one day with a quantum computer.";

const HTTP: &str = "--allow-http: the connection is not encrypted, and nothing proves that this \
    is the service: any program on this machine can take its port while it is down.";

const CLASSICAL_KEY: &str = "This key is classical: its signatures are not post-quantum \
    (ML-DSA, FIPS 204), and a service can refuse them.";

const CLASSICAL_CERTIFICATE: &str = "One of the certificates is signed with a classical \
    algorithm, so it is not post-quantum (ML-DSA, FIPS 204), and a service can refuse it.";

const NOT_IN_CERTIFICATE: &str = "Your certificate does not have the issuer as a URI among its \
    alternative names, so a service or a reader refuses the statement unless told otherwise.";

const AFTER_HELP: &str = "\
Every command prints one JSON object. With --text, register, fetch-entry, find and verify
print a few lines for people instead. If it fails, a sentence goes to standard error, too, and `help` in the JSON has the
address of what to do.

Exit status:
   0  Done. For register, fetch-entry and verify: everything that was asked for is proven
   1  A file could not be read or written, or is there already, or the program of
      --signer-command gave no signature
   2  The command line is wrong (no JSON)
   3  An input is malformed or breaks a rule
   4  A check failed: signature, receipt, file or keys statement
   5  The service refused the statement, or a receipt for it
   6  The service accepted the statement, and no receipt came in time, or it has no
      proof of the entry yet, or its log waits for witnesses. Try again later
   7  Nothing was registered now: no connection, none with ML-KEM, or the service is
      too busy
   8  Unknown whether it is registered: the answer was lost, or --resume got none
   9  The service does not keep to the protocol
  10  The service has no such entry, no entry that fits, no proof, or no receipt under
      the algorithm of --algorithm. `error` says which, and whether all was read
  11  Everything verifies, and a signature that is needed is not post-quantum
      (--allow-classical-signatures lets it count)
  12  The statement IS registered, and only a classical receipt came. It is saved
  13  The receipt verifies, but under a withdrawn key alone. That proves no
      registration, though there may be an entry
  14  Too few witnesses of --witness-policy signed the checkpoint of the proof

Post-quantum is ML-KEM (FIPS 203) for the connection and ML-DSA (FIPS 204) for
signatures. Both are needed unless an option that starts with --allow-classical
says otherwise. Many services and issuers have neither yet.

Not in this version: proxies and access tokens.";

// The examples are those of website/content/docs/getting-started.md, and
// scripts/try_it.py compares them.
const AFTER_SIGN: &str = "\
Example:
  scitt-client sign --key issuer.pem --issuer https://issuer.example \\
    --subject urn:example:release:2.1 --out release.statement release.txt

Exit status: 0 done, 1 a file cannot be read or written, 3 an input breaks a rule, 4 the
signature of --signer-command does not verify. More: https://scitt-server.com/docs/errors/";

const AFTER_REGISTER: &str = "\
Example:
  scitt-client register --url https://localhost:8443 --ca tls/ca.pem \\
    --service-key log/receipt-public-key.pem --out release.receipt release.statement

Exit status: 0 registered, 5 refused, 6 not yet, 7 not registered now, 8 unknown whether it is
registered. All of them: scitt-client --help and https://scitt-server.com/docs/errors/";

const AFTER_VERIFY: &str = "\
Example:
  scitt-client verify --text --statement release.statement --issuer-key issuer.pem.pub \\
    --file release.txt --receipt release.receipt \\
    --service-key log/receipt-public-key.pem

Exit status: 0 everything that you gave is proven, 3 an input breaks a rule, 4 a check failed,
11 a signature is not post-quantum, 13 the key of the service is withdrawn, 14 too few witnesses.
All of them: scitt-client --help and https://scitt-server.com/docs/errors/";

/// Signs statements about files, registers them with a SCITT transparency
/// service, and checks the receipts. Post-quantum by default: ML-KEM (FIPS 203)
/// and ML-DSA (FIPS 204).
#[derive(Parser)]
#[command(version, after_help = AFTER_HELP)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Make a key pair: the private key in FILE, for its owner only, and the
    /// public key in FILE.pub
    Keygen(Keygen),
    /// Sign a statement about a file. Only its digest is in the statement,
    /// and nothing is sent
    Sign(Sign),
    /// Fetch the public keys of a service, for a first look, and its signed
    /// statement about them. They are NOT checked
    FetchKeys(FetchKeys),
    /// Register a statement, check the receipt, and only then save it
    Register(Register),
    /// Fetch an entry of the log with a new receipt, check the receipt, and save
    /// the statement with it in one file
    FetchEntry(FetchEntry),
    /// Look in the public log of a scitt-server for entries of an issuer, or about a
    /// subject or a file, the newest first. Nothing is checked
    Find(Find),
    /// Fetch the proof that a statement is in the log and that witnesses signed
    /// the log, check it, and save it with the statement in one file
    FetchProof(FetchProof),
    /// Make a witness policy of what the log says of itself: its key, and the
    /// witnesses that it chose
    FetchWitnessPolicy(FetchWitnessPolicy),
    /// Put receipts into a statement, so that one file has all of it. Nothing
    /// is checked
    Attach(Attach),
    /// Check a statement, and its file and receipts, without a network
    Verify(Verify),
    /// Many files in one statement: make a list of them, sign it, write a proof for one
    /// file, and remove files from it
    #[command(subcommand)]
    List(Box<ListCommand>),
    /// Show what is in a statement, a receipt or a public key. Nothing is
    /// checked
    Inspect(Inspect),
    /// Serve an AI agent on this machine: tools of the Model Context Protocol on
    /// standard input and output. The keys, the service and the directories are
    /// those that you name here
    #[cfg(feature = "mcp")]
    Mcp(Box<crate::mcp::Mcp>),
}

#[derive(Args)]
pub(crate) struct Keygen {
    /// The kind of key. es256 is classical: its signatures are not post-quantum
    /// (ML-DSA, FIPS 204)
    #[arg(long, default_value = "ml-dsa-65")]
    algorithm: NewKey,
    /// The file for the private key
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum NewKey {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ml-dsa-87")]
    MlDsa87,
    Es256,
}

#[derive(Args)]
#[command(after_help = AFTER_SIGN)]
pub(crate) struct Sign {
    #[command(flatten)]
    key: KeyOptions,
    /// Who makes the statement, for example a URL of yours. Public for ever
    #[arg(long)]
    issuer: String,
    /// What it is about, for example urn:example:release:2.1. Public for ever
    #[arg(long)]
    subject: String,
    /// Take a subject that looks like a telephone number, an email address or a SIP
    /// address. It is public for ever, too
    #[arg(long)]
    allow_personal_subject: bool,
    /// The hash of the file that goes into the statement
    #[arg(long, default_value = "sha-256", conflicts_with = "digest")]
    hash: Hash,
    /// The digest of what the statement is about, in place of a file:
    /// sha-256:HEX, or with sha-384 or sha-512. Nobody compares it with
    /// anything
    #[arg(long, value_name = "HASH:HEX", conflicts_with = "file")]
    digest: Option<GivenDigest>,
    /// The media type of the file, for example application/json
    #[arg(long, value_name = "TYPE")]
    content_type: Option<String>,
    /// Your certificate, for a service that knows you by it, and those between
    /// it and the root, in this order in one file. All are public for ever
    #[arg(long, value_name = "PEM")]
    certificates: Option<PathBuf>,
    /// The file for the statement
    #[arg(long, value_name = "STATEMENT")]
    out: PathBuf,
    /// The file that the statement is about
    #[arg(required_unless_present = "digest")]
    file: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Hash {
    #[value(name = "sha-256")]
    Sha256,
    #[value(name = "sha-384")]
    Sha384,
    #[value(name = "sha-512")]
    Sha512,
}

impl From<Hash> for HashAlgorithm {
    fn from(hash: Hash) -> Self {
        match hash {
            Hash::Sha256 => Self::Sha256,
            Hash::Sha384 => Self::Sha384,
            Hash::Sha512 => Self::Sha512,
        }
    }
}

#[derive(Args)]
pub(crate) struct Service {
    #[arg(long, help = "The service, for example https://localhost:8443")]
    url: String,
    #[command(flatten)]
    connection: Connection,
}

#[derive(Args)]
pub(crate) struct Print {
    /// Print a few lines for people in place of JSON. A script should read the
    /// JSON: a later version can word these lines in another way
    #[arg(long)]
    text: bool,
}

impl Print {
    pub(crate) const fn form(&self) -> Form {
        if self.text { Form::Text } else { Form::Json }
    }
}

/// How to reach a service.
#[derive(Args)]
pub(crate) struct Connection {
    /// Trust only the certificates in this PEM file for the connection, and not
    /// the authorities of the system. The certificate that `scitt-server cert
    /// create` made for a service is one
    #[arg(long, value_name = "PEM")]
    ca: Option<PathBuf>,
    /// Allow TLS without ML-KEM, and TLS 1.2. Who records such a connection
    /// may read it one day with a quantum computer
    #[arg(long)]
    allow_classical_tls: bool,
    /// Take only certificates with ML-DSA (FIPS 204): the service's own and those
    /// that vouch for it. Nothing is sent to a service with a classical one. As
    /// far as we know no public authority issues them, so this goes with --ca
    #[arg(long)]
    require_post_quantum_certificate: bool,
    /// Allow an http URL, for a service on this machine only: localhost or a
    /// loopback address. While the service is down, any local program can take
    /// its port and answer in its place
    #[arg(long)]
    allow_http: bool,
}

impl Service {
    pub(crate) fn client(
        &self,
        allow_classical_receipts: bool,
        withdrawn_keys: Vec<PublicKey>,
    ) -> Result<Client, Failure> {
        self.connection.client(&self.url, allow_classical_receipts, withdrawn_keys)
    }

    pub(crate) fn warnings(&self) -> Vec<&'static str> {
        self.connection.warnings(&self.url)
    }
}

impl Connection {
    pub(crate) fn client(
        &self,
        url: &str,
        allow_classical_receipts: bool,
        withdrawn_keys: Vec<PublicKey>,
    ) -> Result<Client, Failure> {
        let mut settings = Settings::default();
        if let Some(path) = &self.ca {
            settings.roots = Roots::Pem(files::read_text(path)?);
        }
        settings.allow_classical_tls = self.allow_classical_tls;
        settings.require_post_quantum_certificate = self.require_post_quantum_certificate;
        settings.allow_http = self.allow_http;
        settings.allow_classical_receipts = allow_classical_receipts;
        settings.withdrawn_keys = withdrawn_keys;
        let client = Client::new(url, &settings).map_err(|error| match (error, &self.ca) {
            (Error::Roots(cause), Some(path)) => {
                Error::Roots(format!("{}: {cause}", path.display()))
            }
            (error, _) => error,
        });
        Ok(client?)
    }

    pub(crate) fn warnings(&self, url: &str) -> Vec<&'static str> {
        let mut found = Vec::new();
        if self.allow_classical_tls {
            found.push(CLASSICAL_TLS);
        }
        // With https the option changes nothing.
        let is_http = url.get(..5).is_some_and(|start| start.eq_ignore_ascii_case("http:"));
        if self.allow_http && is_http {
            found.push(HTTP);
        }
        found
    }
}

#[derive(Args)]
pub(crate) struct FetchKeys {
    #[command(flatten)]
    service: Service,
    /// The file for the keys, without those that the service calls withdrawn.
    /// Its signed statement about them goes into PEM.keys-statement
    #[arg(long, value_name = "PEM")]
    out: PathBuf,
    /// A keys statement that you have from before. An older one than this, or
    /// one that contradicts it, is refused
    #[arg(long, value_name = "FILE")]
    known_statement: Option<PathBuf>,
}

#[derive(Args)]
struct Log {
    /// The public key of the service, or several in one file. It must have
    /// come to you in a way you trust
    #[arg(long, value_name = "PEM")]
    service_key: PathBuf,
    /// Require that the receipt names this service (iss)
    #[arg(long, value_name = "NAME")]
    service_name: Option<String>,
}

/// The log that the user trusts, with these keys. With `states` its name is
/// known.
pub(crate) fn trusted_log(
    mut keys: Vec<PublicKey>,
    name: Option<&str>,
    states: Option<&KeyStates>,
) -> Result<TrustedLog, Failure> {
    let name = match states {
        Some(states) => Some(states.log_name(&keys, name)?),
        None => name,
    };
    let log = match (keys.pop(), keys.is_empty()) {
        (Some(only), true) => TrustedLog::with_key(only),
        (last, _) => {
            keys.extend(last);
            TrustedLog::with_keys(keys)
        }
    };
    Ok(match name {
        Some(name) => log.named(name),
        None => log,
    })
}

/// How to ask a service for a receipt, and what has to hold for it.
#[derive(Args)]
pub(crate) struct Asking {
    #[command(flatten)]
    service: Service,
    #[command(flatten)]
    log: Log,
    #[command(flatten)]
    states: StatesOptions,
    /// The longest time for all requests together, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Take a receipt whose signature is not post-quantum (ML-DSA, FIPS 204), as
    /// `verify` does with --allow-classical-signatures
    #[arg(long)]
    allow_classical_receipt: bool,
    #[command(flatten)]
    print: Print,
}

/// A service that can be asked, and what has to hold for its receipts.
pub(crate) struct Asked {
    pub(crate) client: Client,
    pub(crate) log: TrustedLog,
    pub(crate) limits: Limits,
    states: Option<KeyStates>,
    warnings: Vec<&'static str>,
}

#[derive(Args)]
#[command(after_help = AFTER_REGISTER)]
pub(crate) struct Register {
    #[command(flatten)]
    asking: Asking,
    /// Send nothing, and fetch the receipt from the location that an earlier
    /// run printed
    #[arg(long, value_name = "LOCATION")]
    resume: Option<String>,
    /// Ask for a receipt under this algorithm, of a service that has several
    /// keys. The key for it has to be in the file of --service-key
    #[arg(long, requires = "resume")]
    algorithm: Option<ReceiptAlgorithm>,
    /// The file for the receipt
    #[arg(long, value_name = "RECEIPT")]
    out: PathBuf,
    /// The statement
    statement: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ReceiptAlgorithm {
    Es256,
    Es384,
    Ed25519,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl From<ReceiptAlgorithm> for Algorithm {
    fn from(algorithm: ReceiptAlgorithm) -> Self {
        match algorithm {
            ReceiptAlgorithm::Es256 => Self::Es256,
            ReceiptAlgorithm::Es384 => Self::Es384,
            ReceiptAlgorithm::Ed25519 => Self::Ed25519,
            ReceiptAlgorithm::MlDsa65 => Self::MlDsa65,
            ReceiptAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

#[derive(Args)]
#[command(after_help = AFTER_VERIFY)]
pub(crate) struct Verify {
    /// The statement. It can be left out if the file of --proof or --list-proof has it
    #[arg(long, value_name = "FILE", required_unless_present_any = ["proof", "list_proof"])]
    statement: Option<PathBuf>,
    /// The proof that the file or digest is in a list of files, as list prove writes
    /// it. The statement about the list is in it
    #[arg(long, value_name = "PROOF", conflicts_with_all = ["statement", "allow_nonconforming"])]
    list_proof: Option<PathBuf>,
    /// The public key of the issuer. It must have come to you in a way you
    /// trust
    #[arg(
        long,
        value_name = "PEM",
        required_unless_present = "issuer_root",
        conflicts_with = "issuer_root"
    )]
    issuer_key: Option<PathBuf>,
    /// In place of the key: the certificate, or several in one file, under which
    /// the one in the statement has to be. It must have come to you in a way you
    /// trust
    #[arg(long, value_name = "PEM")]
    issuer_root: Option<PathBuf>,
    /// Require a certificate for this purpose, an object identifier such as
    /// 1.3.6.1.5.5.7.3.36. Can be repeated: one of them is enough
    #[arg(long, value_name = "OID", requires = "issuer_root")]
    issuer_purpose: Vec<KeyPurpose>,
    /// The file that the statement is about
    #[arg(long, value_name = "FILE")]
    file: Option<PathBuf>,
    /// The digest that the statement has to be about, in place of the file:
    /// sha-256:HEX, or with sha-384 or sha-512
    #[arg(long, value_name = "HASH:HEX", conflicts_with = "file")]
    digest: Option<GivenDigest>,
    /// The subject that the statement has to have, letter for letter, such as the
    /// name and version that you wanted. An old statement is a good one too
    #[arg(long, value_name = "TEXT")]
    subject: Option<String>,
    #[command(flatten)]
    receipts: ReceiptOptions,
    #[command(flatten)]
    proof: ProofOptions,
    /// Let signatures count that are not post-quantum (ML-DSA, FIPS 204), of
    /// the issuer and of services
    #[arg(long)]
    allow_classical_signatures: bool,
    /// Take a statement that breaks a rule of RFC 9943, such as one without a
    /// subject, or with its time in a CBOR tag. The output names the rule
    #[arg(long, conflicts_with = "issuer_root")]
    allow_nonconforming: bool,
    /// Does nothing. It asked for ML-DSA (FIPS 204) in 0.1.0, which is the default now
    #[arg(long, conflicts_with = "allow_classical_signatures")]
    require_post_quantum: bool,
    #[command(flatten)]
    print: Print,
}

#[derive(Args)]
pub(crate) struct Inspect {
    /// A statement, a receipt or a public key
    file: PathBuf,
}

impl Command {
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Keygen(_) => "keygen",
            Self::Sign(_) => "sign",
            Self::FetchKeys(_) => "fetch-keys",
            Self::Register(_) => "register",
            Self::FetchEntry(_) => "fetch-entry",
            Self::Find(_) => "find",
            Self::FetchProof(_) => "fetch-proof",
            Self::FetchWitnessPolicy(_) => "fetch-witness-policy",
            Self::Attach(_) => "attach",
            Self::Verify(_) => "verify",
            Self::List(command) => command.name(),
            Self::Inspect(_) => "inspect",
            #[cfg(feature = "mcp")]
            Self::Mcp(_) => "mcp",
        }
    }

    /// How it prints what it found.
    pub(crate) const fn form(&self) -> Form {
        match self {
            Self::Register(options) => options.asking.form(),
            Self::FetchEntry(options) => options.asking.form(),
            Self::Find(options) => options.print.form(),
            Self::Verify(options) => options.print.form(),
            Self::List(command) => command.form(),
            _ => Form::Json,
        }
    }

    pub(crate) fn run(&self) -> Result<Members, Failure> {
        match self {
            Self::Keygen(options) => keygen(options),
            Self::Sign(options) => sign(options),
            Self::FetchKeys(options) => fetch_keys(options),
            Self::Register(options) => register(options),
            Self::FetchEntry(options) => entry::fetch(options),
            Self::Find(options) => find::find(options),
            Self::FetchProof(options) => proof::fetch(options),
            Self::FetchWitnessPolicy(options) => proof::fetch_policy(options),
            Self::Attach(options) => attach::attach(options),
            Self::Verify(options) => verify(options),
            Self::List(command) => command.run(),
            Self::Inspect(options) => inspect(options),
            #[cfg(feature = "mcp")]
            Self::Mcp(options) => crate::mcp::run(options),
        }
    }
}

fn keygen(options: &Keygen) -> Result<Members, Failure> {
    let mut public_path = options.out.clone().into_os_string();
    public_path.push(".pub");
    let public_path = PathBuf::from(public_path);
    // Both files are there before a key is made. If anything fails, neither is
    // left behind.
    let mut private_file = NewFile::create_private(&options.out)?;
    let mut public_file = NewFile::create(&public_path)?;

    let key_type = match options.algorithm {
        NewKey::MlDsa65 => KeyType::MlDsa65,
        NewKey::MlDsa87 => KeyType::MlDsa87,
        NewKey::Es256 => KeyType::P256,
    };
    let no_key = |error| Failure::input("the key", error);
    let key = SigningKey::generate(key_type).map_err(no_key)?;
    let pem = key.to_pkcs8_pem().map_err(no_key)?;
    public_file.write(key.public_key().to_pem().as_bytes())?;
    private_file.write(pem.as_str().as_bytes())?;
    public_file.keep()?;
    private_file.keep()?;
    Ok(members(json!({
        "private_key": shown(&options.out),
        "public_key": shown(&public_path),
        "key": key_to_json(key.public_key()),
        "warnings": key_warnings(key.public_key()),
    })))
}

/// What to say about a key with which somebody will sign.
pub(crate) fn key_warnings(key: &PublicKey) -> Vec<&'static str> {
    if key.key_type().is_post_quantum() { Vec::new() } else { vec![CLASSICAL_KEY] }
}

fn sign(options: &Sign) -> Result<Members, Failure> {
    crate::subject::check(&options.subject, options.allow_personal_subject)?;
    let key = options.key.open(files::read_private_key, files::read_public_key)?;
    let algorithm = signing_algorithm(key.public_key())?;
    let digest = match (&options.digest, &options.file) {
        (Some(digest), _) => digest.clone(),
        (None, Some(file)) => {
            let hash = options.hash.into();
            GivenDigest { hash, bytes: files::digest(file, hash)? }
        }
        (None, None) => return Err(Failure::new(Exit::Input, "file", "there is no file")),
    };
    let (issuer, subject) = (options.issuer.as_str(), options.subject.as_str());
    let mut draft = draft_about(issuer, subject, &digest, options.content_type.as_deref())?;
    let mut warnings = key_warnings(key.public_key());
    warnings.extend(crate::subject::time_warning(subject));
    let certificates = options.certificates.as_deref();
    draft = named(draft, key.public_key(), certificates, issuer, &mut warnings)?;
    let (bytes, statement) = signed_statement(draft, &key, algorithm)?;
    let mut file = NewFile::create(&options.out)?;
    file.write(&bytes)?;
    file.keep()?;

    warnings.extend(options.digest.iter().flat_map(|digest| digest.warnings(digest::TO_SIGN)));
    let mut out = statement_to_json(statement.cose());
    out.insert("statement".to_owned(), shown(&options.out));
    out.insert("key".to_owned(), key_to_json(key.public_key()));
    out.insert("warnings".to_owned(), json!(warnings));
    Ok(out)
}

/// The draft with the key by which a reader finds the issuer, or with the certificates
/// for it.
pub(crate) fn named(
    draft: Draft,
    key: &PublicKey,
    certificates: Option<&Path>,
    issuer: &str,
    warnings: &mut Vec<&'static str>,
) -> Result<Draft, Failure> {
    let Some(path) = certificates else { return Ok(draft.key(key)) };
    let (certificates, more) = read_own_certificates(path, issuer, key)?;
    warnings.extend(more);
    Ok(draft.certificates(certificates))
}

/// The certificates of the user, for `key`, and what there is to say about them.
pub(crate) fn read_own_certificates(
    path: &Path,
    issuer: &str,
    key: &PublicKey,
) -> Result<(Vec<Vec<u8>>, Vec<&'static str>), Failure> {
    let certificates = files::read_certificates(path)?;
    let name = path.display().to_string();
    let own = certificate::key(&certificates[0]).map_err(|error| Failure::input(&name, error))?;
    if own != *key {
        let message = format!("the first certificate in {name} is not one for your key");
        return Err(Failure::new(Exit::Input, "key", message));
    }
    let mut warnings = Vec::new();
    if !certificate::names(&certificates[0], issuer) {
        warnings.push(NOT_IN_CERTIFICATE);
    }
    if !certificates.iter().all(|found| certificate::is_post_quantum(found)) {
        warnings.push(CLASSICAL_CERTIFICATE);
    }
    Ok((certificates, warnings))
}

/// The algorithm by which a key of this type signs statements.
pub(crate) fn signing_algorithm(key: &PublicKey) -> Result<Algorithm, Failure> {
    Ok(match key.key_type() {
        KeyType::P256 => Algorithm::Es256,
        KeyType::P384 => Algorithm::Es384,
        KeyType::Ed25519 => Algorithm::Ed25519,
        KeyType::MlDsa65 => Algorithm::MlDsa65,
        KeyType::MlDsa87 => Algorithm::MlDsa87,
        _ => {
            let message = "a key of this type signs no statements";
            return Err(Failure::new(Exit::Input, "unsupported", message));
        }
    })
}

/// Whether a content type has the parameter of a list of files, `scitt-list`, however
/// it is written.
fn is_of_a_list(content_type: &str) -> bool {
    let mut parameters = content_type.split(';').skip(1);
    parameters.any(|parameter| {
        let name = parameter.split('=').next().unwrap_or_default();
        let name = name.trim_matches(|c: char| c.is_whitespace() || c == '"');
        name.eq_ignore_ascii_case("scitt-list")
    })
}

/// The time in seconds since 1970, by the clock of this machine.
pub(crate) fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(now.as_secs()).unwrap_or(i64::MAX)
}

/// A statement about `digest`, of now, without the key of the issuer.
pub(crate) fn draft_about(
    issuer: &str,
    subject: &str,
    digest: &GivenDigest,
    content_type: Option<&str>,
) -> Result<Draft, Failure> {
    if content_type.is_some_and(is_of_a_list) {
        let message = "the content type with scitt-list is kept for lists of files: list sign \
                       signs those, and no other file is signed with it";
        return Err(Failure::new(Exit::Input, "content-type", message));
    }
    let draft = Draft::hash_envelope(issuer, subject, digest.hash, &digest.bytes)
        .map_err(|error| Failure::input("the statement", error))?
        .issued_at(now());
    Ok(match content_type {
        Some(content_type) => draft.preimage_content_type(content_type),
        None => draft,
    })
}

/// The signed statement, as bytes and read again.
pub(crate) fn signed_statement(
    draft: Draft,
    key: &Key,
    algorithm: Algorithm,
) -> Result<(Vec<u8>, Statement), Failure> {
    let wrong = |error| Failure::input("the statement", error);
    let unsigned = draft.prepare(algorithm).map_err(wrong)?;
    let bytes = unsigned.sign_with(key)?;
    let statement = check_own(&bytes)?;
    Ok((bytes, statement))
}

/// Checks that `draft` can be registered once it is signed, without the key.
#[cfg(feature = "mcp")]
pub(crate) fn check_draft(draft: Draft, algorithm: Algorithm) -> Result<(), Failure> {
    /// Of all algorithms of [`signing_algorithm`]. `finish` takes no other length
    /// than that of its own.
    const SIGNATURE_LENS: [usize; 4] = [64, 96, 3309, 4627];
    let wrong = |error| Failure::input("the statement", error);
    let unsigned = draft.prepare(algorithm).map_err(wrong)?;
    let mut made = SIGNATURE_LENS.iter().map(|len| unsigned.finish(&vec![0; *len]));
    let bytes = made.find(Result::is_ok).unwrap_or_else(|| unsigned.finish(&[]));
    check_own(&bytes.map_err(wrong)?).map(drop)
}

/// Reads a statement of the user again.
fn check_own(bytes: &[u8]) -> Result<Statement, Failure> {
    let statement =
        Statement::read(bytes).map_err(|error| Failure::input("the statement", error))?;
    // The rules by which `register` will send it.
    HashOnlyProfile::default().check(&statement).map_err(|error| {
        let message = format!("the statement was not written: it breaks the rule {error}");
        Failure::new(Exit::Input, error.as_str(), message)
    })?;
    Ok(statement)
}

fn fetch_keys(options: &FetchKeys) -> Result<Members, Failure> {
    const NOT_CHECKED: &str = "These keys were NOT checked. Whoever could forge a receipt could \
        also have sent them. Compare each thumbprint with one that the operator of the service \
        gave you another way, before you use the file as --service-key.";
    const NO_ML_DSA: &str = "This service has no ML-DSA-65 or ML-DSA-87 key (FIPS 204), so it can \
        give no post-quantum receipt. register refuses it without --allow-classical-receipt.";
    const NO_STATEMENT: &str = "This service gave no keys statement, so it is not known whether \
        one of these keys is retired or withdrawn.";
    let known = options.known_statement.as_deref().map(KeysStatement::from_file).transpose()?;
    let client = options.service.client(false, Vec::new())?;
    let mut statement_path = options.out.clone().into_os_string();
    statement_path.push(".keys-statement");
    let statement_path = PathBuf::from(statement_path);
    let mut file = NewFile::create(&options.out)?;
    let mut statement_file = NewFile::create(&statement_path)?;
    let warned = |failure: Failure| failure.with("warnings", json!(options.service.warnings()));
    let fetched = client.fetch_keys().map_err(|error| warned(error.into()))?;
    let keys = fetched.untrusted();
    if keys.is_empty() {
        let message = "the service has no key of a type that this program knows";
        let failure = Failure::new(Exit::Protocol, "no-keys", message);
        return Err(warned(failure).with("skipped", fetched.skipped()));
    }
    // The keys come first: a service that changes them in between has all of
    // them in the statement.
    let (statement, newness) = fetch_statement(&client, known.as_ref()).map_err(warned)?;
    let state = |key: &PublicKey| statement.as_ref()?.state(&key.thumbprint());
    let (keys, left_out): (Vec<&PublicKey>, Vec<&PublicKey>) = keys.iter().partition(|key| {
        statement.is_none() || matches!(state(key), Some(State::Active | State::Retired))
    });
    if keys.is_empty() {
        let message = "the keys statement of the service calls none of its keys active or retired";
        return Err(warned(Failure::new(Exit::Protocol, "no-keys", message)));
    }
    let to_text = |text: &&str| (*text).to_owned();
    let mut warnings: Vec<String> = options.service.warnings().iter().map(to_text).collect();
    warnings.push(NOT_CHECKED.to_owned());
    if !keys.iter().any(|key| signs_post_quantum_receipts(key)) {
        warnings.push(NO_ML_DSA.to_owned());
    }
    match statement {
        None => warnings.push(NO_STATEMENT.to_owned()),
        Some(_) => warnings.extend(keys::warnings(false, newness).iter().map(to_text)),
    }
    for key in &left_out {
        let why = state(key).and_then(keys::doubt);
        let why = why.map_or("The keys statement does not name it".to_owned(), |doubt| {
            format!("The service says that {doubt}")
        });
        warnings.push(format!("The key {} is NOT in the file. {why}", hex(&key.thumbprint())));
    }

    // Both are on the disk before one of them stays.
    let pem: String = keys.iter().map(|key| key.to_pem()).collect();
    file.write(pem.as_bytes()).map_err(warned)?;
    if let Some(statement) = &statement {
        statement_file.write(statement.as_bytes()).map_err(warned)?;
        file.keep_both(statement_file).map_err(warned)?;
    } else {
        file.keep().map_err(warned)?;
    }
    let to_json = |keys: &[&PublicKey]| keys.iter().map(|key| key_to_json(key)).collect::<Value>();
    Ok(members(json!({
        "checked": false,
        "warnings": warnings,
        "service_key": shown(&options.out),
        "keys": to_json(&keys),
        "left_out": to_json(&left_out),
        "skipped": fetched.skipped(),
        "keys_statement_file": statement.as_ref().map(|_| shown(&statement_path)),
        "keys_statement": statement.as_ref().map(|found| found.to_json(false, newness)),
    })))
}

/// The statement of the service about its keys, if it has one, and how new it
/// is. It is no older than `known`, and does not contradict it.
fn fetch_statement(
    client: &Client,
    known: Option<&KeysStatement>,
) -> Result<(Option<KeysStatement>, Newness), Failure> {
    let Some(bytes) = client.fetch_keys_statement()? else {
        let Some(known) = known else { return Ok((None, Newness::Unknown)) };
        let message = format!(
            "the service gave no keys statement, and you have its number {}. That can hide what \
             was withdrawn since",
            known.number()
        );
        return Err(Failure::new(Exit::Protocol, "no-keys-statement", message));
    };
    let statement = KeysStatement::read(bytes).map_err(|rule| {
        let message = format!("the service sent a keys statement that breaks a rule: {rule}");
        Failure::new(Exit::Protocol, "keys-statement", message)
    })?;
    let newness = statement.compare(known)?;
    Ok((Some(statement), newness))
}

impl Asking {
    pub(crate) const fn form(&self) -> Form {
        self.print.form()
    }

    /// Reads the keys and the statement about them. Nothing is sent yet.
    pub(crate) fn open(&self) -> Result<Asked, Failure> {
        let states = self.states.read().map_err(Failure::nothing_sent)?;
        let log = files::read_public_keys(&self.log.service_key)
            .and_then(|keys| trusted_log(keys, self.log.service_name.as_deref(), states.as_ref()))
            .map_err(Failure::nothing_sent)?;
        let withdrawn = states.as_ref().map(KeyStates::withdrawn_keys).unwrap_or_default();
        let client = self.service.client(self.allow_classical_receipt, withdrawn)?;
        let mut limits = Limits::default();
        limits.deadline = Duration::from_secs(self.timeout);
        let mut warnings = self.service.warnings();
        warnings.extend(states.iter().flat_map(KeyStates::warnings));
        Ok(Asked { client, log, limits, states, warnings })
    }
}

impl Asked {
    /// The failure with the warnings of this call.
    pub(crate) fn warned(&self, failure: Failure) -> Failure {
        failure.with("warnings", json!(self.warnings))
    }

    /// Checks the receipt that came for `statement`, and only then saves it with
    /// `save`. The members `own` say what is saved.
    pub(crate) fn settle(
        &self,
        ended: Result<Registered, Error>,
        statement: &Statement,
        mut own: Members,
        save: impl FnOnce(&[u8]) -> Result<(), Failure>,
    ) -> Result<Members, Failure> {
        let entry = statement.cose().entry();
        let states = self.states.as_ref();
        let (registered, failure) = match ended {
            Ok(registered) => (registered, None),
            Err(Error::ClassicalReceipt { registered, cause }) => {
                let error = Error::ClassicalReceipt { registered: registered.clone(), cause };
                (registered, Some(Failure::from(error)))
            }
            Err(error) => {
                let not_saved = matches!(error, Error::Receipt { .. } | Error::WithdrawnKey { .. });
                let withdrawn = match &error {
                    Error::WithdrawnKey { key, .. } => states.map(|states| (states, *key)),
                    _ => None,
                };
                let mut failure = self.warned(Failure::from(error)).with("entry", hex(&entry));
                if let Some((states, key)) = withdrawn {
                    failure = in_doubt(failure, states, &key)
                        .with("withdrawn_key", hex(&key))
                        .with("key_state", states.state_to_json(&key));
                }
                return Err(if not_saved { failure.with("saved", false) } else { failure });
            }
        };

        let wrong = |error| self.warned(Failure::check("the receipt", error));
        let receipt = Receipt::read(registered.receipt()).map_err(wrong)?;
        let receipt = receipt.verify(&entry, &self.log).map_err(wrong)?;
        // The statement is registered, and the receipt can be fetched again.
        save(registered.receipt()).map_err(|failure| {
            self.warned(failure)
                .with("saved", false)
                .with("entry", hex(&entry))
                .with("location", registered.location())
        })?;

        let not_named = states.and_then(|found| found.not_named(&receipt.key().thumbprint()));
        let warnings = self.warnings.iter().copied().chain(not_named).map(str::to_owned);
        let mut warnings: Vec<String> = warnings.collect();
        let mut claims = Claims::default();
        claims.not_proven("issuer-signature", "Not checked here: verify does it.");
        let registration = Registration::from(&receipt);
        warnings.extend(receipts::warnings(&registration));
        claims.registered(&registration, Some(statement.subject()));
        claims.key_state(states, receipt.key());
        claims.signed(Part::Receipt, receipt.algorithm());
        let mut out = claims.into_members();
        out.append(&mut own);
        out.insert("entry".to_owned(), hex(&entry).into());
        out.insert("location".to_owned(), registered.location().into());
        out.insert("service".to_owned(), registration.to_json(states));
        out.insert("keys_statement".to_owned(), states.map(KeyStates::to_json).into());
        out.insert("warnings".to_owned(), json!(warnings));
        match failure {
            None => Ok(out),
            Some(mut failure) => {
                failure.members.append(&mut out);
                Err(failure.with("saved", true))
            }
        }
    }
}

fn register(options: &Register) -> Result<Members, Failure> {
    let mut asked = options.asking.open()?;
    let bytes = files::read(&options.statement, statement::MAX_LEN)?;
    // Before the request, so that a registration does not end without a place
    // for its receipt.
    let mut file = NewFile::create(&options.out)?;
    let statement = Statement::read(&bytes)
        .map_err(|error| Failure::input(&options.statement.display().to_string(), error))?;
    // With --resume nothing is sent.
    if options.resume.is_none() {
        asked.warnings.extend(crate::subject::warnings(statement.subject()));
    }
    let Asked { client, log, limits, .. } = &asked;
    let ended = match (&options.resume, options.algorithm) {
        (None, _) => client.register(bytes, log, limits),
        (Some(location), None) => client.resume(&bytes, location, log, limits),
        (Some(location), Some(algorithm)) => {
            client.resume_with_algorithm(&bytes, location, algorithm.into(), log, limits)
        }
    };
    let own = members(json!({ "receipt": shown(&options.out) }));
    asked.settle(ended, &statement, own, |receipt| {
        file.write(receipt)?;
        file.keep()
    })
}

/// Reads a statement, with `name` for people. The second part is the statement,
/// or the rule of RFC 9943 that it breaks, if the user allows that.
fn read_statement(
    name: &str,
    bytes: &[u8],
    allow_nonconforming: bool,
) -> Result<(CoseStatement, Result<Statement, scitt::Error>), Failure> {
    let error = match Statement::read(bytes) {
        Ok(statement) => return Ok((statement.cose().clone(), Ok(statement))),
        Err(error) => error,
    };
    match CoseStatement::read(bytes) {
        // A receipt is signed by a log, and says nothing of an issuer.
        Ok(cose) if !Source::is_receipt(&cose) => {
            if allow_nonconforming {
                return Ok((cose, Err(error)));
            }
            let hint = "--allow-nonconforming checks the signature all the same";
            Err(Failure::input(name, error).and(hint))
        }
        _ => Err(Failure::input(name, error)),
    }
}

/// The statement of `verify`: from its own file, or from one of the proofs.
fn statement_of(
    options: &Verify,
    proof: Option<&ProofFile>,
    listed: Option<&ListProof>,
) -> Result<(CoseStatement, Result<Statement, scitt::Error>), Failure> {
    let nonconforming = options.allow_nonconforming;
    if let (Some(listed), Some(path)) = (listed, &options.list_proof) {
        if options.file.is_none() && options.digest.is_none() {
            let message = "--list-proof needs the file that it is for: --file, or --digest";
            return Err(Failure::new(Exit::Input, "file", message));
        }
        let name = format!("the statement in {}", path.display());
        return read_statement(&name, listed.statement(), nonconforming);
    }
    match (&options.statement, proof) {
        (Some(path), _) => {
            let bytes = files::read(path, statement::MAX_LEN)?;
            read_statement(&path.display().to_string(), &bytes, nonconforming)
        }
        (None, Some(proof)) => read_statement(&proof.name(), proof.statement()?, nonconforming),
        (None, None) => Err(Failure::new(Exit::Input, "file", "there is no statement")),
    }
}

fn verify(options: &Verify) -> Result<Members, Failure> {
    const NO_KEY: &str = "The statement has receipts, and none was checked: with --service-key you \
        say which service you trust.";
    const DEFAULT: &str = "--require-post-quantum does nothing: it is the default now, and a later \
        version will not have the option.";
    let proof = options.proof.read()?;
    let listed = options.list_proof.as_deref().map(list::read_proof).transpose()?;
    let (statement, conforming) = statement_of(options, proof.as_ref(), listed.as_ref())?;
    let broken = conforming.as_ref().err().copied();
    let roots = options.issuer_root.as_deref();
    let issuer = Issuer::read(options.issuer_key.as_deref(), roots, &options.issuer_purpose)?;
    let services = options.receipts.trust.services()?;
    let sources = options.receipts.sources(&statement)?;

    let mut warnings: Vec<String> = Vec::new();
    if options.require_post_quantum {
        warnings.push(DEFAULT.to_owned());
    }
    if let Some(rule) = broken {
        warnings.push(format!("The statement breaks a rule of RFC 9943: {rule}"));
    }
    warnings.extend(
        options
            .digest
            .iter()
            .flat_map(|digest| digest.warnings(digest::TO_COMPARE))
            .map(str::to_owned),
    );
    let states = || services.iter().filter_map(|service| service.states.as_ref());
    for warning in states().flat_map(KeyStates::warnings).map(str::to_owned) {
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    if services.is_empty() && !sources.is_empty() {
        warnings.push(NO_KEY.to_owned());
    }

    let digest_of_file;
    let compared = match (&options.file, &options.digest) {
        (Some(path), _) => {
            digest_of_file = |hash| files::digest(path, hash);
            Compared::File(&digest_of_file, path)
        }
        (None, Some(digest)) => Compared::Digest(digest),
        (None, None) => Compared::Nothing,
    };
    let question = Question {
        statement: &statement,
        conforming: conforming.as_ref().map_err(|rule| *rule),
        issuer: &issuer,
        subject: options.subject.as_deref(),
        compared,
        services: &services,
        sources: &sources,
        proof: proof.as_ref(),
        listed: listed.as_ref(),
        // A list has lines from its issuer alone: only a receipt says since when.
        required: options.receipts.trust.required().max(usize::from(listed.is_some())),
        allow_classical: options.allow_classical_signatures,
    };
    let Findings { checked, proven, claims, certificates: mut out, ended } = question.answer();
    if let Some(checked) = checked {
        for receipt in &checked {
            let not_named = receipt.found.as_ref().and_then(|found| {
                found.service.states.as_ref()?.not_named(&found.registration.key.thumbprint())
            });
            warnings.extend(not_named.map(str::to_owned));
            warnings.extend(receipt.registration().into_iter().flat_map(receipts::warnings));
        }
        if let Some(proven) = &proven {
            warnings.extend(proven.warnings().map(str::to_owned));
        }
        let receipts = sources.iter().zip(&checked).enumerate();
        let receipts = receipts.map(|(at, (source, checked))| source.to_json(at + 1, checked));
        out.append(&mut statement_to_json(&statement));
        // `signatures` says it of each. Here it would look like the answer for
        // all of them.
        out.remove("post_quantum");
        out.insert("receipts".to_owned(), receipts.collect());
        out.insert("proof".to_owned(), proven.as_ref().map(Proven::to_json).into());
    }
    out.append(&mut claims.into_members());
    out.insert("conforming".to_owned(), broken.is_none().into());
    out.insert("keys_statements".to_owned(), states().map(KeyStates::to_json).collect());
    out.insert("warnings".to_owned(), json!(warnings));
    match ended {
        Ok(()) => Ok(out),
        // What was proven before the failure stays true, and is said.
        Err(mut failure) => {
            failure.members = out;
            Err(failure)
        }
    }
}

/// What a file or digest that was given is compared with.
pub(crate) enum Compared<'a> {
    Nothing,
    /// What reads the file and gives its digest, and its name for messages. It is
    /// called only after the signature of the issuer was checked.
    File(&'a dyn Fn(HashAlgorithm) -> Result<Vec<u8>, Failure>, &'a Path),
    Digest(&'a GivenDigest),
}

/// A statement, and all that the user trusts and asks for.
pub(crate) struct Question<'a> {
    pub(crate) statement: &'a CoseStatement,
    /// The same by the rules of RFC 9943, or the rule that it breaks, if the user
    /// allows that.
    pub(crate) conforming: Result<&'a Statement, scitt::Error>,
    pub(crate) issuer: &'a Issuer,
    /// The subject that the statement has to have, if the user gave one.
    pub(crate) subject: Option<&'a str>,
    pub(crate) compared: Compared<'a>,
    pub(crate) services: &'a [receipts::Service],
    pub(crate) sources: &'a [Source],
    pub(crate) proof: Option<&'a ProofFile>,
    /// The way from the file or digest to the statement, if that is about a list.
    pub(crate) listed: Option<&'a ListProof>,
    /// How many services have to have registered it.
    pub(crate) required: usize,
    pub(crate) allow_classical: bool,
}

pub(crate) struct Findings<'a> {
    /// What came out for each receipt. `None` if a check of the statement itself
    /// failed.
    pub(crate) checked: Option<Vec<Checked<'a>>>,
    /// What came out for the proof, if there is one and the statement was
    /// checked.
    pub(crate) proven: Option<Proven<'a>>,
    pub(crate) claims: Claims,
    /// The key of the issuer, and its certificates, if they were checked.
    pub(crate) certificates: Members,
    pub(crate) ended: Result<(), Failure>,
}

impl<'a> Question<'a> {
    pub(crate) fn answer(self) -> Findings<'a> {
        let (mut claims, mut certificates) = (Claims::default(), Members::new());
        let allowed = self.allow_classical;
        let entry = self.statement.entry();
        let check = |source: &Source| source.check(&entry, self.services, allowed);
        let checked: Vec<Checked<'a>> = self.sources.iter().map(check).collect();
        // Certificates have to be valid when the statement was registered.
        let registered = checked.iter().filter_map(Checked::registered_at).min();
        let out = &mut certificates;
        let signed = match self.conforming {
            Ok(statement) => self.issuer.check(statement, registered, allowed, &mut claims, out),
            Err(_) => self.issuer.check_cose(self.statement, allowed, &mut claims, out),
        };
        let signed = signed.and_then(|signed| check_statement(&self, &signed, &mut claims, out));
        if let Err(failure) = signed {
            return Findings {
                checked: None,
                proven: None,
                claims,
                certificates,
                ended: Err(failure),
            };
        }
        if self.sources.is_empty() {
            claims.not_proven("registered", "No receipt was given, so none was checked.");
        }
        let subject = subject_of(self.statement);
        let proven = self.proof.map(|proof| proof.check(&entry, allowed));
        for (at, receipt) in checked.iter().enumerate() {
            claims.receipt = Some(at + 1);
            claims.of_receipt(receipt, subject, receipt.is_settled_by(proven.as_ref()));
        }
        claims.receipt = None;
        if let Some(proven) = &proven {
            proven.claim(&mut claims);
        }
        let ended = verdict(&self, &checked, proven.as_ref(), &claims);
        Findings { checked: Some(checked), proven, claims, certificates, ended }
    }
}

/// Whether what is proven is what the user asked for. A check that failed counts
/// more than one that could not be made, and that more than a classical
/// signature.
fn verdict(
    question: &Question<'_>,
    checked: &[Checked<'_>],
    proven: Option<&Proven<'_>>,
    claims: &Claims,
) -> Result<(), Failure> {
    let (required, sources) = (question.required, question.sources);
    let of_receipt = |at: usize| match sources.len() {
        1 => "the receipt".to_owned(),
        count => format!("receipt {} of {count}", at + 1),
    };
    let services = |counts: &dyn Fn(&Outcome) -> bool| {
        let counted = checked
            .iter()
            .filter(|receipt| counts(&receipt.outcome) || receipt.is_settled_by(proven));
        receipts::services_in(counted.filter_map(|receipt| receipt.found.as_ref()))
    };
    // Without a service that the user trusts, nothing was asked about receipts.
    if required > 0 {
        for (at, receipt) in checked.iter().enumerate() {
            if let Outcome::Invalid(error) = receipt.outcome {
                return Err(Failure::check(&of_receipt(at), error));
            }
        }
    }
    proven.map_or(Ok(()), Proven::fault)?;
    let registered = services(&|outcome| matches!(outcome, Outcome::Registered));
    let with_classical =
        services(&|outcome| matches!(outcome, Outcome::Registered | Outcome::Classical));
    if with_classical >= required {
        let needed = |part: Part| part != Part::Receipt || registered < required;
        let classical = claims.classical(needed);
        if classical.is_empty() || question.allow_classical {
            return Ok(());
        }
        let message = format!(
            "every check passed, and not post-quantum (ML-DSA, FIPS 204): {classical}. \
             --allow-classical-signatures lets such a signature count"
        );
        return Err(Failure::new(Exit::Classical, "classical-signature", message));
    }
    if services(&|_| true) >= required {
        let withdrawn =
            checked.iter().filter(|receipt| matches!(receipt.outcome, Outcome::Withdrawn));
        let message = "every signature verifies, but the registration rests on a withdrawn key \
                       alone, so it is not proven";
        let failure = Failure::new(Exit::WithdrawnKey, "withdrawn-key", message);
        let failure = withdrawn.filter_map(|receipt| receipt.found.as_ref()).fold(
            failure,
            |failure, found| match &found.service.states {
                Some(states) => in_doubt(failure, states, &found.registration.key.thumbprint()),
                None => failure,
            },
        );
        return Err(failure.and(
            "A fresh receipt settles it: register --resume asks for one. So does a proof that \
             witnesses signed before the key was in doubt",
        ));
    }
    if let [Checked { outcome: Outcome::NoKey(Some(error)), .. }] = checked {
        return Err(Failure::check("the receipt", *error));
    }
    let message = match (sources.len(), required) {
        (0, _) => "there is no receipt, neither in the statement nor in a file".to_owned(),
        (_, 1) => {
            "no receipt is one that this version can check, of a service that you gave".to_owned()
        }
        _ => format!(
            "{registered} of the services that you gave registered the statement, and {required} \
             are required"
        ),
    };
    Err(Failure::new(Exit::Check, "not-registered", message))
}

/// `failure`, with what `states` says of the withdrawn key on which a receipt
/// rests.
fn in_doubt(failure: Failure, states: &KeyStates, key: &[u8; 32]) -> Failure {
    let doubt = states.doubt(key).unwrap_or_default();
    failure.and(&format!(
        "{doubt}. The time in the receipt is no evidence: whoever has the key writes that, too"
    ))
}

/// The subject that a statement names. One that breaks RFC 9943 can have none.
fn subject_of(statement: &CoseStatement) -> Option<&str> {
    match statement.claims()?.get(2) {
        Some(scitt::cbor::Value::Text(subject)) => Some(subject),
        _ => None,
    }
}

/// Checks the subject, and the file or digest, as far as they were given, for a
/// statement whose issuer is checked.
fn check_statement(
    question: &Question<'_>,
    signed: &Signed<'_>,
    claims: &mut Claims,
    out: &mut Members,
) -> Result<(), Failure> {
    claims.signed(Part::Statement, signed.algorithm);
    claims.not_proven("truth", "That what the issuer states is true.");
    if let Err(rule) = question.conforming {
        let text =
            format!("That this is a statement as RFC 9943 defines it. It breaks a rule: {rule}.");
        claims.not_proven("conforming", &text);
    }
    if let Some(given) = question.subject {
        let found = subject_of(question.statement);
        if found != Some(given) {
            let found =
                found.map_or_else(|| "has no subject".to_owned(), |it| format!("is about {it:?}"));
            let message = format!("the statement {found}, and not about {given:?}");
            return Err(Failure::new(Exit::Check, "subject", message));
        }
        claims.proven("wanted-subject", "The subject of the statement is the one that you gave.");
    } else {
        claims.not_proven("wanted-subject", "No subject was given, so none was compared.");
    }
    if let Some(proof) = question.listed {
        out.insert("list".to_owned(), check_listed(question, proof, signed, claims)?);
        return Ok(());
    }

    if let Compared::File(digest_of_file, path) = question.compared {
        let (hash, digest) = digest_of(signed)?;
        if digest_of_file(hash)? != digest {
            let message = format!("{} is not the file of this statement", path.display());
            return Err(Failure::new(Exit::Check, "file-digest", message));
        }
        claims.proven("file", "The file is, byte for byte, the one that the statement is about.");
        return Ok(());
    }
    if let Compared::Digest(given) = question.compared {
        let (hash, digest) = digest_of(signed)?;
        if hash != given.hash {
            let message = format!(
                "the statement has a {} digest, and you gave one of {}: they cannot be compared",
                hash_name(hash),
                hash_name(given.hash)
            );
            return Err(Failure::new(Exit::Check, "digest-algorithm", message));
        }
        if given.bytes != digest {
            let message = format!("{given} is not the digest in this statement");
            return Err(Failure::new(Exit::Check, "digest", message));
        }
        claims.proven("digest", "The statement is about the digest that you gave.");
        claims.not_proven("file", digest::TO_COMPARE);
        return Ok(());
    }
    claims.not_proven("file", "No file was given, so none was compared.");
    Ok(())
}

/// Checks that the file or digest is in the list that the statement is about, and says
/// where.
fn check_listed(
    question: &Question<'_>,
    proof: &ListProof,
    signed: &Signed<'_>,
    claims: &mut Claims,
) -> Result<Value, Failure> {
    let no_list = || Failure::new(Exit::Check, "header", "the statement is not about a list");
    let verified = signed.verified.as_ref().ok_or_else(no_list)?;
    let own = proof.line().digest();
    let another = |word, name: String| {
        let message = format!("{name} is not the file of this proof");
        Err(Failure::new(Exit::Check, word, message))
    };
    match question.compared {
        Compared::File(digest_of_file, path) => {
            if digest_of_file(HashAlgorithm::Sha256)? != own {
                return another("file-digest", path.display().to_string());
            }
        }
        Compared::Digest(given) if given.hash != HashAlgorithm::Sha256 => {
            let message = format!(
                "a list has sha-256 digests, and you gave one of {}: they cannot be compared",
                hash_name(given.hash)
            );
            return Err(Failure::new(Exit::Check, "digest-algorithm", message));
        }
        Compared::Digest(given) => {
            if given.bytes != own {
                return another("digest", given.to_string());
            }
        }
        Compared::Nothing => return another("file", "nothing".to_owned()),
    }
    let found = proof.check(own, verified).map_err(|error| Failure::check("the list", error))?;
    if let Compared::File(..) = question.compared {
        claims.proven(
            "file",
            "The file is, byte for byte, one of the list that the statement is about.",
        );
    } else {
        claims.proven(
            "digest",
            "The digest that you gave is in the list that the statement is about.",
        );
        claims.not_proven("file", digest::TO_COMPARE);
    }
    claims.not_proven(
        "whole-list",
        "That the list has every file that it should have. Its issuer can leave one out.",
    );
    Ok(json!({
        "series": found.list.series,
        "number": found.list.number,
        "closed_at": found.list.closed_at,
        "name": proof.line().name(),
        "line": found.place + 1,
        "lines": found.size,
    }))
}

/// The digest that a statement is about.
fn digest_of<'a>(signed: &Signed<'a>) -> Result<(HashAlgorithm, &'a [u8]), Failure> {
    let envelope =
        signed.envelope.map_err(|error| Failure::check("the digest in the statement", error))?;
    envelope.ok_or_else(|| {
        let message = "the statement holds content of its own, and no digest of a file";
        Failure::new(Exit::Check, "content-payload", message)
    })
}

/// What is proven and what is not, each with a word for programs.
#[derive(Default)]
pub(crate) struct Claims {
    proven: Vec<Value>,
    not_proven: Vec<Value>,
    /// The signatures that verify.
    signatures: Vec<Signature>,
    /// Whether a certificate is signed with a classical algorithm.
    pub(crate) classical_path: bool,
    /// The number of the receipt that the next claims are about, from 1.
    receipt: Option<usize>,
}

struct Signature {
    part: Part,
    algorithm: &'static str,
    /// The COSE number, for a COSE signature.
    number: Option<i64>,
    post_quantum: bool,
    /// The number of the receipt that it is on.
    receipt: Option<usize>,
    /// Who signed the checkpoint.
    by: Option<String>,
    /// Others on the same checkpoint are enough without it.
    is_spare: bool,
}

impl Signature {
    fn to_json(&self) -> Value {
        let mut out = json!({
            "part": self.part.as_str(),
            "algorithm": self.algorithm,
            "post_quantum": self.post_quantum,
        });
        if let Some(number) = self.number {
            out["number"] = json!(number);
        }
        if let Some(receipt) = self.receipt {
            out["receipt"] = json!(receipt);
        }
        if let Some(by) = &self.by {
            out["by"] = json!(by);
        }
        out
    }
}

impl Claims {
    pub(crate) fn proven(&mut self, what: &str, text: &str) {
        let claim = self.claim(what, text);
        self.proven.push(claim);
    }

    pub(crate) fn not_proven(&mut self, what: &str, text: &str) {
        let claim = self.claim(what, text);
        self.not_proven.push(claim);
    }

    fn claim(&self, what: &str, text: &str) -> Value {
        match self.receipt {
            None => json!({ "what": what, "text": text }),
            Some(receipt) => json!({ "what": what, "text": text, "receipt": receipt }),
        }
    }

    /// Notes a signature that verifies, and what it cannot stand.
    fn signed(&mut self, part: Part, algorithm: Algorithm) {
        self.add_signature(Signature {
            part,
            algorithm: algorithm_name(algorithm),
            number: Some(algorithm.number()),
            post_quantum: algorithm.is_post_quantum(),
            receipt: self.receipt,
            by: None,
            is_spare: false,
        });
    }

    /// A signature of a checkpoint. `is_spare`: others are enough without it.
    pub(crate) fn signed_checkpoint(&mut self, part: Part, by: &KeyLine, is_spare: bool) {
        self.add_signature(Signature {
            part,
            algorithm: checkpoint_algorithm(by.signature_type()),
            number: None,
            post_quantum: by.signature_type().is_post_quantum(),
            receipt: None,
            by: Some(by.name().to_owned()),
            is_spare,
        });
    }

    fn add_signature(&mut self, signature: Signature) {
        let (part, name) = (signature.part, signature.algorithm);
        if !(signature.post_quantum || signature.is_spare) {
            self.not_proven(
                "post-quantum",
                &format!(
                    "That the signature of the {part} holds once there are large quantum \
                     computers: {name} is classical, not ML-DSA (FIPS 204)."
                ),
            );
        }
        self.signatures.push(signature);
    }

    /// The classical signatures of the parts that are `needed`, with their
    /// algorithms, for people.
    fn classical(&self, needed: impl Fn(Part) -> bool) -> String {
        let classical = |signature: &&Signature| {
            needed(signature.part) && !(signature.post_quantum || signature.is_spare)
        };
        let named = self.signatures.iter().filter(classical);
        let named = named.map(|found| format!("{} ({})", found.part, found.algorithm));
        let path = self.classical_path.then(|| Part::Certificates.to_string());
        named.chain(path).collect::<Vec<_>>().join(", ")
    }

    /// What a receipt shows and does not show, for a statement with this
    /// subject.
    /// `settled`: a proof takes the place of a receipt under a withdrawn key.
    fn of_receipt(&mut self, receipt: &Checked<'_>, subject: Option<&str>, settled: bool) {
        const WHAT: &str = "registered";
        const NOT: &str = "That a service registered the statement, as this receipt says.";
        let Some(found) = &receipt.found else {
            let why = match &receipt.outcome {
                Outcome::Invalid(error) => format!("The check of it failed: {error}."),
                Outcome::Unreadable(error) => format!("It cannot be read: {error}."),
                Outcome::Unsupported => {
                    "It has a kind of tree that this version cannot check.".to_owned()
                }
                Outcome::NoKey(Some(error)) if error.category() == Category::Signature => {
                    format!("It does not verify under any key that you gave: {error}.")
                }
                _ => {
                    "It was not checked: no key that you gave is the one that it names.".to_owned()
                }
            };
            self.not_proven(WHAT, &format!("{NOT} {why}"));
            return;
        };
        let registration = &found.registration;
        match receipt.outcome {
            Outcome::Registered => {
                self.registered(registration, subject);
                self.key_state(found.service.states.as_ref(), &registration.key);
            }
            Outcome::Withdrawn if settled => self.proven(
                WHAT,
                "The key of this receipt is withdrawn, and the proof takes its place: witnesses \
                 signed a state of this log with the statement in it before the key was in doubt.",
            ),
            Outcome::Withdrawn => self.not_proven(
                WHAT,
                "That the statement is registered. The receipt verifies, but under a withdrawn key \
                 alone, and somebody else can have that key.",
            ),
            _ => self.not_proven(
                WHAT,
                "That the statement is registered. The receipt verifies, and its signature is \
                 classical: it counts only with --allow-classical-signatures.",
            ),
        }
        self.signed(Part::Receipt, registration.algorithm);
    }

    /// What a valid receipt shows and does not show.
    fn registered(&mut self, receipt: &Registration, subject: Option<&str>) {
        self.proven(
            "registered",
            "The holder of the service key that you gave signed a log with this statement in it.",
        );
        if receipt.is_of_trial() {
            self.not_proven(
                "log-to-try",
                "Anything to others: this receipt is from a log to try, which scitt-server try made.",
            );
        }
        if receipt.subject.as_deref().is_some_and(|found| Some(found) != subject) {
            self.not_proven("subject", "The receipt names another subject than the statement.");
        }
        self.not_proven(
            "service-identity",
            "That this key belongs to the service. You say so by giving it.",
        );
        self.not_proven(
            "time",
            "When the statement was registered. The time is what the clock of the service said.",
        );
        let position = receipt.position.as_ref().map_or_else(
            || "Where the statement is in the log. The receipt does not say it.".to_owned(),
            |position| {
                format!(
                    "Where the statement is in the log. The receipt says index {} of {} entries, \
                     from 0, and that is not signed.",
                    position.leaf_index, position.tree_size
                )
            },
        );
        self.not_proven("position", &position);
        self.not_proven(
            "one-log",
            "That the service shows everybody the same log. Witnesses could show it.",
        );
        self.not_proven("newest", "That there is no newer statement about the same subject.");
    }

    /// What is known of the state of `key`, which signed a receipt and is not
    /// withdrawn as far as `states` says.
    fn key_state(&mut self, states: Option<&KeyStates>, key: &PublicKey) {
        const WHAT: &str = "key-state";
        let Some(states) = states else {
            self.not_proven(
                WHAT,
                "That the service has not withdrawn this key. No keys statement was given: \
                 fetch-keys saves it, and --keys-statement reads it.",
            );
            return;
        };
        let number = states.statement().number();
        match states.statement().state(&key.thumbprint()) {
            None => self.not_proven(
                WHAT,
                &format!(
                    "That the service has not withdrawn this key. The keys statement with number \
                     {number} does not name it: either the key is newer, or it is not a key of \
                     this log."
                ),
            ),
            Some(state) if states.by_operator() => self.proven(
                WHAT,
                &format!(
                    "The holder of the operator key that you gave signed the keys statement with \
                     number {number}, which calls this key {}.",
                    state.as_str()
                ),
            ),
            Some(state) => self.not_proven(
                WHAT,
                &format!(
                    "That this key is {}. The keys statement with number {number} calls it that, \
                     and nobody checked who signed it: it is only the word of the service.",
                    state.as_str()
                ),
            ),
        }
        let newest = "That there is no newer keys statement, in which this key may be withdrawn.";
        let newest = match states.newness() {
            Newness::Newer(known) => format!(
                "{newest} This one is newer than the one that you had, number {known}. No more is \
                 known."
            ),
            _ => newest.to_owned(),
        };
        self.not_proven("newest-keys-statement", &newest);
    }

    /// The words of what is proven, or of what is not.
    #[cfg(feature = "mcp")]
    pub(crate) fn words(&self, proven: bool) -> Vec<&str> {
        let claims = if proven { &self.proven } else { &self.not_proven };
        let mut words: Vec<&str> =
            claims.iter().filter_map(|claim| claim["what"].as_str()).collect();
        words.dedup();
        words
    }

    pub(crate) fn into_members(self) -> Members {
        members(json!({
            "proven": self.proven,
            "not_proven": self.not_proven,
            "signatures": self.signatures.iter().map(Signature::to_json).collect::<Value>(),
        }))
    }
}

fn inspect(options: &Inspect) -> Result<Members, Failure> {
    let bytes = files::read(&options.file, MAX_KEYS_STATEMENT_LEN)?;
    let name = options.file.display().to_string();
    let mut out = if bytes.starts_with(b"-----BEGIN") {
        let keys = files::read_public_keys(&options.file)?;
        members(json!({
            "kind": "public-key",
            "keys": keys.iter().map(key_to_json).collect::<Value>(),
        }))
    } else if let Ok(keys) = KeysStatement::read(bytes.clone()) {
        // The one kind of statement that can be longer than the others.
        let mut out = inspect_statement(keys.statement());
        out.insert("keys_statement".to_owned(), keys.to_json(false, Newness::Unknown));
        out
    } else {
        match (Statement::read(&bytes), CoseStatement::read(&bytes)) {
            (Ok(statement), _) => inspect_statement(&statement),
            (Err(rule), Ok(cose)) if !Source::is_receipt(&cose) => {
                let mut out = inspect_cose(&cose);
                out.insert("breaks".to_owned(), rule.to_string().into());
                out
            }
            (Err(as_statement), cose) => {
                let as_receipt = Receipt::read(&bytes).err();
                if let Some(as_receipt) =
                    as_receipt.filter(|error| error.category() != Category::Unsupported)
                {
                    let message = format!(
                        "{name} is not a statement ({as_statement}) and not a receipt \
                         ({as_receipt})"
                    );
                    return Err(Failure::new(Exit::Input, "unknown-file", message));
                }
                let mut out = members(json!({
                    "kind": "receipt",
                    "receipt": Source::stated_by(&bytes),
                }));
                // A receipt with a critical header is one that only the
                // receipt functions read, and those show no headers.
                if let Ok(cose) = cose {
                    out.append(&mut headers_to_json(&cose));
                }
                out
            }
        }
    };
    out.insert("checked".to_owned(), false.into());
    Ok(out)
}

fn inspect_statement(statement: &Statement) -> Members {
    let mut out = inspect_cose(statement.cose());
    let profile = HashOnlyProfile::default().check(statement);
    out.append(&mut members(json!({
        "key_id": statement.key_id().map(hex),
        "certificates": statement.certificates().len(),
        "hash_only_profile": profile.map_or_else(ProfileError::as_str, |()| "ok"),
        "breaks": Value::Null,
    })));
    out
}

/// What can be shown of a statement that does not keep every rule, too.
fn inspect_cose(cose: &CoseStatement) -> Members {
    let mut out = statement_to_json(cose);
    out.append(&mut headers_to_json(cose));
    let receipts = cose.receipts().ok();
    let stated = receipts.as_deref().filter(|receipts| receipts.len() <= MAX_RECEIPTS);
    let stated =
        stated.map(|receipts| receipts.iter().map(|receipt| Source::stated_by(receipt)).collect());
    out.insert("kind".to_owned(), "statement".into());
    out.insert("receipts".to_owned(), receipts.map(|receipts| receipts.len()).into());
    out.insert("stated_receipts".to_owned(), stated.unwrap_or(Value::Null));
    out
}

/// What a statement says, whether it is checked or not.
pub(crate) fn statement_to_json(statement: &CoseStatement) -> Members {
    let claim = |label| match statement.claims().and_then(|claims| claims.get(label)) {
        Some(value @ (scitt::cbor::Value::Text(_) | scitt::cbor::Value::Int(_))) => {
            cbor_to_json(value)
        }
        _ => Value::Null,
    };
    let digest = match statement.hash_envelope() {
        Ok(Some((hash, digest))) => json!({ "algorithm": hash_name(hash), "hex": hex(digest) }),
        _ => Value::Null,
    };
    let number = statement.algorithm_number();
    // One that is not known here has a number only.
    let algorithm = Algorithm::from_number(number);
    members(json!({
        "issuer": claim(1),
        "subject": claim(2),
        "issued_at": claim(6),
        "algorithm": algorithm.map(algorithm_name),
        "algorithm_number": number,
        "post_quantum": algorithm.map(Algorithm::is_post_quantum),
        "digest": digest,
        "entry": hex(&statement.entry()),
    }))
}

fn headers_to_json(cose: &CoseStatement) -> Members {
    members(json!({
        "protected": map_to_json(cose.protected()),
        "unprotected": map_to_json(cose.unprotected()),
    }))
}

/// The name of the algorithm behind a signature type of a checkpoint.
const fn checkpoint_algorithm(signature_type: SignatureType) -> &'static str {
    match signature_type {
        SignatureType::Ed25519 | SignatureType::Ed25519Cosignature => "Ed25519",
        SignatureType::MlDsa44Cosignature => "ML-DSA-44",
        _ => "other",
    }
}

pub(crate) fn key_to_json(key: &PublicKey) -> Value {
    let kind = match key.key_type() {
        KeyType::P256 => "p-256",
        KeyType::P384 => "p-384",
        KeyType::Ed25519 => "ed25519",
        KeyType::MlDsa44 => "ml-dsa-44",
        KeyType::MlDsa65 => "ml-dsa-65",
        KeyType::MlDsa87 => "ml-dsa-87",
        KeyType::Rsa => "rsa",
        _ => "other",
    };
    json!({
        "type": kind,
        "thumbprint": hex(&key.thumbprint()),
        "post_quantum": key.key_type().is_post_quantum(),
    })
}

pub(crate) const fn algorithm_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Es256 => "ES256",
        Algorithm::Esp256 => "ESP256",
        Algorithm::Es384 => "ES384",
        Algorithm::Esp384 => "ESP384",
        Algorithm::Ed25519 => "Ed25519",
        Algorithm::EdDsa => "EdDSA",
        Algorithm::MlDsa65 => "ML-DSA-65",
        Algorithm::MlDsa87 => "ML-DSA-87",
        Algorithm::Ps256 => "PS256",
        Algorithm::Ps384 => "PS384",
        Algorithm::Ps512 => "PS512",
        Algorithm::Rs256 => "RS256",
        _ => "another algorithm",
    }
}

fn shown(path: &Path) -> Value {
    path.display().to_string().into()
}
