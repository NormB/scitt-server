// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The commands and their options.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use scitt::client::Options;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::{Receipt, TrustedLog, VerifiedReceipt};
use scitt::signer::SigningKey;
use scitt::statement::{
    self, CoseStatement, Draft, HashAlgorithm, HashOnlyProfile, ProfileError, Statement,
};
use scitt_client::{Client, Roots};
use serde_json::{Value, json};

use crate::files::{self, NewFile};
use crate::report::{Exit, Failure, Members, hex, map_to_json, members};

const AFTER_HELP: &str = "\
Every command prints one JSON object. If it fails, a sentence goes to standard error, too.

Exit status:
   0  Done. For register and verify: everything that was asked for is proven
   1  A file could not be read or written, or is there already
   2  The command line is wrong (no JSON)
   3  An input is malformed or breaks a rule
   4  A check failed: signature, receipt or file
   5  The service refused the statement
   6  The service accepted the statement, and no receipt came in time
   7  Not registered: no connection, or the service is too busy
   8  Unknown whether it is registered: the answer was lost
   9  The service does not keep to the protocol
  10  No receipt under the algorithm of --algorithm. This says nothing about whether
      the statement is registered

Experimental: options, output and files can change with every version, and nobody
independent has reviewed the program. Not in this version: certificates, proxies,
access tokens, checkpoints and witnesses, statements with receipts inside.";

/// Signs statements about files, registers them with a SCITT transparency
/// service, and checks the receipts. Experimental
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
    /// Fetch the public keys of a service, for a first look. They are NOT
    /// checked
    FetchKeys(FetchKeys),
    /// Register a statement, check the receipt, and only then save it
    Register(Register),
    /// Check a statement, and its file and receipt, without a network
    Verify(Verify),
    /// Show what is in a statement, a receipt or a public key. Nothing is
    /// checked
    Inspect(Inspect),
}

#[derive(Args)]
pub(crate) struct Keygen {
    /// The kind of key. ml-dsa-65 is meant to resist quantum computers
    #[arg(long)]
    algorithm: NewKey,
    /// The file for the private key
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum NewKey {
    Es256,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
}

#[derive(Args)]
pub(crate) struct Sign {
    /// The private key
    #[arg(long, value_name = "FILE")]
    key: PathBuf,
    /// Who makes the statement, for example a URL of yours. Public for ever
    #[arg(long)]
    issuer: String,
    /// What it is about, for example urn:example:release:2.1. Public for ever
    #[arg(long)]
    subject: String,
    /// The hash of the file that goes into the statement
    #[arg(long, default_value = "sha-256")]
    hash: Hash,
    /// The media type of the file, for example application/json
    #[arg(long, value_name = "TYPE")]
    content_type: Option<String>,
    /// The file for the statement
    #[arg(long, value_name = "STATEMENT")]
    out: PathBuf,
    /// The file that the statement is about
    file: PathBuf,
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
struct Service {
    #[arg(long, help = "The service: https, or http://127.0.0.1:PORT for one on this machine")]
    url: String,
    /// Trust only the certificate authorities in this PEM file for the
    /// connection, and not those of the system
    #[arg(long, value_name = "PEM")]
    ca: Option<PathBuf>,
}

impl Service {
    fn client(&self) -> Result<Client, Failure> {
        let roots = match &self.ca {
            Some(path) => Roots::Pem(files::read_text(path)?),
            None => Roots::Platform,
        };
        Ok(Client::new(&self.url, &roots)?)
    }
}

#[derive(Args)]
pub(crate) struct FetchKeys {
    #[command(flatten)]
    service: Service,
    /// The file for the keys
    #[arg(long, value_name = "PEM")]
    out: PathBuf,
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

impl Log {
    fn trusted(&self) -> Result<TrustedLog, Failure> {
        trusted_log(&self.service_key, self.service_name.as_deref())
    }
}

fn trusted_log(keys: &Path, name: Option<&str>) -> Result<TrustedLog, Failure> {
    let mut keys = files::read_public_keys(keys)?;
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

#[derive(Args)]
pub(crate) struct Register {
    #[command(flatten)]
    service: Service,
    #[command(flatten)]
    log: Log,
    /// The longest time for all requests together, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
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
enum ReceiptAlgorithm {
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
pub(crate) struct Verify {
    /// The statement
    #[arg(long, value_name = "FILE")]
    statement: PathBuf,
    /// The public key of the issuer. It must have come to you in a way you
    /// trust
    #[arg(long, value_name = "PEM")]
    issuer_key: PathBuf,
    /// The file that the statement is about
    #[arg(long, value_name = "FILE")]
    file: Option<PathBuf>,
    /// The receipt
    #[arg(long, value_name = "FILE", requires = "service_key")]
    receipt: Option<PathBuf>,
    /// The public key of the service, or several in one file. It must have
    /// come to you in a way you trust
    #[arg(long, value_name = "PEM", requires = "receipt")]
    service_key: Option<PathBuf>,
    /// Require that the receipt names this service (iss)
    #[arg(long, value_name = "NAME", requires = "receipt")]
    service_name: Option<String>,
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
            Self::Verify(_) => "verify",
            Self::Inspect(_) => "inspect",
        }
    }

    pub(crate) fn run(&self) -> Result<Members, Failure> {
        match self {
            Self::Keygen(options) => keygen(options),
            Self::Sign(options) => sign(options),
            Self::FetchKeys(options) => fetch_keys(options),
            Self::Register(options) => register(options),
            Self::Verify(options) => verify(options),
            Self::Inspect(options) => inspect(options),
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
        NewKey::Es256 => KeyType::P256,
        NewKey::MlDsa65 => KeyType::MlDsa65,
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
    })))
}

fn sign(options: &Sign) -> Result<Members, Failure> {
    let key = files::read_private_key(&options.key)?;
    let algorithm = match key.public_key().key_type() {
        KeyType::P256 => Algorithm::Es256,
        KeyType::P384 => Algorithm::Es384,
        KeyType::Ed25519 => Algorithm::Ed25519,
        KeyType::MlDsa65 => Algorithm::MlDsa65,
        KeyType::MlDsa87 => Algorithm::MlDsa87,
        _ => {
            let message = "a key of this type signs no statements";
            return Err(Failure::new(Exit::Input, "unsupported", message));
        }
    };
    let hash = options.hash.into();
    let digest = files::digest(&options.file, hash)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();

    let wrong = |error| Failure::input("the statement", error);
    let mut draft = Draft::hash_envelope(&options.issuer, &options.subject, hash, &digest)
        .map_err(wrong)?
        .key(key.public_key())
        .issued_at(i64::try_from(now.as_secs()).unwrap_or(i64::MAX));
    if let Some(content_type) = &options.content_type {
        draft = draft.preimage_content_type(content_type.as_str());
    }
    let bytes = draft.prepare(algorithm).and_then(|unsigned| unsigned.sign(&key)).map_err(wrong)?;
    let statement = Statement::read(&bytes).map_err(wrong)?;
    // The rules by which `register` will send it.
    HashOnlyProfile::default().check(&statement).map_err(|error| {
        let message = format!("the statement was not written: it breaks the rule {error}");
        Failure::new(Exit::Input, error.as_str(), message)
    })?;
    let mut file = NewFile::create(&options.out)?;
    file.write(&bytes)?;
    file.keep()?;

    let mut out = statement_to_json(&statement);
    out.insert("statement".to_owned(), shown(&options.out));
    out.insert("key".to_owned(), key_to_json(key.public_key()));
    Ok(out)
}

fn fetch_keys(options: &FetchKeys) -> Result<Members, Failure> {
    const NOT_CHECKED: &str = "These keys were NOT checked. Whoever could forge a receipt could \
        also have sent them. Compare each thumbprint with one that the operator of the service \
        gave you another way, before you use the file as --service-key.";
    let client = options.service.client()?;
    let mut file = NewFile::create(&options.out)?;
    let fetched = client.fetch_keys()?;
    let keys = fetched.untrusted();
    if keys.is_empty() {
        let message = "the service has no key of a type that this program knows";
        return Err(
            Failure::new(Exit::Protocol, "no-keys", message).with("skipped", fetched.skipped())
        );
    }
    let pem: String = keys.iter().map(PublicKey::to_pem).collect();
    file.write(pem.as_bytes())?;
    file.keep()?;
    eprintln!("scitt-client fetch-keys: {NOT_CHECKED}");
    Ok(members(json!({
        "checked": false,
        "warning": NOT_CHECKED,
        "service_key": shown(&options.out),
        "keys": keys.iter().map(key_to_json).collect::<Value>(),
        "skipped": fetched.skipped(),
    })))
}

fn register(options: &Register) -> Result<Members, Failure> {
    let log = options.log.trusted()?;
    let statement = files::read(&options.statement, statement::MAX_LEN)?;
    let client = options.service.client()?;
    // Before the request, so that a registration does not end without a place
    // for its receipt.
    let mut file = NewFile::create(&options.out)?;

    let read = Statement::read(&statement)
        .map_err(|error| Failure::input(&options.statement.display().to_string(), error))?;
    let entry = read.cose().entry();
    let mut limits = Options::default();
    limits.deadline = Duration::from_secs(options.timeout);
    let registered = match (&options.resume, options.algorithm) {
        (None, _) => client.register(statement, &log, limits),
        (Some(location), None) => client.resume(&statement, location, &log, limits),
        (Some(location), Some(algorithm)) => {
            client.resume_with_algorithm(&statement, location, algorithm.into(), &log, limits)
        }
    };
    let registered = registered.map_err(|error| {
        let not_saved = matches!(error, scitt_client::Error::Receipt { .. });
        let failure = Failure::from(error).with("entry", hex(&entry));
        if not_saved { failure.with("saved", false) } else { failure }
    })?;

    let wrong = |error| Failure::check("the receipt", error);
    let receipt = Receipt::read(registered.receipt()).map_err(wrong)?;
    let receipt = receipt.verify(&entry, &log).map_err(wrong)?;
    file.write(registered.receipt())?;
    file.keep()?;

    let mut claims = Claims::default();
    claims.not_proven("issuer-signature", "Not checked here: verify does it.");
    claims.registered(&receipt, read.subject());
    let mut out = claims.into_members();
    out.insert("receipt".to_owned(), shown(&options.out));
    out.insert("entry".to_owned(), hex(&entry).into());
    out.insert("location".to_owned(), registered.location().into());
    out.insert("service".to_owned(), service_to_json(&receipt));
    Ok(out)
}

fn verify(options: &Verify) -> Result<Members, Failure> {
    let bytes = files::read(&options.statement, statement::MAX_LEN)?;
    let name = options.statement.display().to_string();
    let statement = Statement::read(&bytes).map_err(|error| Failure::input(&name, error))?;
    let mut issuer_keys = files::read_public_keys(&options.issuer_key)?;
    let (Some(issuer_key), true) = (issuer_keys.pop(), issuer_keys.is_empty()) else {
        let message = "the file with the issuer's key has several keys";
        return Err(Failure::new(Exit::Input, "key", message));
    };
    let receipt = match (&options.receipt, &options.service_key) {
        (Some(receipt), Some(key)) => {
            let bytes = files::read(receipt, scitt::receipt::MAX_LEN)?;
            let read = Receipt::read(&bytes)
                .map_err(|error| Failure::input(&receipt.display().to_string(), error))?;
            Some((read, trusted_log(key, options.service_name.as_deref())?))
        }
        _ => None,
    };

    let mut claims = Claims::default();
    let checked = check(options, &statement, &issuer_key, receipt.as_ref(), &mut claims);
    let mut out = claims.into_members();
    match checked {
        Ok(more) => {
            out.append(&mut statement_to_json(&statement));
            out.extend(more);
            Ok(out)
        }
        // What was proven before the failure stays true, and is said.
        Err(mut failure) => {
            failure.members.append(&mut out);
            Err(failure)
        }
    }
}

/// Makes the checks one after the other, up to the first that fails.
fn check(
    options: &Verify,
    statement: &Statement,
    issuer_key: &PublicKey,
    receipt: Option<&(Receipt, TrustedLog)>,
    claims: &mut Claims,
) -> Result<Members, Failure> {
    let mut out = Members::new();
    let verified = statement
        .verify(issuer_key)
        .map_err(|error| Failure::check("the signature of the issuer", error))?;
    claims.proven(
        "issuer-signature",
        "The holder of the issuer key that you gave signed this statement.",
    );
    claims.not_proven(
        "issuer-identity",
        "That this key belongs to the issuer that the statement names. You say so by giving it.",
    );
    claims.not_proven("truth", "That what the issuer states is true.");

    if let Some(path) = &options.file {
        let envelope = verified
            .hash_envelope()
            .map_err(|error| Failure::check("the digest in the statement", error))?;
        let Some((hash, digest)) = envelope else {
            let message = "the statement holds content of its own, and no digest of a file";
            return Err(Failure::new(Exit::Check, "content-payload", message));
        };
        if files::digest(path, hash)? != digest {
            let message = format!("{} is not the file of this statement", path.display());
            return Err(Failure::new(Exit::Check, "file-digest", message));
        }
        claims.proven("file", "The file is, byte for byte, the one that the statement is about.");
    } else {
        claims.not_proven("file", "No file was given, so none was compared.");
    }

    if let Some((receipt, log)) = receipt {
        let registered = receipt
            .verify_statement(&verified, log)
            .map_err(|error| Failure::check("the receipt", error))?;
        claims.registered(registered.receipt(), statement.subject());
        out.insert("service".to_owned(), service_to_json(registered.receipt()));
    } else {
        claims.not_proven("registered", "No receipt was given, so none was checked.");
    }
    Ok(out)
}

/// What is proven and what is not, each with a word for programs.
#[derive(Default)]
struct Claims {
    proven: Vec<Value>,
    not_proven: Vec<Value>,
}

impl Claims {
    fn proven(&mut self, what: &str, text: &str) {
        self.proven.push(json!({ "what": what, "text": text }));
    }

    fn not_proven(&mut self, what: &str, text: &str) {
        self.not_proven.push(json!({ "what": what, "text": text }));
    }

    /// What a valid receipt shows and does not show.
    fn registered(&mut self, receipt: &VerifiedReceipt<'_>, subject: &str) {
        self.proven(
            "registered",
            "The holder of the service key that you gave signed a log with this statement in it.",
        );
        if receipt.subject().is_some_and(|found| found != subject) {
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
        let position = receipt.unproven_position();
        self.not_proven(
            "position",
            &format!(
                "Where the statement is in the log. The receipt says index {} of {} entries, from 0, \
                 and that is not signed.",
                position.leaf_index, position.tree_size
            ),
        );
        self.not_proven(
            "one-log",
            "That the service shows everybody the same log. Witnesses could show it.",
        );
        self.not_proven("newest", "That there is no newer statement about the same subject.");
    }

    fn into_members(self) -> Members {
        members(json!({ "proven": self.proven, "not_proven": self.not_proven }))
    }
}

fn inspect(options: &Inspect) -> Result<Members, Failure> {
    let bytes = files::read(&options.file, statement::MAX_LEN)?;
    let name = options.file.display().to_string();
    let mut out = if bytes.starts_with(b"-----BEGIN") {
        let keys = files::read_public_keys(&options.file)?;
        members(json!({
            "kind": "public-key",
            "keys": keys.iter().map(key_to_json).collect::<Value>(),
        }))
    } else {
        match Statement::read(&bytes) {
            Ok(statement) => inspect_statement(&statement),
            Err(as_statement) => {
                Receipt::read(&bytes).map_err(|as_receipt| {
                    let message = format!(
                        "{name} is not a statement ({as_statement}) and not a receipt \
                         ({as_receipt})"
                    );
                    Failure::new(Exit::Input, "unknown-file", message)
                })?;
                let mut out = members(json!({ "kind": "receipt" }));
                // A receipt with a critical header is one that only the
                // receipt functions read, and those show no headers.
                if let Ok(cose) = CoseStatement::read(&bytes) {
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
    let mut out = statement_to_json(statement);
    out.append(&mut headers_to_json(statement.cose()));
    let profile = HashOnlyProfile::default().check(statement);
    let receipts = statement.cose().receipts().map(|receipts| receipts.len());
    out.append(&mut members(json!({
        "kind": "statement",
        "key_id": statement.key_id().map(hex),
        "certificates": statement.certificates().len(),
        "receipts": receipts.ok(),
        "hash_only_profile": profile.map_or_else(ProfileError::as_str, |()| "ok"),
    })));
    out
}

/// What a statement says, whether it is checked or not.
fn statement_to_json(statement: &Statement) -> Members {
    let digest = match statement.hash_envelope() {
        Ok(Some((hash, digest))) => json!({ "algorithm": hash_name(hash), "hex": hex(digest) }),
        _ => Value::Null,
    };
    let number = statement.cose().algorithm_number();
    members(json!({
        "issuer": statement.issuer(),
        "subject": statement.subject(),
        "issued_at": statement.issued_at(),
        "algorithm": number,
        "digest": digest,
        "entry": hex(&statement.cose().entry()),
    }))
}

fn headers_to_json(cose: &CoseStatement) -> Members {
    members(json!({
        "protected": map_to_json(cose.protected()),
        "unprotected": map_to_json(cose.unprotected()),
    }))
}

fn service_to_json(receipt: &VerifiedReceipt<'_>) -> Value {
    json!({
        "name": receipt.log_name(),
        "key": key_to_json(receipt.key()),
        "registered_at": receipt.registered_at(),
    })
}

fn key_to_json(key: &PublicKey) -> Value {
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
    json!({ "type": kind, "thumbprint": hex(&key.thumbprint()) })
}

const fn hash_name(hash: HashAlgorithm) -> &'static str {
    match hash {
        HashAlgorithm::Sha256 => "sha-256",
        HashAlgorithm::Sha384 => "sha-384",
        HashAlgorithm::Sha512 => "sha-512",
        _ => "other",
    }
}

fn shown(path: &Path) -> Value {
    path.display().to_string().into()
}
