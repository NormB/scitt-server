// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The program `scitt-conformance`. The README of the crate describes it.

mod arguments;
mod cbor;
mod checks;
mod http;
mod keys;
mod pem;
mod report;
mod run;
mod statement;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use clap::builder::PossibleValuesParser;
use scitt::signer::SigningKey;

use crate::http::{Base, Settings, Site};
use crate::report::{Report, printable};
use crate::run::{EntryRule, Options, Run};
use crate::statement::{Issuer, Statement};

const AFTER_HELP: &str = "\
What it does to the log: without a statement it registers nothing. With one it makes
1 entry, or 2 if the service answers with 202 and does not know a statement again. The
other statements it sends are ones that a service has to refuse: each that is
registered all the same is one more entry, which the report calls WRONG ENTRY. With
--key, up to 3 of them have a good signature and lack a header of RFC 9943 section 6.

Exit status:
   0  No requirement is broken, as far as it was tested: look at NOT-TESTED, too
   1  A requirement is broken (with --strict also a SHOULD)
   2  The command line is wrong
   3  A file or the URL cannot be used
   4  The service did not answer
   5  No requirement is broken, but a part was not tested: the service gave no receipt
      for the statement, or was too busy";

/// Tests a SCITT transparency service from outside against RFC 10103 (SCRAPI), and
/// the receipts against RFC 9942 and RFC 9943. Use it on a service of yours, or with
/// the consent of its operator
#[derive(Parser)]
#[command(version, after_help = AFTER_HELP)]
#[expect(clippy::struct_excessive_bools, reason = "each is an option of its own")]
struct Cli {
    /// The service: https; http needs an option
    #[arg(long, required_unless_present = "list")]
    url: Option<String>,

    /// A signed statement that the service accepts
    #[arg(long, value_name = "FILE", conflicts_with = "key")]
    statement: Option<PathBuf>,
    /// The private key (PKCS #8, PEM) of an issuer that the service accepts. Each run
    /// then signs a new statement about a digest
    #[arg(long, value_name = "PEM", requires = "issuer")]
    key: Option<PathBuf>,
    /// The name of that issuer
    #[arg(long, requires = "key")]
    issuer: Option<String>,
    /// The subject of the new statement
    #[arg(long, requires = "key", default_value = "urn:example:scitt-conformance")]
    subject: String,
    /// The certificates of that issuer, its own first, for a service that wants them
    /// in the statement (x5chain)
    #[arg(long, value_name = "PEM", requires = "key")]
    certificates: Option<PathBuf>,

    /// The URL that the service has in its own answers, if it is not that of --url
    #[arg(long, value_name = "URL")]
    public_url: Option<String>,
    /// Added to the query of every request, for example api-version=1
    #[arg(long, value_name = "TEXT")]
    query: Option<String>,
    /// A file with a token, sent as Authorization: Bearer
    #[arg(long, value_name = "FILE")]
    token_file: Option<PathBuf>,
    /// Trust only the certificate authorities in this PEM file
    #[arg(long, value_name = "PEM")]
    ca: Option<PathBuf>,
    /// Allow TLS without ML-KEM (FIPS 203), and TLS 1.2
    #[arg(long)]
    allow_classical_tls: bool,
    /// Take only certificates with ML-DSA (FIPS 204) from the service, its own and
    /// those that vouch for it
    #[arg(long)]
    require_post_quantum_certificate: bool,
    /// Allow http, without any protection, to a service on this machine: only to a
    /// loopback address
    #[arg(long)]
    allow_http: bool,
    /// Allow http to another machine, where whoever is on the way can read and change
    /// everything. The check transport then fails
    #[arg(long)]
    allow_http_on_network: bool,

    /// How the log makes the entry from a statement, for a tree of RFC 9162: no
    /// document says it
    #[arg(long, value_name = "RULE", default_value = "any")]
    entry_rule: EntryRule,
    /// How long to wait for a receipt after a 202, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 60)]
    timeout: u64,
    /// Send up to this many requests one after the other until one is answered with
    /// 429. This is a load, and can lock this address out for a while
    #[arg(long, value_name = "NUMBER", default_value_t = 0)]
    rate_limit_requests: u32,

    /// A check that may fail, for a departure that is known
    #[arg(long, value_name = "CHECK", hide_possible_values = true,
        value_parser = PossibleValuesParser::new(checks::ALL.iter().map(|check| check.name)))]
    allow: Vec<String>,
    /// Fail for a broken SHOULD, too
    #[arg(long)]
    strict: bool,
    /// Write the report as JSON to this file, or to standard output with -, in
    /// place of the text
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,
    /// Print every check with its requirement, and send nothing
    #[arg(long)]
    list: bool,
}

/// Why there is no report.
enum Failure {
    /// The status 3.
    File(String),
    /// The status 4.
    Service(String),
}

fn main() -> ExitCode {
    let cli: Cli = arguments::read();
    if cli.list {
        return print(&report::list(), 0);
    }
    let url = cli.url.clone().unwrap_or_default();
    let (status, message) = match test(&cli, &url) {
        Ok(report) => return finish(&cli, &url, &report),
        Err(Failure::File(message)) => (3, message),
        Err(Failure::Service(message)) => (4, format!("{url} did not answer: {message}")),
    };
    eprintln!("scitt-conformance: {}", printable(&message));
    ExitCode::from(status)
}

fn finish(cli: &Cli, url: &str, report: &Report) -> ExitCode {
    let status = if report.has_failed(cli.strict) {
        1
    } else if report.incomplete.is_some() {
        5
    } else {
        0
    };
    let Some(path) = &cli.json else { return print(&report.text(), status) };
    let json = report.json(url, status);
    if path == Path::new("-") {
        return print(&json, status);
    }
    if let Err(error) = std::fs::write(path, json) {
        eprintln!("scitt-conformance: {}: {error}", path.display());
        return ExitCode::from(3);
    }
    print(&report.text(), status)
}

fn print(text: &str, status: u8) -> ExitCode {
    // A reader that went away does not change what the run found.
    let _ = std::io::stdout().write_all(text.as_bytes());
    ExitCode::from(status)
}

fn test(cli: &Cli, url: &str) -> Result<Report, Failure> {
    let base = |url: &str| Base::read(url).map_err(Failure::File);
    let service = base(url)?;
    let settings = Settings {
        on_this_machine: service.is_loopback(),
        base: service,
        public: cli.public_url.as_deref().map(base).transpose()?,
        query: cli.query.clone(),
        token: cli.token_file.as_deref().map(read_text).transpose()?.map(|t| t.trim().to_owned()),
        classical_tls: cli.allow_classical_tls,
        only_ml_dsa: cli.require_post_quantum_certificate,
    };
    if !settings.base.is_https() {
        if cli.require_post_quantum_certificate {
            let message = "http has no certificate, and --require-post-quantum-certificate \
                           demands one";
            return Err(Failure::File(message.to_owned()));
        }
        let (allowed, message) = if settings.on_this_machine {
            (cli.allow_http, "http to this machine needs --allow-http")
        } else {
            let message = "http to another machine needs --allow-http-on-network";
            (cli.allow_http_on_network, message)
        };
        if !allowed {
            return Err(Failure::File(message.to_owned()));
        }
        eprintln!(
            "scitt-conformance: WARNING: plain HTTP to {}: whoever is on the way can read and \
             change everything",
            printable(url)
        );
    }
    let site = Site::new(settings, cli.ca.as_deref()).map_err(Failure::File)?;
    let issuer = cli.key.as_deref().map(|key| read_issuer(cli, key)).transpose()?;
    let bytes = match (&issuer, &cli.statement) {
        (Some(issuer), _) => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
            let content = format!("scitt-conformance {now}");
            Some(issuer.statement(content.as_bytes()).map_err(Failure::File)?)
        }
        (None, Some(path)) => Some(std::fs::read(path).map_err(|error| of_file(path, &error))?),
        (None, None) => None,
    };
    let statement = bytes.map(Statement::read).transpose();
    let statement = statement.map_err(|error| Failure::File(format!("the statement: {error}")))?;
    let entries = match (&statement, &issuer) {
        (Some(statement), Some(issuer)) => format!(
            "1 entry in its log, or 2 if it answers with 202, and up to {} more if it does not \
             check the headers of RFC 9943 section 6",
            statement.without_headers(issuer).len()
        ),
        (Some(_), None) => "1 entry in its log, or 2 if it answers with 202".to_owned(),
        (None, _) => "no entry in its log, and no check that needs one".to_owned(),
    };
    eprintln!("scitt-conformance: testing {}: {entries}", printable(url));
    let options = Options {
        timeout: Duration::from_secs(cli.timeout),
        entry_rule: cli.entry_rule,
        rate_limit_requests: cli.rate_limit_requests,
    };
    let run = Run::new(site, options, Report::new(cli.allow.clone()));
    run.all(statement.as_ref(), issuer.as_ref()).map_err(|failure| {
        let Failure::Service(error) = failure else { return failure };
        let is_classical = error.contains("UnsupportedSignatureAlgorithm");
        let hint = if cli.require_post_quantum_certificate
            && (error.contains("HandshakeFailure") || is_classical)
        {
            ". Perhaps it has no certificate with ML-DSA (FIPS 204), which \
             --require-post-quantum-certificate demands"
        } else if error.contains("UnknownIssuer") {
            ". The authority of its certificate is not trusted here. A service with two \
             certificates shows the one with ML-DSA (FIPS 204), so --ca needs that authority"
        } else if error.contains("HandshakeFailure") && !cli.allow_classical_tls {
            ". Perhaps it has no ML-KEM (FIPS 203): --allow-classical-tls allows that"
        } else {
            ""
        };
        Failure::Service(error + hint)
    })
}

fn read_issuer(cli: &Cli, key: &Path) -> Result<Issuer, Failure> {
    let certificates = cli.certificates.as_deref().map(http::certificates).transpose();
    let certificates = certificates.map_err(Failure::File)?.unwrap_or_default();
    Ok(Issuer {
        key: SigningKey::from_pkcs8_pem(&read_text(key)?).map_err(|error| of_file(key, &error))?,
        name: cli.issuer.clone().unwrap_or_default(),
        subject: cli.subject.clone(),
        certificates: certificates.iter().map(|one| one.der().to_vec()).collect(),
    })
}

fn read_text(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path).map_err(|error| of_file(path, &error))
}

fn of_file(path: &Path, error: &dyn std::fmt::Display) -> Failure {
    Failure::File(format!("{}: {error}", path.display()))
}
