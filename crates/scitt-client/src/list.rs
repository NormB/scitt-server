// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The commands `list`: many files in one statement (docs/spec.md, sections 20.7 and
//! 24). No command opens a file by the name that a list has.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead as _, BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use scitt::cbor::Value as Cbor;
use scitt::list::{self, Entry, Line, Lines, List, ListError, Proof, Series};
use scitt::signer::{self, Signer as _};
use scitt::statement::{self, HashAlgorithm, Statement};
use serde_json::{Value, json};

use crate::close::{self, Close};
use crate::commands::{
    self, algorithm_name, key_to_json, key_warnings, now, signed_statement, signing_algorithm,
    statement_to_json,
};
use crate::files::{self, NewFile};
use crate::receipts::receipts_in;
use crate::report::{Exit, Failure, Form, Members, members};
use crate::signer_command::{Key, KeyOptions};
use crate::subject;

const NO_RECEIPT: &str = "The statement has no receipt in it, so nobody can see by this proof that \
    a service registered it. attach puts one in.";

const COPIES: &str = "The file itself, its proof, and every copy of the list in a backup are still \
    there. Whoever has the random number of a line can show what it was about.";

const NEWEST: &str = "Nothing here says whether a list is missing before the first number or after \
    the last one. Receipts were not checked: verify does that.";

const AFTER_HELP: &str = "\
Example, for three files:
  scitt-client list make --out calls.list call-1.vcon call-2.vcon call-3.vcon
  scitt-client list sign --list calls.list --series urn:example:calls --number 1 \\
    --key issuer.pem --issuer https://issuer.example --out calls.statement
  (register calls.statement, and attach the receipt: calls.scitt)
  scitt-client list prove --list calls.list --statement calls.scitt \\
    --out call-2.proof call-2.vcon
  scitt-client verify --list-proof call-2.proof --file call-2.vcon \\
    --issuer-key issuer.pem.pub --service-key service.pem

The first three steps in one, for a timer:
  scitt-client list close --directory calls --series urn:example:calls \\
    --key issuer.pem --issuer https://issuer.example \\
    --url https://log.example --service-key service.pem call-1.vcon call-2.vcon";

#[derive(Subcommand)]
#[command(after_help = AFTER_HELP)]
pub(crate) enum ListCommand {
    /// Make a list of files, each with its digest and a random number. The list is
    /// for its owner only
    Make(Make),
    /// Sign a statement about a whole list. Nothing of a file or its name is in it
    Sign(Sign),
    /// Write the proof for one file: all that somebody needs to check it with verify
    /// --list-proof, and nothing about the other files
    Prove(Prove),
    /// Remove files from a list. The statement and the proofs of the others stay good
    Remove(Remove),
    /// Look at the statements about the lists of one series: whether one is missing
    /// between them, and whether two lists have one number
    Check(Check),
    /// Make, sign and register the next list of a series, for a timer. It counts the
    /// lists in a directory, and sends those again that wait for the service
    Close(Box<Close>),
}

#[derive(Args)]
pub(crate) struct Make {
    /// Read more names of files from here, one on each line. `-` is standard input
    #[arg(long, value_name = "FILE")]
    files_from: Option<PathBuf>,
    /// The file for the list. Keep it as long as somebody may ask for a proof
    #[arg(long, value_name = "LIST")]
    out: PathBuf,
    /// Take the names as you write them, with their directories. They get into the list
    /// and into each proof. Without this it is the last part only: 1.vcon for calls/1.vcon
    #[arg(long)]
    keep_paths: bool,
    /// The files
    #[arg(value_name = "FILE", required_unless_present = "files_from")]
    files: Vec<PathBuf>,
}

#[derive(Args)]
pub(crate) struct Sign {
    #[command(flatten)]
    key: KeyOptions,
    /// The list, as list make wrote it
    #[arg(long, value_name = "LIST")]
    list: PathBuf,
    /// Who makes the statement, for example a URL of yours. Public for ever
    #[arg(long)]
    issuer: String,
    /// The name of the series, for example urn:example:calls: the same for all its
    /// lists, and for one writer only. Public for ever
    #[arg(long)]
    series: String,
    /// The number of this list in the series: 1, then 2, and so on. Never sign two
    /// lists with one number. Public for ever
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    number: u64,
    /// Take a series that looks like a telephone number, an email address or a SIP
    /// address. It is public for ever, too
    #[arg(long)]
    allow_personal_subject: bool,
    /// Your certificate, for a service that knows you by it, and those between
    /// it and the root, in this order in one file. All are public for ever
    #[arg(long, value_name = "PEM")]
    certificates: Option<PathBuf>,
    /// The file for the statement
    #[arg(long, value_name = "STATEMENT")]
    out: PathBuf,
}

#[derive(Args)]
pub(crate) struct Prove {
    /// The list
    #[arg(long, value_name = "LIST")]
    list: PathBuf,
    /// The statement about the list, with its receipts in it, as attach writes it
    #[arg(long, value_name = "STATEMENT")]
    statement: PathBuf,
    /// The file for the proof. It has the name of the file in it
    #[arg(long, value_name = "PROOF")]
    out: PathBuf,
    /// Read the name from here, one line. `-` is standard input. Other users of the
    /// machine can see what is on the command line
    #[arg(long, value_name = "FILE", conflicts_with = "name")]
    names_from: Option<PathBuf>,
    /// The name that the file has in the list
    #[arg(required_unless_present = "names_from")]
    name: Option<String>,
}

#[derive(Args)]
pub(crate) struct Remove {
    /// The list. It is replaced in one step
    #[arg(long, value_name = "LIST")]
    list: PathBuf,
    /// Read more names from here, one on each line. `-` is standard input. Other users
    /// of the machine can see what is on the command line
    #[arg(long, value_name = "FILE")]
    names_from: Option<PathBuf>,
    /// The names that the files have in the list. All of them are removed, or none
    #[arg(value_name = "NAME", required_unless_present = "names_from")]
    names: Vec<String>,
}

#[derive(Args)]
pub(crate) struct Check {
    /// The public key of the issuer, or several in one file if it changed. It must
    /// have come to you in a way you trust
    #[arg(long, value_name = "PEM")]
    issuer_key: PathBuf,
    /// Let signatures count that are not post-quantum (ML-DSA, FIPS 204)
    #[arg(long)]
    allow_classical_signatures: bool,
    /// The statements about the lists, with or without receipts
    #[arg(value_name = "STATEMENT", required = true)]
    statements: Vec<PathBuf>,
}

impl ListCommand {
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Make(_) => "list make",
            Self::Sign(_) => "list sign",
            Self::Prove(_) => "list prove",
            Self::Remove(_) => "list remove",
            Self::Check(_) => "list check",
            Self::Close(_) => "list close",
        }
    }

    pub(crate) const fn form(&self) -> Form {
        match self {
            Self::Close(options) => options.form(),
            _ => Form::Json,
        }
    }

    pub(crate) fn run(&self) -> Result<Members, Failure> {
        match self {
            Self::Make(options) => make(options),
            Self::Sign(options) => sign(options),
            Self::Prove(options) => prove(options),
            Self::Remove(options) => remove(options),
            Self::Check(options) => check(options),
            Self::Close(options) => close::close(options),
        }
    }
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn failed(path: &Path, error: ListError) -> Failure {
    match error {
        ListError::Io(error) => files::failure(path, &error),
        ListError::Line(number, error) => {
            Failure::input(&format!("{}, line {number}", path.display()), error)
        }
        error => Failure::new(Exit::Input, "name", format!("{}: {error}", path.display())),
    }
}

fn no_such_name(path: &Path, name: &str) -> Failure {
    let message = format!("{} has no file with the name {name}, or no longer", path.display());
    Failure::new(Exit::Input, "name", message)
}

fn open(path: &Path) -> Result<BufReader<File>, Failure> {
    File::open(path).map(BufReader::new).map_err(|error| files::failure(path, &error))
}

/// The name of the file beside `path` that is written first.
pub(crate) fn name_beside(path: &Path) -> PathBuf {
    let mut name = path.to_owned().into_os_string();
    name.push(".new");
    name.into()
}

/// The file with that name. Only one command at a time has it.
pub(crate) fn beside(path: &Path) -> Result<NewFile, Failure> {
    NewFile::create_private(&name_beside(path)).map_err(|failure| {
        failure.and("If no other command is at work on this list, one was interrupted: delete it")
    })
}

/// The lines of a file, or of standard input for `-`.
fn names_in(from: &Path) -> Result<impl Iterator<Item = Result<String, Failure>>, Failure> {
    let input: Box<dyn io::BufRead> =
        if from == Path::new("-") { Box::new(io::stdin().lock()) } else { Box::new(open(from)?) };
    Ok(input.lines().map(move |name| name.map_err(|error| files::failure(from, &error))))
}

fn make(options: &Make) -> Result<Members, Failure> {
    let from = options.files_from.as_deref();
    let lines = write_list(&options.out, &options.files, from, options.keep_paths)?;
    Ok(members(json!({ "list": shown(&options.out), "lines": lines })))
}

/// Writes the list of these files and of those that `from` names, and returns the number
/// of its lines.
pub(crate) fn write_list(
    out: &Path,
    given: &[PathBuf],
    from: Option<&Path>,
    keep_paths: bool,
) -> Result<u64, Failure> {
    // Linking it at the end finds this out too, after all files were read.
    if out.symlink_metadata().is_ok() {
        return Err(files::failure(out, &io::ErrorKind::AlreadyExists.into()));
    }
    let new = beside(out)?;
    let mut output = BufWriter::new(new.file());
    let mut list = List::new();
    let mut add = |path: &Path| {
        let name = shown(path);
        let digest = files::settled_digest(path, new.file())?;
        let short = path.file_name().map_or(path, Path::new);
        let text = if keep_paths { path } else { short };
        let text = text.to_str().ok_or_else(|| {
            Failure::new(Exit::Input, "note", format!("{name}: the name is not in UTF-8"))
        })?;
        let random = signer::random().map_err(|error| Failure::input("the list", error))?;
        let entry = Line::new(&random, &digest, text).map(Entry::from);
        let entry = entry.and_then(|entry| list.push(&entry).map(|()| entry));
        let entry = entry.map_err(|error| {
            let failure = Failure::input(&name, error);
            if keep_paths || short == path {
                return failure;
            }
            failure.and("Two files with one last part need --keep-paths")
        })?;
        writeln!(output, "{entry}").map_err(|error| files::failure(out, &error))
    };
    for path in given {
        add(path)?;
    }
    if let Some(from) = from {
        for name in names_in(from)? {
            add(Path::new(&name?))?;
        }
    }
    output.flush().map_err(|error| files::failure(out, &error))?;
    drop(output);
    new.keep_as(out)?;
    Ok(list.len())
}

/// Who signs the lists of a series.
pub(crate) struct Signing<'a> {
    pub(crate) key: &'a Key,
    pub(crate) issuer: &'a str,
    pub(crate) series: &'a str,
    pub(crate) certificates: Option<&'a Path>,
}

/// The statement about a list.
pub(crate) struct SignedList {
    pub(crate) bytes: Vec<u8>,
    statement: Statement,
    lines: u64,
    pub(crate) warnings: Vec<&'static str>,
}

impl Signing<'_> {
    /// Reads the whole list and signs it with this number.
    pub(crate) fn sign(&self, path: &Path, number: u64) -> Result<SignedList, Failure> {
        let public_key = self.key.public_key();
        let algorithm = signing_algorithm(public_key)?;
        let list = List::read(open(path)?).map_err(|error| failed(path, error))?;
        let draft = list
            .draft(self.issuer, self.series, number, now())
            .map_err(|error| Failure::input("the statement", error))?;
        let mut warnings = key_warnings(public_key);
        warnings.extend(subject::time_warning(self.series));
        let draft =
            commands::named(draft, public_key, self.certificates, self.issuer, &mut warnings)?;
        let (bytes, statement) = signed_statement(draft, self.key, algorithm)?;
        Ok(SignedList { bytes, statement, lines: list.len(), warnings })
    }
}

fn sign(options: &Sign) -> Result<Members, Failure> {
    // The number after it takes nothing away from what a series looks like.
    subject::check(&options.series, options.allow_personal_subject)?;
    let key = options.key.open(files::read_private_key, files::read_public_key)?;
    let signing = Signing {
        key: &key,
        issuer: &options.issuer,
        series: &options.series,
        certificates: options.certificates.as_deref(),
    };
    let signed = signing.sign(&options.list, options.number)?;
    let mut file = NewFile::create(&options.out)?;
    file.write(&signed.bytes)?;
    file.keep()?;
    let mut out = statement_to_json(signed.statement.cose());
    out.append(&mut members(json!({
        "statement": shown(&options.out),
        "lines": signed.lines,
        "key": key_to_json(key.public_key()),
        "warnings": signed.warnings,
    })));
    Ok(out)
}

fn prove(options: &Prove) -> Result<Members, Failure> {
    let bytes = files::read(&options.statement, statement::MAX_LEN)?;
    let statement = Statement::read(&bytes)
        .map_err(|error| Failure::input(&shown(&options.statement), error))?;

    let name = match (&options.names_from, &options.name) {
        (Some(from), _) => {
            let mut names = names_in(from)?;
            let (Some(name), None) = (names.next().transpose()?, names.next()) else {
                let message = format!("{}: a proof is for one name, on one line", shown(from));
                return Err(Failure::new(Exit::Input, "name", message));
            };
            name
        }
        (None, name) => name.clone().unwrap_or_default(),
    };

    let (mut list, mut found) = (List::new(), None);
    let wrong = |error| failed(&options.list, error);
    for (place, entry) in (0..).zip(Lines::new(open(&options.list)?)) {
        let entry = entry.map_err(wrong)?;
        list.push(&entry).map_err(|error| wrong(ListError::Line(place + 1, error)))?;
        match entry {
            Entry::Line(line) if line.name() == name => found = Some((place, line)),
            _ => {}
        }
    }
    let (place, line) = found.ok_or_else(|| no_such_name(&options.list, &name))?;

    // Whoever gets the proof checks the signature. This finds a mistake.
    let head = list::file_digest(list.head().as_bytes());
    let is_about = matches!(
        statement.hash_envelope(), Ok(Some((HashAlgorithm::Sha256, digest))) if digest == head
    );
    let content_type = statement.cose().protected().get(259);
    let is_of_list = matches!(content_type, Some(Cbor::Text(text)) if text == list::CONTENT_TYPE);
    if !is_about || !is_of_list {
        let message = format!(
            "{} is not a statement about {}",
            options.statement.display(),
            options.list.display()
        );
        return Err(Failure::new(Exit::Input, "proof", message));
    }
    let receipts = receipts_in(statement.cose())?.len();
    let proof = list
        .proof(place, line, bytes)
        .map_err(|error| Failure::input("the proof", error))?
        .to_string();
    let mut file = NewFile::create_private(&options.out)?;
    file.write(proof.as_bytes())?;
    file.keep()?;
    let warnings = if receipts == 0 { vec![NO_RECEIPT] } else { Vec::new() };
    Ok(members(json!({
        "proof": shown(&options.out),
        "name": name,
        "line": place + 1,
        "lines": list.len(),
        "receipts": receipts,
        "warnings": warnings,
    })))
}

fn remove(options: &Remove) -> Result<Members, Failure> {
    let path = &options.list;
    let kind = path.symlink_metadata().map_err(|error| files::failure(path, &error))?;
    // The new list would take the place of the link, and the old one would stay.
    if !kind.is_file() {
        let message = format!("{} is not the list itself, but a link or no file", path.display());
        return Err(Failure::new(Exit::Input, "file", message));
    }
    let new = beside(path)?;
    let input = open(path)?;
    let more = options.names_from.as_deref().map(names_in).transpose()?;
    let more = more.into_iter().flatten().collect::<Result<Vec<_>, _>>()?;
    let names: Vec<&str> = options.names.iter().chain(&more).map(String::as_str).collect();
    let list =
        list::remove(input, BufWriter::new(new.file()), &names).map_err(|error| match error {
            // Without the name: output is kept in journals and mails.
            ListError::NoSuchName(place) => {
                let (path, place) = (path.display(), place + 1);
                let message = format!(
                    "{path} has no file with name {place} of those that you gave, or no longer. \
                     Nothing was removed"
                );
                Failure::new(Exit::Input, "name", message)
            }
            error => failed(path, error),
        })?;
    new.replace(path)?;
    Ok(members(json!({
        "list": shown(path),
        "lines": list.len(),
        "removed": names.iter().collect::<BTreeSet<_>>().len(),
        "warnings": [COPIES],
    })))
}

fn check(options: &Check) -> Result<Members, Failure> {
    let keys = files::read_public_keys(&options.issuer_key)?;
    let mut series = Series::new();
    // The issuer and the name of the series, and each number with its file.
    let (mut named, mut read) = (None, Vec::with_capacity(options.statements.len()));
    let mut classical = None;
    for path in &options.statements {
        let name = shown(path);
        let bytes = files::read(path, statement::MAX_LEN)?;
        let statement = Statement::read(&bytes).map_err(|error| Failure::input(&name, error))?;
        let mut tried = keys.iter().map(|key| statement.verify(key));
        // At least one key is there. The error of the last one is as good as any.
        let verified = tried.find(Result::is_ok).unwrap_or_else(|| statement.verify(&keys[0]));
        let wrong = |error| Failure::check(&name, error);
        let verified = verified.map_err(wrong)?;
        if !verified.algorithm().is_post_quantum() {
            classical = Some(algorithm_name(verified.algorithm()));
        }
        let list = series.add(&verified).map_err(wrong)?;
        named = Some((statement.issuer().to_owned(), list.series.to_owned()));
        read.push((list.number, name));
    }
    let missing: Vec<_> = series.missing().collect();
    let twice: Vec<_> = series.twice().collect();
    let files = |number| -> Vec<&str> {
        read.iter().filter(|(n, _)| *n == number).map(|(_, name)| name.as_str()).collect()
    };
    let (issuer, name) = named.unzip();
    let numbers = series.numbers();
    let out = members(json!({
        "issuer": issuer,
        "series": name,
        "first": numbers.as_ref().map(|numbers| *numbers.start()),
        "last": numbers.as_ref().map(|numbers| *numbers.end()),
        "statements": read.len(),
        "missing": missing.iter().map(|range| json!([range.start(), range.end()])).collect::<Value>(),
        "twice": twice.iter().map(|number| json!({ "number": number, "statements": files(*number) }))
            .collect::<Value>(),
        "warnings": [NEWEST],
    }));
    let mut failure = match (twice.first(), missing.first(), classical) {
        (Some(number), ..) => {
            let message = format!(
                "two different lists have the number {number}: {}. Keep both, and ask the issuer",
                files(*number).join(", ")
            );
            Failure::new(Exit::Check, "list-twice", message)
        }
        (None, Some(range), _) => {
            let (from, to) = (range.start(), range.end());
            let what = if from == to {
                format!("list {from} is missing")
            } else {
                format!("the lists {from} to {to} are missing")
            };
            let more = if missing.len() > 1 { ", and more: see `missing`" } else { "" };
            Failure::new(Exit::Check, "list-missing", format!("{what}{more}"))
        }
        (None, None, Some(algorithm)) if !options.allow_classical_signatures => {
            let message = format!(
                "no list is missing, and a signature is not post-quantum (ML-DSA, FIPS 204): \
                 {algorithm}. --allow-classical-signatures lets such a signature count"
            );
            Failure::new(Exit::Classical, "classical-signature", message)
        }
        _ => return Ok(out),
    };
    failure.members = out;
    Err(failure)
}

/// The proof of `verify --list-proof`.
pub(crate) fn read_proof(path: &Path) -> Result<Proof, Failure> {
    let bytes = files::read(path, list::MAX_PROOF_LEN)?;
    Proof::read(&bytes).map_err(|error| Failure::input(&shown(path), error))
}
