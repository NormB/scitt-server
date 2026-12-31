// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `list close`: makes, signs and registers the next list of a series, for
//! a timer (docs/spec.md, section 20.8). All that it knows is in one directory:
//!
//! - `N.list`, `N.statement` and `N.scitt` of the list with the number N,
//! - `series.json`: whose series this is, and where it goes on,
//! - `lock`, which one command at a time holds.

use std::collections::BTreeSet;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Args;
use rustix::fs::{FlockOperation, flock};
use scitt::statement::{self, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::commands::{Asked, Asking};
use crate::files::{self, NewFile};
use crate::list::{self, Signing};
use crate::report::{Exit, Failure, Form, Members, members};
use crate::signer_command::{Key, KeyOptions};
use crate::subject;

const LAST_NUMBER: u64 = i64::MAX.unsigned_abs();

/// The longest `series.json`: an issuer and a series of the longest kind, escaped.
const MAX_STATE_LEN: usize = 65_536;

#[derive(Args)]
pub(crate) struct Close {
    #[command(flatten)]
    key: KeyOptions,
    #[command(flatten)]
    asking: Asking,
    /// The directory of this series. It is made if it is not there. Keep it, and keep
    /// it private: its lists have the names of the files
    #[arg(long, value_name = "DIR")]
    directory: PathBuf,
    /// Who makes the statement, for example a URL of yours. Public for ever
    #[arg(long)]
    issuer: String,
    /// The name of the series, for example urn:example:calls: the same for all its
    /// lists, and for one directory only. Public for ever
    #[arg(long)]
    series: String,
    /// Go on with this number, once: in a directory that was restored or copied, or in a
    /// new one for a series that has lists already. Look in the log for the last one
    #[arg(long, value_name = "NUMBER",
          value_parser = clap::value_parser!(u64).range(1..=LAST_NUMBER))]
    next_number: Option<u64>,
    /// Take a series that looks like a telephone number, an email address or a SIP
    /// address. It is public for ever, too
    #[arg(long)]
    allow_personal_subject: bool,
    /// Your certificate, for a service that knows you by it, and those between
    /// it and the root, in this order in one file. All are public for ever
    #[arg(long, value_name = "PEM")]
    certificates: Option<PathBuf>,
    /// Read more names of files from here, one on each line. `-` is standard input, and
    /// /dev/null makes a list without files
    #[arg(long, value_name = "FILE")]
    files_from: Option<PathBuf>,
    /// Take the names as you write them, with their directories, as list make does
    #[arg(long)]
    keep_paths: bool,
    /// The files. Without any, and without --files-from, no list is made: only those that
    /// wait are sent
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
}

impl Close {
    pub(crate) const fn form(&self) -> Form {
        self.asking.form()
    }

    fn has_files(&self) -> bool {
        self.files_from.is_some() || !self.files.is_empty()
    }
}

/// What `series.json` holds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    issuer: String,
    series: String,
    /// The number of the first list that this directory makes.
    first: u64,
    /// The inode of this file itself. In a copy it is another one.
    inode: u64,
}

/// The directory of a series, for as long as this command is the only one in it.
struct Directory {
    path: PathBuf,
    first: u64,
    lists: BTreeSet<u64>,
    statements: BTreeSet<u64>,
    registered: BTreeSet<u64>,
    _lock: File,
}

impl Directory {
    fn open(options: &Close) -> Result<Self, Failure> {
        let path = &options.directory;
        match DirBuilder::new().mode(0o700).create(path) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                return Err(files::failure(path, &error));
            }
            _ => {}
        }
        let mut found = Self {
            path: path.clone(),
            first: 1,
            lists: BTreeSet::new(),
            statements: BTreeSet::new(),
            registered: BTreeSet::new(),
            _lock: lock(path)?,
        };
        found.read_names()?;
        found.first = found.go_on(options)?;
        Ok(found)
    }

    fn read_names(&mut self) -> Result<(), Failure> {
        let wrong = |error| files::failure(&self.path, &error);
        for entry in std::fs::read_dir(&self.path).map_err(wrong)? {
            let name = entry.map_err(wrong)?.file_name();
            let Some((stem, kind)) = name.to_str().and_then(|name| name.split_once('.')) else {
                continue;
            };
            let numbers = match kind {
                "list" => &mut self.lists,
                "statement" => &mut self.statements,
                "scitt" => &mut self.registered,
                _ => continue,
            };
            // Only as this command writes it: not 007.
            numbers.extend(stem.parse().ok().filter(|number: &u64| number.to_string() == stem));
        }
        Ok(())
    }

    fn last(&self) -> Option<u64> {
        let all = [&self.lists, &self.statements, &self.registered];
        all.iter().filter_map(|numbers| numbers.last().copied()).max()
    }

    /// The first number of this directory, from `series.json`, which is written if it is
    /// not there or if the user gives a number.
    fn go_on(&self, options: &Close) -> Result<u64, Failure> {
        let path = self.path.join("series.json");
        let there = match File::open(&path) {
            Ok(file) => Some(file.metadata().map_err(|error| files::failure(&path, &error))?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(files::failure(&path, &error)),
        };
        let is_new = there.is_none();
        let mut is_ours = is_new && self.last().is_none();
        let mut first = 1;
        if let Some(there) = there {
            let bytes = files::read(&path, MAX_STATE_LEN)?;
            let state: State = serde_json::from_slice(&bytes).map_err(|error| {
                Failure::new(Exit::Input, "series", format!("{}: {error}", path.display()))
            })?;
            if (&state.issuer, &state.series) != (&options.issuer, &options.series) {
                let message = format!(
                    "{} is the directory of the series {} of {}: each series has its own",
                    self.path.display(),
                    state.series,
                    state.issuer
                );
                return Err(Failure::new(Exit::Input, "series", message));
            }
            is_ours = state.inode == there.ino();
            first = state.first;
        }
        let Some(next) = options.next_number else {
            if is_ours {
                if is_new {
                    write_state(options, &path, first)?;
                }
                return Ok(first);
            }
            let message = format!(
                "{} was restored or copied, or lacks its series.json, so there can be newer lists \
                 than here, and a number must not be signed twice. Look in the log for the last \
                 number of {}, and give the one after it with --next-number, once. No list was made",
                self.path.display(),
                options.series
            );
            return Err(Failure::new(Exit::Input, "restored", message));
        };
        if let Some(last) = self.last().filter(|last| next <= *last) {
            let message = format!(
                "--next-number {next} is taken: {} has the list {last}. The option is for one run, \
                 not for a timer",
                self.path.display()
            );
            return Err(Failure::new(Exit::Input, "number", message));
        }
        write_state(options, &path, next)?;
        Ok(next)
    }

    fn file(&self, number: u64, kind: &str) -> PathBuf {
        self.path.join(format!("{number}.{kind}"))
    }

    fn next(&self) -> Result<u64, Failure> {
        let next = self.last().map_or(self.first, |last| self.first.max(last.saturating_add(1)));
        if next > LAST_NUMBER {
            let message = "the series has no number left: begin another one";
            return Err(Failure::new(Exit::Input, "number", message));
        }
        Ok(next)
    }

    /// Lists that are not signed: a run ended before that.
    fn unsigned(&self) -> Vec<u64> {
        let is_unsigned =
            |number: &&u64| !self.statements.contains(number) && !self.registered.contains(number);
        self.lists.iter().filter(is_unsigned).copied().collect()
    }

    /// Lists that are signed and have no receipt, the oldest first.
    fn waiting(&self) -> Vec<u64> {
        self.statements.difference(&self.registered).copied().collect()
    }

    /// Writes a file in one step.
    fn put(&self, number: u64, kind: &str, bytes: &[u8]) -> Result<(), Failure> {
        let path = self.file(number, kind);
        let mut file = new_beside(&path)?;
        file.write(bytes)?;
        file.replace(&path)
    }

    fn sign(&mut self, number: u64, signing: &Signing<'_>) -> Result<Vec<&'static str>, Failure> {
        let signed = signing.sign(&self.file(number, "list"), number)?;
        self.put(number, "statement", &signed.bytes)?;
        self.statements.insert(number);
        Ok(signed.warnings)
    }

    /// Sends a statement, and keeps it with its receipt if that is good.
    fn register(&mut self, number: u64, asked: &Asked, left: Duration) -> Result<Members, Failure> {
        let path = self.file(number, "statement");
        let bytes = files::read(&path, statement::MAX_LEN)?;
        let wrong = |error| Failure::input(&path.display().to_string(), error);
        let statement = Statement::read(&bytes).map_err(wrong)?;
        let mut limits = asked.limits.clone();
        limits.deadline = left;
        let ended = asked.client.register(bytes, &asked.log, &limits);
        let mut receipt = Vec::new();
        let save = |bytes: &[u8]| {
            receipt = bytes.to_vec();
            Ok(())
        };
        let found = asked.settle(ended, &statement, Members::new(), save);
        // A receipt that does not count for this user is asked for again.
        let found = found.map_err(|failure| failure.with("saved", false))?;
        let whole = statement.cose().with_receipts(&[&receipt]).map_err(wrong)?;
        self.put(number, "scitt", &whole)?;
        self.registered.insert(number);
        Ok(found)
    }
}

/// Writes `series.json` in one step.
fn write_state(options: &Close, path: &Path, first: u64) -> Result<(), Failure> {
    let mut file = new_beside(path)?;
    // The file keeps its inode when it gets its name.
    let found = file.file().metadata().map_err(|error| files::failure(path, &error))?;
    let state = State {
        issuer: options.issuer.clone(),
        series: options.series.clone(),
        first,
        inode: found.ino(),
    };
    let text = json!(state).to_string() + "\n";
    file.write(text.as_bytes())?;
    file.replace(path)
}

/// Only the command that holds this lock makes files here. The system gives it back
/// when the command ends, however it ends.
fn lock(directory: &Path) -> Result<File, Failure> {
    let path = directory.join("lock");
    let mut options = OpenOptions::new();
    let file = options.write(true).create(true).truncate(false).mode(0o600).open(&path);
    let file = file.map_err(|error| files::failure(&path, &error))?;
    flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
        if error == rustix::io::Errno::WOULDBLOCK {
            let message = format!("another list close is at work in {}", directory.display());
            return Failure::new(Exit::File, "busy", message);
        }
        files::failure(&path, &error.into())
    })?;
    Ok(file)
}

/// The file that is written before it gets the name `path`. One that is there is of a
/// command that was interrupted: the lock says that none is at work.
fn new_beside(path: &Path) -> Result<NewFile, Failure> {
    remove_beside(path)?;
    list::beside(path)
}

fn remove_beside(path: &Path) -> Result<(), Failure> {
    let old = list::name_beside(path);
    match std::fs::remove_file(&old) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(files::failure(&old, &error)),
        _ => Ok(()),
    }
}

/// What this run has done so far, for the output however it ends.
#[derive(Default)]
struct Done {
    closed: Option<(u64, u64)>,
    registered: Vec<u64>,
    warnings: Vec<Value>,
}

impl Done {
    fn warn(&mut self, more: impl IntoIterator<Item = Value>) {
        for warning in more {
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
        }
    }

    /// The warnings of a registration, which are the same for each list.
    fn take_warnings(&mut self, members: &mut Members) {
        if let Some(Value::Array(more)) = members.remove("warnings") {
            self.warn(more);
        }
    }
}

pub(crate) fn close(options: &Close) -> Result<Members, Failure> {
    subject::check(&options.series, options.allow_personal_subject)?;
    let asked = options.asking.open()?;
    let key = options.key.open(files::read_private_key, files::read_public_key)?;
    let mut directory = Directory::open(options)?;
    let mut done = Done::default();
    let ended = run(options, &asked, &key, &mut directory, &mut done);
    let ended = ended.map_err(|mut failure| {
        done.take_warnings(&mut failure.members);
        failure
    });
    let mut out = members(json!({
        "directory": options.directory.display().to_string(),
        "series": options.series,
        "closed": done.closed.map(|(number, _)| number),
        "lines": done.closed.map(|(_, lines)| lines),
        "registered": done.registered,
        "waiting": directory.waiting(),
        "warnings": done.warnings,
    }));
    match ended {
        Ok(()) => Ok(out),
        Err(mut failure) => {
            failure.members.append(&mut out);
            Err(failure)
        }
    }
}

fn run(
    options: &Close,
    asked: &Asked,
    key: &Key,
    directory: &mut Directory,
    done: &mut Done,
) -> Result<(), Failure> {
    let signing = Signing {
        key,
        issuer: &options.issuer,
        series: &options.series,
        certificates: options.certificates.as_deref(),
    };
    for number in directory.unsigned() {
        let warnings = directory.sign(number, &signing)?;
        done.warn(warnings.into_iter().map(Value::from));
    }
    if options.has_files() {
        let number = directory.next()?;
        let path = directory.file(number, "list");
        remove_beside(&path)?;
        let from = options.files_from.as_deref();
        let lines = list::write_list(&path, &options.files, from, options.keep_paths)?;
        // From here on the files are in a list, whatever comes.
        done.closed = Some((number, lines));
        directory.lists.insert(number);
        let warnings = directory.sign(number, &signing)?;
        done.warn(warnings.into_iter().map(Value::from));
    }

    let (start, mut first) = (Instant::now(), None);
    for number in directory.waiting() {
        let left = asked.limits.deadline.saturating_sub(start.elapsed());
        if left.is_zero() {
            let message = "the time of --timeout is over, and more lists wait: the next run sends \
                           them";
            first.get_or_insert_with(|| Failure::new(Exit::NotRegistered, "time", message));
            break;
        }
        match directory.register(number, asked, left) {
            Ok(mut found) => {
                done.registered.push(number);
                done.take_warnings(&mut found);
            }
            Err(mut failure) => {
                done.take_warnings(&mut failure.members);
                // About this statement, and not about the service.
                let is_of_one = matches!(failure.kind().0, Exit::Refused | Exit::Input);
                first.get_or_insert_with(|| failure.with("number", number));
                if !is_of_one {
                    break;
                }
            }
        }
    }
    first.map_or(Ok(()), Err)
}
