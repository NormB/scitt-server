// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command `find`, and the search in the public statements of a scitt-server
//! that the tool for an agent makes, too. Nothing that it finds is checked.

use std::fmt;
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;
use std::str::FromStr;

use clap::{ArgGroup, Args};
use scitt::checkpoint::SignedCheckpoint;
use scitt::statement::Statement;
use scitt::tree::Hash;
use scitt_client::{Client, Error, Resource};
use serde_json::{Value, json};

use crate::bundle;
use crate::commands::{Print, Service, statement_to_json};
use crate::digest::GivenDigest;
use crate::files;
use crate::report::{Exit, Failure, Members, hex, members};

/// The entries of one file with statements.
const FILE: u64 = bundle::LEN as u64;

const NOT_COMPARED: &str = "Nobody compared whether this is still the same log: --since has no root, or \
    the service does not say which one it had there";

const AFTER_HELP: &str = "\
Nothing that it finds is checked: fetch-entry gets an entry with a receipt that is.

With --since, for a timer: keep `next_since` of the output, and give it to the next run. It
stays the same until one run has read all new entries, so none is missed. If --limit left
some out, give a higher one, or go on with --before and the same --since. After the last of
these runs the next --since is `newest` of the first. The root is compared with what the service
says itself: that finds an older log that grew again, and no service that lies.

Exit status: 0 something fits, 4 the log has fewer entries
than --since says, or another root, 6 the log waits for its witnesses, 7 no connection, 9 the service
does not show its log, 10 nothing fits: `no-match` if the whole log was read, else `not-all-read`.
All of them: scitt-client --help and https://scitt-server.com/docs/errors/";

#[derive(Args)]
#[command(
    after_help = AFTER_HELP,
    group = ArgGroup::new("what")
        .args(["issuer", "subject", "file", "digest"])
        .required(true)
        .multiple(true)
)]
pub(crate) struct Find {
    #[command(flatten)]
    service: Service,
    /// Entries of this issuer, by its exact name
    #[arg(long, value_name = "NAME")]
    issuer: Option<String>,
    /// Entries about this subject. With * at its end it stands for all subjects
    /// that begin so
    #[arg(long, value_name = "TEXT")]
    subject: Option<String>,
    /// Entries about this file. Its digest is compared here, and nothing about it
    /// is sent
    #[arg(long, value_name = "FILE", conflicts_with = "digest")]
    file: Option<PathBuf>,
    /// Entries about what has this digest: sha-256:HEX, or with sha-384 or
    /// sha-512. It finds only statements with this kind of digest
    #[arg(long, value_name = "HASH:HEX")]
    digest: Option<GivenDigest>,
    /// The most entries to show
    #[arg(long, value_name = "N", default_value_t = 20,
          value_parser = clap::value_parser!(u16).range(1..))]
    limit: u16,
    /// Read so many entries of the log, the newest first
    #[arg(long, value_name = "N", default_value_t = 4096, conflicts_with = "all",
          value_parser = clap::value_parser!(u64).range(1..))]
    newest: u64,
    /// Read the whole log
    #[arg(long)]
    all: bool,
    /// Begin before the entry with this index: `next_before` of an earlier search,
    /// to go on
    #[arg(long, value_name = "N")]
    before: Option<u64>,
    /// Read only entries from this index on: `next_since` of an earlier search, or 0 the
    /// first time, to see what is new. That has the root of the log after a colon, and it
    /// is compared. Then exit status 10 with `nothing-new` says that
    /// nothing new fits
    #[arg(long, value_name = "N[:ROOT]", conflicts_with_all = ["newest", "all"])]
    since: Option<Since>,
    #[command(flatten)]
    pub(crate) print: Print,
}

/// Where an earlier search ended.
#[derive(Debug, Clone)]
struct Since {
    index: u64,
    /// That of the log until there, in hexadecimal digits.
    root: Option<String>,
}

impl FromStr for Since {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const FORM: &str = "it is a number, or a number, a colon and 64 hexadecimal digits";
        let (index, root) = match text.split_once(':') {
            Some((index, root)) => {
                if root.len() != 64 || !root.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(FORM);
                }
                (index, Some(root.to_ascii_lowercase()))
            }
            None => (text, None),
        };
        Ok(Self { index: index.parse().map_err(|_| FORM)?, root })
    }
}

impl fmt::Display for Since {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.index.fmt(f)?;
        self.root.as_ref().map_or(Ok(()), |root| write!(f, ":{root}"))
    }
}

/// What a statement has to have. All that is there has to fit.
pub(crate) struct Filter<'a> {
    pub(crate) issuer: Option<&'a str>,
    pub(crate) subject: Option<&'a str>,
    /// How the subject begins.
    pub(crate) subject_prefix: Option<&'a str>,
    /// Digests of one content under different hashes: one of them is enough.
    pub(crate) digests: Option<Vec<GivenDigest>>,
}

impl Filter<'_> {
    /// Without anything to look for, which the options of the command never are.
    #[cfg(feature = "mcp")]
    pub(crate) const fn is_empty(&self) -> bool {
        self.issuer.is_none()
            && self.subject.is_none()
            && self.subject_prefix.is_none()
            && self.digests.is_none()
    }

    fn fits(&self, statement: &Statement) -> bool {
        let is_about = |digests: &Vec<GivenDigest>| match statement.cose().hash_envelope() {
            Ok(Some((hash, bytes))) => {
                digests.iter().any(|digest| digest.hash == hash && digest.bytes == bytes)
            }
            _ => false,
        };
        let subject = statement.subject();
        self.issuer.is_none_or(|issuer| issuer == statement.issuer())
            && self.subject.is_none_or(|exact| exact == subject)
            && self.subject_prefix.is_none_or(|start| subject.starts_with(start))
            && self.digests.as_ref().is_none_or(is_about)
    }
}

/// How far back a search goes.
pub(crate) enum Reach {
    /// So many files of statements.
    #[cfg(feature = "mcp")]
    Files(u64),
    Entries(u64),
    /// The entries from this one on.
    Since(u64),
    All,
}

impl Reach {
    /// The first entry that is read if the last one is before `end`.
    fn oldest(&self, end: u64) -> u64 {
        match self {
            #[cfg(feature = "mcp")]
            Self::Files(files) => end.div_ceil(FILE).saturating_sub(*files) * FILE,
            Self::Entries(entries) => end.saturating_sub(*entries),
            Self::Since(first) => end.min(*first),
            Self::All => 0,
        }
    }
}

pub(crate) struct Question<'a> {
    pub(crate) filter: Filter<'a>,
    /// Only entries with a lower index than this.
    pub(crate) before: Option<u64>,
    pub(crate) reach: Reach,
    /// The most matches.
    pub(crate) limit: usize,
}

/// An entry that fits.
pub(crate) struct Match {
    /// Its place in the log, from 0.
    pub(crate) index: u64,
    /// In seconds since 1970.
    pub(crate) registered_at: u64,
    pub(crate) statement: Statement,
}

/// What a search found, and in which part of the log.
pub(crate) struct Searched {
    /// The newest first.
    pub(crate) matches: Vec<Match>,
    /// The entries of the log.
    size: u64,
    root: Hash,
    /// The entries from this one to the one before `end` were read.
    from: u64,
    end: u64,
    unreadable: u32,
    /// Why it ended before it had read all that it should.
    pub(crate) broken: Option<NoSearch>,
}

/// Why a log cannot be searched.
pub(crate) enum NoSearch {
    NoAnswer(Error),
    /// The service does not show its statements.
    NotOffered,
    /// There is a log, and too few witnesses have signed it yet.
    NoWitnesses,
    /// The statements came in another form than docs/spec.md defines.
    WrongForm,
}

impl From<Error> for NoSearch {
    fn from(error: Error) -> Self {
        Self::NoAnswer(error)
    }
}

/// What a search is going to read, for somebody who waits.
pub(crate) struct Plan {
    entries: u64,
    size: u64,
    /// About so many bytes, if the statements are as long as the newest.
    bytes: u64,
}

/// Searches the public statements of a scitt-server, from the newest back. `tell`
/// is called if they are in more than one file. An error after the first entries
/// is in the result, with what was found until then.
pub(crate) fn search(
    client: &Client,
    question: &Question<'_>,
    is_cancelled: &dyn Fn() -> bool,
    tell: &dyn Fn(&Plan),
) -> Result<Searched, NoSearch> {
    let (size, root) = newest(client)?;
    let end = question.before.unwrap_or(size).min(size);
    let oldest = question.reach.oldest(end);
    let mut found =
        Searched { matches: Vec::new(), size, root, from: end, end, unreadable: 0, broken: None };
    while found.from > oldest && found.matches.len() < question.limit && !is_cancelled() {
        let is_first = found.from == end;
        match found.read_file(client, question, oldest) {
            Ok(bytes) => {
                if is_first && found.from > oldest && found.matches.len() < question.limit {
                    let entries = end - oldest;
                    tell(&Plan { entries, size, bytes: bytes.saturating_mul(entries) });
                }
            }
            Err(error) if is_first => return Err(error),
            Err(error) => {
                found.broken = Some(error);
                break;
            }
        }
    }
    Ok(found)
}

/// The number of entries that the log shows, and its root.
fn newest(client: &Client) -> Result<(u64, Hash), NoSearch> {
    let checkpoint = client.get(Resource::Checkpoint)?;
    if checkpoint.is_none() && client.get(Resource::NewestCheckpoint)?.is_some() {
        return Err(NoSearch::NoWitnesses);
    }
    let checkpoint = checkpoint.and_then(|text| SignedCheckpoint::read(&text).ok());
    let checkpoint = checkpoint.ok_or(NoSearch::NotOffered)?;
    Ok((checkpoint.checkpoint().size(), *checkpoint.checkpoint().root()))
}

/// The root that the log says it had with `size` entries, if it says one.
fn root_at(client: &Client, size: u64) -> Option<Hash> {
    let text = client.get(Resource::CheckpointOf(size)).ok()??;
    let checkpoint = SignedCheckpoint::read(&text).ok()?;
    let checkpoint = checkpoint.checkpoint();
    (checkpoint.size() == size).then(|| *checkpoint.root())
}

impl Searched {
    /// Reads one more file, back to `oldest` or to the last match that is wanted.
    /// Returns how many bytes an entry has there.
    fn read_file(
        &mut self,
        client: &Client,
        question: &Question<'_>,
        oldest: u64,
    ) -> Result<u64, NoSearch> {
        let number = (self.from - 1) / FILE;
        let file = client.get(Resource::Statements(number))?.ok_or(NoSearch::NotOffered)?;
        let entries = bundle::read(&file).ok_or(NoSearch::WrongForm)?;
        let at = |index: u64| {
            usize::try_from(index.saturating_sub(number * FILE)).unwrap_or(bundle::LEN)
        };
        // Fewer than the checkpoint has: then it is not known what is missing.
        let wanted = entries.get(at(oldest)..at(self.from)).ok_or(NoSearch::WrongForm)?;
        for (time, bytes) in wanted.iter().rev() {
            self.from -= 1;
            match bytes.and_then(|bytes| Statement::read(bytes).ok()) {
                None => self.unreadable += 1,
                Some(statement) => {
                    if question.filter.fits(&statement) {
                        let index = self.from;
                        self.matches.push(Match { index, registered_at: *time, statement });
                    }
                }
            }
            if self.matches.len() == question.limit {
                break;
            }
        }
        Ok(file.len() as u64 / entries.len() as u64)
    }

    pub(crate) const fn is_whole(&self) -> bool {
        self.from == 0 && self.end == self.size
    }

    /// Where to go on, if older entries were not read.
    pub(crate) fn next_before(&self) -> Option<u64> {
        (self.from > 0).then_some(self.from)
    }

    /// Which part of the log was read.
    pub(crate) fn to_json(&self) -> Value {
        let is_some = self.from < self.end;
        json!({
            "from_index": is_some.then_some(self.from),
            "to_index": is_some.then(|| self.end - 1),
            "entries": self.end - self.from,
            "log_size": self.size,
            "whole_log": self.is_whole(),
            "not_readable": self.unreadable,
        })
    }
}

impl From<NoSearch> for Failure {
    fn from(error: NoSearch) -> Self {
        match error {
            NoSearch::NoAnswer(error) => error.into(),
            NoSearch::NotOffered => Self::new(
                Exit::Protocol,
                "not-offered",
                "the service has no public log that can be read this way",
            ),
            NoSearch::NoWitnesses => Self::new(
                Exit::Pending,
                "no-witnessed-checkpoint",
                "the service has a log, but too few of its witnesses have signed a checkpoint of \
                 it yet. Search again later",
            ),
            NoSearch::WrongForm => Self::new(
                Exit::Protocol,
                "statements",
                "the service sent a part of its log in a wrong form",
            ),
        }
    }
}

/// Says to somebody at a terminal why it takes a while.
fn tell(plan: &Plan) {
    if io::stderr().is_terminal() {
        let Plan { entries, size, bytes } = plan;
        let megabytes = bytes.div_ceil(1_000_000);
        eprintln!(
            "scitt-client find: reading up to {entries} of {size} entries, about {megabytes} MB"
        );
    }
}

pub(crate) fn find(options: &Find) -> Result<Members, Failure> {
    let digests = match (&options.file, &options.digest) {
        (Some(path), _) => Some(files::digests(path)?),
        (None, digest) => digest.clone().map(|digest| vec![digest]),
    };
    let subject = options.subject.as_deref();
    let subject_prefix = subject.and_then(|subject| subject.strip_suffix('*'));
    let question = Question {
        filter: Filter {
            issuer: options.issuer.as_deref(),
            subject: subject.filter(|_| subject_prefix.is_none()),
            subject_prefix,
            digests,
        },
        before: options.before,
        reach: match &options.since {
            Some(since) => Reach::Since(since.index),
            None if options.all => Reach::All,
            None => Reach::Entries(options.newest),
        },
        limit: options.limit.into(),
    };
    let client = options.service.client(false, Vec::new())?;
    let mut warnings = options.service.warnings();
    let mut found = search(&client, &question, &|| false, &tell)
        .map_err(|error| Failure::from(error).with("warnings", json!(warnings)))?;
    if let Some(since) = &options.since {
        match is_same_log(&client, since, &found) {
            Err(failure) => return Err(failure.with("warnings", json!(warnings))),
            Ok(true) => {}
            Ok(false) => warnings.push(NOT_COMPARED),
        }
    }
    let is_all_new = options.since.as_ref().is_some_and(|since| found.from <= since.index);

    let matches = found.matches.iter().map(|found| {
        let mut out = statement_to_json(found.statement.cose());
        out.insert("index".to_owned(), found.index.into());
        out.insert("registered_at".to_owned(), found.registered_at.into());
        Value::Object(out)
    });
    let newest = Since { index: found.size, root: Some(hex(&found.root)) }.to_string();
    let mut out = members(json!({
        "newest": newest,
        "matches": matches.collect::<Value>(),
        "searched": found.to_json(),
        "next_before": found.next_before().filter(|_| !is_all_new),
        "checked": false,
        "warnings": warnings,
    }));
    if let Some(since) = &options.since {
        // After --before nobody knows here whether the newer ones were read.
        let next =
            if is_all_new && found.end == found.size { newest.clone() } else { since.to_string() };
        out.insert("next_since".to_owned(), next.into());
    }
    let failure = match found.broken.take() {
        Some(error) => {
            Some(Failure::from(error).and(&format!("Go on with --before {}", found.from)))
        }
        None => found.matches.is_empty().then(|| match &options.since {
            Some(since) => nothing_new(since.index, &found),
            None => nothing(&found),
        }),
    };
    match failure {
        None => Ok(out),
        Some(mut failure) => {
            failure.members.append(&mut out);
            Err(failure)
        }
    }
}

/// Whether the log still has what an earlier search saw, as far as it says so itself.
/// `false` if that is not known.
fn is_same_log(client: &Client, since: &Since, found: &Searched) -> Result<bool, Failure> {
    let index = since.index;
    if index > found.size {
        return Err(fewer(index, found.size));
    }
    let Some(root) = &since.root else { return Ok(index == 0) };
    let now = if index == found.size { Some(found.root) } else { root_at(client, index) };
    if now.is_some_and(|now| hex(&now) != *root) {
        let message = format!(
            "the log had another root with {index} entries: this is another log, or it was changed. \
             Keep what you have of it, and ask the operator"
        );
        return Err(Failure::new(Exit::Check, "other-log", message));
    }
    Ok(now.is_some())
}

/// The log was longer before.
fn fewer(since: u64, size: u64) -> Failure {
    let message = format!(
        "the log has {size} entries, and --since says that it had {since}: this is another log, or \
         entries are lost. Keep what you have of it, and ask the operator"
    );
    Failure::new(Exit::Check, "older-log", &message)
}

fn nothing_new(since: u64, found: &Searched) -> Failure {
    let message = format!(
        "none of the {} entries from {since} on fits. That does not prove that there is none: a \
         service can leave entries out",
        found.end - found.from
    );
    Failure::new(Exit::NotAvailable, "nothing-new", &message)
}

/// Nothing fits: what that says depends on what was read.
fn nothing(found: &Searched) -> Failure {
    if found.is_whole() {
        let message = "no entry of the log fits. That does not prove that there is none: a \
            service can leave entries out";
        return Failure::new(Exit::NotAvailable, "no-match", message);
    }
    let (read, size) = (found.end - found.from, found.size);
    let message = match found.next_before() {
        Some(next) => format!(
            "none of the {read} entries that were read fits, and the log has {size}: go on with \
             --before {next}, or read the whole log with --all"
        ),
        None => format!(
            "none of the {read} oldest entries fits, and the log has {size}: leave out --before \
             to read the newer ones"
        ),
    };
    Failure::new(Exit::NotAvailable, "not-all-read", message)
}
