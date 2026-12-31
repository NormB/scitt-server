// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Many files in one statement: a list of them, of which each line is checked
//! alone and can be removed.
//!
//! The form is in section 24 of the
//! [specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md).
//! A [`Line`] has the digest of a file, its name and a random number. A
//! [`List`] is the Merkle tree over the lines. Its issuer signs the
//! [head](List::head), and a [`Proof`] shows one line to somebody who has
//! nothing else of the list.
//!
//! ```
//! use scitt::list::{Entry, Line, List};
//! use scitt::statement::HashAlgorithm;
//!
//! # let (first, second) = ([1; 32], [2; 32]);
//! // `first` and `second` are 32 bytes from the random source of the system.
//! let digest = |content| scitt::list::file_digest(content);
//! let mut list = List::new();
//! list.push(&Line::new(&first, &digest(b"one call"), "call-1.vcon")?.into())?;
//! list.push(&Line::new(&second, &digest(b"another"), "call-2.vcon")?.into())?;
//! let draft = list.draft("https://issuer.example", "urn:example:calls", 1, 1_798_000_000)?;
//! # Ok::<(), scitt::Error>(())
//! ```
//!
//! # What a list does not show
//!
//! - That it is complete. A signer can leave a file out.
//! - That a removed file is gone. Nobody signs a `removed` line, and a list can
//!   have one from the start.
//! - Its lines, until the statement is signed.
//!
//! **A random number is never made from a key, a seed, a counter or the file**,
//! and is deleted with the file. Whoever has it can try which file the hash of
//! a removed line belongs to.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead, Read as _, Write};
use std::ops::RangeInclusive;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::cbor::Value;
use crate::checkpoint::{note, read_number};
use crate::cose;
use crate::crypto::sha256;
use crate::statement::{Draft, HashAlgorithm, VerifiedStatement};
use crate::tree::{self, Hash, Subtree, TreeError};
use crate::{Category, Error};

/// The content type of a head, in the statement about it. No program signs a
/// file of somebody else under it.
pub const CONTENT_TYPE: &str = "text/plain; scitt-list=1";

/// The most lines of a list.
pub const MAX_LINES: u64 = 1_048_576;

/// The longest name of a file, in bytes.
pub const MAX_NAME_LEN: usize = 1024;

/// The longest proof that is read, in bytes.
pub const MAX_PROOF_LEN: usize = 1_048_576;

const ALGORITHM: &str = "sha256";
const REMOVED: &str = "removed ";
const PROOF_FORMAT: &str = "scitt-list-proof/1";

const NAME_TWICE: &str = "a list has a name twice";

/// The bytes of the longest line, without its line end.
const MAX_LINE_LEN: usize = 64 + 1 + ALGORITHM.len() + 1 + 64 + 1 + MAX_NAME_LEN;

const fn proof(rule: &'static str) -> Error {
    Error::new(Category::Proof, rule)
}

/// The digest that a line has of a file: its SHA-256. For a large file,
/// [`HashAlgorithm::hasher`] takes the content piece by piece.
#[must_use]
pub fn file_digest(content: &[u8]) -> Hash {
    sha256(&[content])
}

fn hex(hash: &Hash) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digits = hash.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    digits.map(|digit| char::from(DIGITS[usize::from(digit)])).collect()
}

/// A hash in 64 hexadecimal digits, all in lower case.
fn read_hex(text: &str) -> Option<Hash> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let digits = <&[u8; 64]>::try_from(text.as_bytes()).ok()?;
    let mut hash = [0; 32];
    for (byte, pair) in hash.iter_mut().zip(digits.chunks_exact(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(hash)
}

fn check_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(note("a name in a list has 1 to 1,024 bytes"));
    }
    if name.starts_with(' ') || name.ends_with(' ') {
        return Err(note("a name in a list has a space at its start or its end"));
    }
    if name.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        return Err(note("a name in a list has a control character or a line end"));
    }
    Ok(())
}

/// The line of one file: a random number, the digest of the file, and its name.
#[derive(Clone, PartialEq, Eq)]
pub struct Line {
    text: String,
    random: Hash,
    digest: Hash,
}

impl Line {
    /// Where the name starts.
    const NAME: usize = MAX_LINE_LEN - MAX_NAME_LEN;

    /// A line for the file with this SHA-256. `random` comes from the random
    /// source of the system, new for each line.
    ///
    /// The name can say something about a person. It is in the list and in the
    /// proof of this line, and nowhere else.
    ///
    /// # Errors
    ///
    /// [`Category::Note`] for a name or a random number that no list can have.
    pub fn new(random: &[u8; 32], digest: &Hash, name: &str) -> Result<Self, Error> {
        check_name(name)?;
        if *random == [0; 32] {
            return Err(note("the random number of a line is zero"));
        }
        let mut text = String::with_capacity(Self::NAME + name.len());
        // Room for all of it from the start, so that no copy is left behind.
        text.push_str(&Zeroizing::new(hex(random)));
        for part in [" ", ALGORITHM, " ", &hex(digest), " ", name] {
            text.push_str(part);
        }
        Ok(Self { text, random: *random, digest: *digest })
    }

    /// Reads a line without its line end.
    ///
    /// # Errors
    ///
    /// [`Category::Note`], and [`Category::Unsupported`] for a digest that is
    /// not one of SHA-256.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut fields = text.splitn(4, ' ');
        let mut field = || fields.next().ok_or(note("a line of a list has four fields"));
        let (random, algorithm, digest, name) = (field()?, field()?, field()?, field()?);
        let random = read_hex(random).ok_or(note("a random number has not 64 digits in hex"))?;
        if algorithm != ALGORITHM {
            return Err(Error::new(Category::Unsupported, "a digest in a list is one of sha256"));
        }
        let digest = read_hex(digest).ok_or(note("a digest has not 64 digits in hex"))?;
        Self::new(&random, &digest, name)
    }

    /// The line, without its line end: what is hashed.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The SHA-256 of the file.
    #[must_use]
    pub const fn digest(&self) -> &Hash {
        &self.digest
    }

    /// The name of the file. **It is only text:** it can look like a path, and
    /// can have marks that change the direction of writing.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.text[Self::NAME..]
    }

    /// The leaf of this line in the tree.
    #[must_use]
    pub fn leaf_hash(&self) -> Hash {
        tree::leaf_hash(self.text.as_bytes())
    }
}

/// The random number is erased, also in the text.
impl Drop for Line {
    fn drop(&mut self) {
        self.text.zeroize();
        self.random.zeroize();
    }
}

/// Without the random number, which must not get into a journal.
impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Line").field("name", &self.name()).finish_non_exhaustive()
    }
}

/// What a line of a list says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Entry {
    /// A file.
    Line(Line),
    /// The leaf of a line that was removed. Nobody signs that it was: a list
    /// can have such a line from the start.
    Removed(Hash),
}

impl Entry {
    /// Reads a line of a list without its line end.
    ///
    /// # Errors
    ///
    /// Those of [`Line::read`].
    pub fn read(text: &str) -> Result<Self, Error> {
        let Some(hash) = text.strip_prefix(REMOVED) else {
            return Line::read(text).map(Self::Line);
        };
        let rule = "a removed line has not 64 digits in hex";
        read_hex(hash).map(Self::Removed).ok_or(note(rule))
    }

    /// The leaf in the tree, which is the same before and after a removal.
    #[must_use]
    pub fn leaf_hash(&self) -> Hash {
        match self {
            Self::Line(line) => line.leaf_hash(),
            Self::Removed(hash) => *hash,
        }
    }
}

impl From<Line> for Entry {
    fn from(line: Line) -> Self {
        Self::Line(line)
    }
}

/// The line as the list has it, without its line end.
impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(line) => f.write_str(line.as_str()),
            Self::Removed(hash) => write!(f, "{REMOVED}{}", hex(hash)),
        }
    }
}

/// Why a list is not read, or a line of it not removed.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListError {
    /// The list cannot be read, or the new one not written.
    Io(io::Error),
    /// A line breaks a rule. The first line has the number 1.
    Line(u64, Error),
    /// The list has no line with the name at this place of the names asked for.
    NoSuchName(usize),
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Line(number, error) => write!(f, "line {number}: {error}"),
            Self::NoSuchName(place) => write!(f, "no line has name number {}", place + 1),
        }
    }
}

impl std::error::Error for ListError {}

impl From<io::Error> for ListError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The lines of a list one after the other, in memory for one line.
///
/// Each is checked alone. [`List`] knows that no name is there twice, and how many
/// lines there can be.
#[derive(Debug)]
pub struct Lines<R> {
    input: R,
    number: u64,
}

impl<R: BufRead> Lines<R> {
    /// Reads from `input`.
    pub const fn new(input: R) -> Self {
        Self { input, number: 0 }
    }

    fn read(&mut self) -> Result<Option<Entry>, ListError> {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE_LEN + 1));
        let limit = u64::try_from(MAX_LINE_LEN + 1).unwrap_or(u64::MAX);
        self.input.by_ref().take(limit).read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Ok(None);
        }
        self.number += 1;
        let wrong = |error| ListError::Line(self.number, error);
        if line.pop() != Some(b'\n') {
            return Err(wrong(note("a line of a list is too long or has no line end")));
        }
        let text = std::str::from_utf8(&line).map_err(|_| wrong(note("a list is not in UTF-8")))?;
        Entry::read(text).map(Some).map_err(wrong)
    }
}

/// Ends after the first error.
impl<R: BufRead> Iterator for Lines<R> {
    type Item = Result<Entry, ListError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.number == u64::MAX {
            return None;
        }
        let found = self.read().transpose();
        if !matches!(found, Some(Ok(_))) {
            self.number = u64::MAX;
        }
        found
    }
}

const fn too_many() -> Error {
    Error::new(Category::Limit, "a list has at most 1,048,576 lines")
}

/// The tree over the lines of a list. It keeps no line, only hashes: about 130
/// bytes for each.
#[derive(Clone, Default)]
pub struct List {
    /// The hashes of the complete subtrees, by their level.
    levels: Vec<Vec<Hash>>,
    /// The SHA-256 of each name.
    names: BTreeSet<Hash>,
    /// The SHA-256 of each random number, so that none of them is kept.
    randoms: BTreeSet<Hash>,
}

/// Its size and its root.
impl fmt::Debug for List {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let root = hex(&self.root());
        f.debug_struct("List")
            .field("len", &self.len())
            .field("root", &root)
            .finish_non_exhaustive()
    }
}

impl List {
    /// A list without lines, which can be signed as it is.
    #[must_use]
    pub const fn new() -> Self {
        Self { levels: Vec::new(), names: BTreeSet::new(), randoms: BTreeSet::new() }
    }

    /// Reads a whole list.
    ///
    /// # Errors
    ///
    /// [`ListError::Io`] and [`ListError::Line`].
    pub fn read(input: impl BufRead) -> Result<Self, ListError> {
        let mut list = Self::new();
        for (number, entry) in (1..).zip(Lines::new(input)) {
            list.push(&entry?).map_err(|error| ListError::Line(number, error))?;
        }
        Ok(list)
    }

    /// Adds a line at the end.
    ///
    /// # Errors
    ///
    /// [`Category::Note`] if the list has the name or the random number
    /// already, and [`Category::Limit`] for more than [`MAX_LINES`]. The list
    /// is unchanged then.
    pub fn push(&mut self, entry: &Entry) -> Result<(), Error> {
        if self.len() >= MAX_LINES {
            return Err(too_many());
        }
        if let Entry::Line(line) = entry {
            let name = sha256(&[line.name().as_bytes()]);
            if self.names.contains(&name) {
                return Err(note(NAME_TWICE));
            }
            if !self.randoms.insert(sha256(&[&line.random])) {
                return Err(note("a list has a random number twice"));
            }
            self.names.insert(name);
        }
        let mut hash = entry.leaf_hash();
        for level in 0.. {
            if level == self.levels.len() {
                self.levels.push(Vec::new());
            }
            let hashes = &mut self.levels[level];
            hashes.push(hash);
            let [.., left, right] = &hashes[..] else { break };
            if hashes.len() % 2 == 1 {
                break;
            }
            hash = tree::node_hash(left, right);
        }
        Ok(())
    }

    /// The number of lines, with the removed ones.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.levels.first().map_or(0, |leaves| leaves.len() as u64)
    }

    /// Whether the list has no line.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn hash_of(&self, subtree: Subtree) -> Result<Hash, TreeError> {
        let place = usize::try_from(subtree.index).ok();
        let level = self.levels.get(subtree.level as usize);
        level.and_then(|hashes| hashes.get(place?)).copied().ok_or(TreeError::MissingHash)
    }

    /// The root of the tree.
    #[must_use]
    pub fn root(&self) -> Hash {
        // The last subtree of each level that has no neighbour, the smallest first.
        let single = self.levels.iter().filter(|hashes| hashes.len() % 2 == 1);
        let single = single.filter_map(|hashes| hashes.last()).copied();
        single.reduce(|root, left| tree::node_hash(&left, &root)).unwrap_or(tree::EMPTY_ROOT)
    }

    /// The three lines whose SHA-256 the issuer signs.
    #[must_use]
    pub fn head(&self) -> String {
        head(self.len(), &self.root())
    }

    /// The statement about this list, to be signed: list `number` of `series`,
    /// closed at `closed_at` in seconds since 1970.
    ///
    /// Whoever reads the log sees the series, the number and the time. So the
    /// name of a series says nothing about persons. **Sign a number once**, and
    /// keep the signed bytes before you send them: the same bytes are the same
    /// entry when they are sent again.
    ///
    /// # Errors
    ///
    /// [`Category::Claims`] if the issuer or the series is empty, or for the
    /// number 0 or one over 2^63 - 1.
    pub fn draft(
        &self,
        issuer: &str,
        series: &str,
        number: u64,
        closed_at: i64,
    ) -> Result<Draft, Error> {
        let subject = format!("{series}/{number}");
        read_subject(&subject)?;
        let digest = sha256(&[self.head().as_bytes()]);
        let draft = Draft::hash_envelope(issuer, &subject, HashAlgorithm::Sha256, &digest)?;
        Ok(draft.preimage_content_type(CONTENT_TYPE).issued_at(closed_at))
    }

    /// The proof for `line`, which is at `place`, counted from 0.
    /// `statement` is the signed statement about this list, with its receipts.
    ///
    /// # Errors
    ///
    /// [`Category::Proof`] if the list has another line at that place.
    pub fn proof(&self, place: u64, line: Line, statement: Vec<u8>) -> Result<Proof, Error> {
        let path = tree::inclusion_proof(place, self.len(), |subtree| self.hash_of(subtree))?;
        if self.hash_of(Subtree { level: 0, index: place })? != line.leaf_hash() {
            return Err(proof("the list has another line at this place"));
        }
        Ok(Proof { line, size: self.len(), place, path, statement })
    }
}

fn head(size: u64, root: &Hash) -> String {
    format!("scitt-list/1\n{size}\n{}\n", hex(root))
}

/// Copies a list and writes `removed` with its leaf in place of each line with
/// one of `names`. The root stays the same, so every other proof does too.
///
/// It reports a missing name after the last line, so `output` is a new file
/// that takes the place of the old one only after success. **The file, its
/// proof and every other copy of its random number are for the caller to
/// delete:** also the old list, of which a disk or a snapshot can keep the blocks,
/// and the buffer of `input`.
///
/// # Errors
///
/// Those of [`List::read`], and [`ListError::NoSuchName`].
pub fn remove(
    input: impl BufRead,
    mut output: impl Write,
    names: &[&str],
) -> Result<List, ListError> {
    let (mut list, mut found) = (List::new(), BTreeSet::new());
    for (number, entry) in (1..).zip(Lines::new(input)) {
        let mut entry = entry?;
        if let Entry::Line(line) = &entry {
            if let Some(name) = names.iter().find(|name| **name == line.name()) {
                if !found.insert(*name) {
                    return Err(ListError::Line(number, note(NAME_TWICE)));
                }
                // Before it gets into `list`, which keeps a hash of each name.
                entry = Entry::Removed(line.leaf_hash());
            }
        }
        list.push(&entry).map_err(|error| ListError::Line(number, error))?;
        writeln!(output, "{entry}")?;
    }
    output.flush()?;
    match names.iter().position(|name| !found.contains(name)) {
        Some(place) => Err(ListError::NoSuchName(place)),
        None => Ok(list),
    }
}

/// The members of a proof, in the order in which they are written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    format: String,
    line: String,
    size: u64,
    place: u64,
    path: Vec<String>,
    statement: String,
}

/// One line of a list with its way to the signed head, **not** checked.
///
/// Whoever gets one learns how many lines the list has and which place this one
/// has, and nothing of another line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    line: Line,
    size: u64,
    place: u64,
    path: Vec<Hash>,
    statement: Vec<u8>,
}

impl Proof {
    /// Reads a proof of at most [`MAX_PROOF_LEN`] bytes. Nothing is checked but
    /// its form.
    ///
    /// # Errors
    ///
    /// Those of [`Line::read`]; [`Category::Unsupported`] for another format;
    /// [`Category::Limit`]; and [`Category::Proof`] if the size, the place and
    /// the length of the path do not fit.
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        if text.len() > MAX_PROOF_LEN {
            return Err(Error::new(Category::Limit, "a proof has at most 1,048,576 bytes"));
        }
        // This also refuses an array with the same values, which serde would read.
        let object = text.strip_suffix(b"\n").unwrap_or(text);
        if !(object.starts_with(b"{") && object.ends_with(b"}")) {
            return Err(note(
                "a proof is one JSON object with nothing before it, and at most one line end after it",
            ));
        }
        let members: Members = serde_json::from_slice(text)
            .map_err(|_| note("a proof is not JSON with exactly its six members"))?;
        if members.format != PROOF_FORMAT {
            return Err(Error::new(Category::Unsupported, "the proof has another format"));
        }
        let line = Line::read(&members.line)?;
        let (size, place) = (members.size, members.place);
        if size > MAX_LINES {
            return Err(too_many());
        }
        if place >= size {
            return Err(TreeError::IndexOutOfRange.into());
        }
        let hashes = path_len(place, size);
        if members.path.len() < hashes {
            return Err(TreeError::PathTooShort.into());
        }
        if members.path.len() > hashes {
            return Err(TreeError::PathTooLong.into());
        }
        let path = members.path.iter().map(|hash| read_hex(hash)).collect::<Option<_>>();
        let path = path.ok_or(note("a hash of the path has not 64 digits in hex"))?;
        let statement = URL_SAFE_NO_PAD.decode(members.statement);
        let statement = statement.map_err(|_| note("the statement is not in base64url"))?;
        Ok(Self { line, size, place, path, statement })
    }

    /// The line. **It is not checked.**
    #[must_use]
    pub const fn line(&self) -> &Line {
        &self.line
    }

    /// The bytes of the statement, with its receipts. It is not checked.
    #[must_use]
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }

    /// Checks that the file with the SHA-256 `digest` is in the list that
    /// `statement` is about.
    ///
    /// `statement` is the one of [`statement`](Self::statement), read and
    /// verified with the key of its issuer. **This looks at no receipt.** Whether a
    /// log has the list, and since when, is said by a
    /// [receipt](crate::receipt::Receipt) of the statement alone: check one too.
    ///
    /// # Errors
    ///
    /// [`Category::Proof`] if the file is another one or the path does not lead
    /// to the signed head, and those of [`ListStatement::read`].
    pub fn check<'a>(
        &self,
        digest: &Hash,
        statement: &VerifiedStatement<'a>,
    ) -> Result<Listed<'a>, Error> {
        let list = ListStatement::read(statement)?;
        if self.line.digest != *digest {
            return Err(proof("the line is about another file"));
        }
        let leaf = self.line.leaf_hash();
        let root = tree::root_from_inclusion(&leaf, self.place, self.size, &self.path)?;
        if sha256(&[head(self.size, &root).as_bytes()]) != list.payload {
            return Err(proof("the path does not lead to the head that was signed"));
        }
        Ok(Listed { list, size: self.size, place: self.place })
    }
}

/// The JSON of the file, with a line end.
impl fmt::Display for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let members = Members {
            format: PROOF_FORMAT.to_owned(),
            line: self.line.text.clone(),
            size: self.size,
            place: self.place,
            path: self.path.iter().map(hex).collect(),
            statement: URL_SAFE_NO_PAD.encode(&self.statement),
        };
        writeln!(f, "{}", serde_json::to_string(&members).map_err(|_| fmt::Error)?)
    }
}

/// The number of hashes from the leaf at `place` up to the root of a tree with
/// `size` leaves. `place` is below `size`.
const fn path_len(place: u64, size: u64) -> usize {
    // Up to the level where the leaf and the last one meet each step has a
    // neighbour. From there on only a step from the right has one.
    let shared = u64::BITS - (place ^ (size - 1)).leading_zeros();
    (shared + (place >> shared).count_ones()) as usize
}

/// The series and the number that a subject has.
fn read_subject(subject: &str) -> Result<(&str, u64), Error> {
    let rule = "the subject of a list is its series, a slash and a number from 1 on";
    let read = || {
        let (series, number) = subject.rsplit_once('/')?;
        let number = read_number(number).filter(|number| *number > 0)?;
        (!series.is_empty()).then_some((series, number))
    };
    read().ok_or(Error::new(Category::Claims, rule))
}

/// What a verified statement says about a list. It names no line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListStatement<'a> {
    /// The series of lists. Each writer has one of its own.
    pub series: &'a str,
    /// The number of this list in its series, from 1 on. Two different lists
    /// with one number are a fault of their issuer.
    pub number: u64,
    /// When the list was closed, in seconds since 1970, by the issuer's word.
    pub closed_at: i64,
    /// The SHA-256 of the head.
    pub payload: Hash,
}

impl<'a> ListStatement<'a> {
    /// Reads a statement about a list.
    ///
    /// # Errors
    ///
    /// [`Category::Header`] if the statement is about something else, such as a
    /// file that looks like a head; [`Category::Claims`] without a time, or for
    /// a subject without a number; [`Category::Unsupported`] for another hash
    /// than SHA-256.
    pub fn read(statement: &VerifiedStatement<'a>) -> Result<Self, Error> {
        let content_type =
            statement.statement().cose().protected().get(cose::PREIMAGE_CONTENT_TYPE);
        if !matches!(content_type, Some(Value::Text(text)) if text == CONTENT_TYPE) {
            return Err(Error::new(Category::Header, "the statement is not about a list"));
        }
        let digest = match statement.hash_envelope()? {
            Some((HashAlgorithm::Sha256, digest)) => digest.try_into().ok(),
            _ => None,
        };
        let rule = "a list is signed by its SHA-256";
        let payload = digest.ok_or(Error::new(Category::Unsupported, rule))?;
        let (series, number) = read_subject(statement.subject())?;
        let rule = "the statement about a list has no time";
        let closed_at = statement.issued_at().ok_or(Error::new(Category::Claims, rule))?;
        Ok(Self { series, number, closed_at, payload })
    }
}

/// What a checked [`Proof`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Listed<'a> {
    /// The list that has the file.
    pub list: ListStatement<'a>,
    /// Its number of lines. It can have lines without a file, so this is not the
    /// number of files.
    pub size: u64,
    /// The place of the line in the proof, from 0 on. A list can have the leaf of
    /// this line a second time, as a removed one, so another place can be shown too.
    pub place: u64,
}

/// The lists of one series that somebody has, to find what is missing between them
/// and which number was signed twice.
///
/// **It cannot find that the newest list is missing**, or one before the first that
/// was added: nothing here says that there should be one.
#[derive(Debug, Clone, Default)]
pub struct Series {
    /// The issuer, and the name of the series.
    name: Option<(String, String)>,
    /// The heads that were signed under each number.
    lists: BTreeMap<u64, BTreeSet<Hash>>,
}

impl Series {
    /// A series of which no list is known yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { name: None, lists: BTreeMap::new() }
    }

    /// Adds the statement about a list. The same list twice is no fault.
    ///
    /// # Errors
    ///
    /// Those of [`ListStatement::read`], and [`Category::Claims`] if it is of
    /// another issuer or another series than the first one.
    pub fn add<'a>(
        &mut self,
        statement: &VerifiedStatement<'a>,
    ) -> Result<ListStatement<'a>, Error> {
        let list = ListStatement::read(statement)?;
        let (issuer, series) = (statement.issuer(), list.series);
        let name = self.name.get_or_insert_with(|| (issuer.to_owned(), series.to_owned()));
        if (name.0.as_str(), name.1.as_str()) != (issuer, series) {
            let rule = "the list is of another issuer or another series";
            return Err(Error::new(Category::Claims, rule));
        }
        self.lists.entry(list.number).or_default().insert(list.payload);
        Ok(list)
    }

    /// The smallest and the largest number.
    #[must_use]
    pub fn numbers(&self) -> Option<RangeInclusive<u64>> {
        Some(*self.lists.keys().next()?..=*self.lists.keys().next_back()?)
    }

    /// The numbers between the smallest and the largest that no list has.
    pub fn missing(&self) -> impl Iterator<Item = RangeInclusive<u64>> + '_ {
        let pairs = self.lists.keys().zip(self.lists.keys().skip(1));
        pairs.filter(|(before, after)| *after - *before > 1).map(|(b, a)| b + 1..=a - 1)
    }

    /// The numbers under which different lists were signed.
    pub fn twice(&self) -> impl Iterator<Item = u64> + '_ {
        self.lists.iter().filter(|(_, heads)| heads.len() > 1).map(|(number, _)| *number)
    }
}
