// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Checkpoints of a log and the cosignatures of its witnesses, in the text
//! formats of C2SP: [signed-note], [tlog-checkpoint] and [tlog-cosignature].
//!
//! A receipt shows that an entry is in *a* tree that the log signed. A
//! dishonest log can sign two. A witness signs a checkpoint only if it extends
//! the one it signed before, so a checkpoint with enough cosignatures is one
//! that others have seen too.
//!
//! ```
//! use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
//! use scitt::checkpoint::{Checkpoint, KeyLine, SignatureType, SignedCheckpoint};
//! use scitt::key::{KeyType, PublicKey};
//!
//! let public = |pair: &Ed25519KeyPair| {
//!     PublicKey::from_raw(KeyType::Ed25519, pair.public_key().as_ref())
//! };
//! let (log_pair, witness_pair) = (Ed25519KeyPair::generate()?, Ed25519KeyPair::generate()?);
//! let log = KeyLine::new("log.example/1", SignatureType::Ed25519, public(&log_pair)?)?;
//! let witness =
//!     KeyLine::new("witness.example", SignatureType::Ed25519Cosignature, public(&witness_pair)?)?;
//!
//! // The log signs its size and root.
//! let checkpoint = Checkpoint::new("log.example/1", 3, [7; 32])?;
//! let signature = log_pair.sign(&checkpoint.to_be_signed(&log, 0));
//! let mut note = SignedCheckpoint::new(checkpoint);
//! note.add_signature(&log, 0, signature.as_ref())?;
//!
//! // The witness adds its own signature, with the time.
//! let now = 1_798_000_000;
//! let signature = witness_pair.sign(&note.checkpoint().to_be_signed(&witness, now));
//! note.add_signature(&witness, now, signature.as_ref())?;
//!
//! // Anybody checks the text.
//! let note = SignedCheckpoint::read(note.to_string().as_bytes())?;
//! let verified = note.verify(&[log], &[witness])?;
//! assert_eq!(verified.checkpoint().size(), 3);
//! assert_eq!(verified.cosignatures()[0].time, now);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [signed-note]: https://c2sp.org/signed-note@v1.1.0
//! [tlog-checkpoint]: https://c2sp.org/tlog-checkpoint@v1.1.0
//! [tlog-cosignature]: https://c2sp.org/tlog-cosignature@v1.1.0

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::key::{KeyType, PublicKey};
use crate::tree::{self, EMPTY_ROOT, Hash, MAX_SIZE, TreeError};
use crate::{Category, Error, crypto};

/// The longest signed checkpoint read, in bytes.
pub const MAX_LEN: usize = 262_144;

/// The most signatures on a checkpoint.
pub const MAX_SIGNATURES: usize = 64;

/// The longest name of a log or a witness, in bytes.
const MAX_NAME_LEN: usize = 255;

pub(crate) const fn note(rule: &'static str) -> Error {
    Error::new(Category::Note, rule)
}

/// True for the name of a log or a witness: 1 to 255 bytes without `+`,
/// spaces of any kind and control characters.
fn is_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && !name.chars().any(|c| c == '+' || c.is_whitespace() || c.is_control())
}

/// A number in decimal without leading zeros, at most 2^63 - 1.
pub(crate) fn read_number(text: &str) -> Option<u64> {
    let canonical = text == "0" || !text.starts_with('0');
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if canonical && digits { text.parse().ok().filter(|number| *number <= MAX_SIZE) } else { None }
}

/// A hash in canonical base64, which has 44 characters.
pub(crate) fn read_hash(text: &str) -> Option<Hash> {
    if text.len() != 44 {
        return None;
    }
    STANDARD.decode(text).ok()?.try_into().ok()
}

/// How a key signs a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureType {
    /// 1: Ed25519 over the text. Only a log signs so.
    Ed25519,
    /// 4: Ed25519 over the text and a time.
    Ed25519Cosignature,
    /// 6: ML-DSA-44 over the signer's name, a time, the origin, the size and
    /// the root. The time is not 0. It does not cover
    /// [extension lines](Checkpoint::extensions).
    MlDsa44Cosignature,
}

impl SignatureType {
    const ALL: [Self; 3] = [Self::Ed25519, Self::Ed25519Cosignature, Self::MlDsa44Cosignature];

    const fn byte(self) -> u8 {
        match self {
            Self::Ed25519 => 0x01,
            Self::Ed25519Cosignature => 0x04,
            Self::MlDsa44Cosignature => 0x06,
        }
    }

    const fn key_type(self) -> KeyType {
        match self {
            Self::Ed25519 | Self::Ed25519Cosignature => KeyType::Ed25519,
            Self::MlDsa44Cosignature => KeyType::MlDsa44,
        }
    }

    /// Whether the signature is post-quantum: true for ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) only.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        self.key_type().is_post_quantum()
    }

    /// Refuses the time 0 of ML-DSA. It marks a signature over a part of the
    /// tree, which does not say that this is the newest state of the log.
    const fn check_time(self, time: u64) -> Result<(), Error> {
        if matches!(self, Self::MlDsa44Cosignature) && time == 0 {
            let rule = "a signature without a time is not one of a checkpoint";
            return Err(Error::new(Category::Signature, rule));
        }
        Ok(())
    }

    /// Whether a time comes before the signature.
    const fn has_time(self) -> bool {
        !matches!(self, Self::Ed25519)
    }
}

/// The public key of a log or a witness with its name, written
/// `name+id+base64`. C2SP calls it a verifier key or *vkey*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLine {
    name: String,
    signature_type: SignatureType,
    key: PublicKey,
    id: [u8; 4],
}

impl KeyLine {
    /// A key with its name.
    ///
    /// # Errors
    ///
    /// [`Category::Key`] if the name is not 1 to 255 bytes without `+`, spaces
    /// and control characters, or if the key is not one for the signature
    /// type.
    pub fn new(name: &str, signature_type: SignatureType, key: PublicKey) -> Result<Self, Error> {
        if !is_name(name) {
            return Err(Error::new(Category::Key, "the name of the key has a wrong form"));
        }
        if key.key_type() != signature_type.key_type() {
            return Err(Error::new(Category::Key, "the key is not one for the signature type"));
        }
        let hash =
            crypto::sha256(&[name.as_bytes(), b"\n", &[signature_type.byte()], key.as_raw()]);
        let [a, b, c, d, ..] = hash;
        Ok(Self { name: name.to_owned(), signature_type, key, id: [a, b, c, d] })
    }

    /// The name of the log or the witness.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// How the key signs.
    #[must_use]
    pub const fn signature_type(&self) -> SignatureType {
        self.signature_type
    }

    /// The key.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }
}

/// Reads `name+id+base64`. The id must be the one that belongs to the name and
/// the key.
impl FromStr for KeyLine {
    type Err = Error;

    fn from_str(line: &str) -> Result<Self, Error> {
        let error = |rule| Error::new(Category::Key, rule);
        let mut parts = line.splitn(3, '+');
        let (Some(name), Some(id), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(error("a key line is not a name, an id and a key"));
        };
        let key = STANDARD.decode(key).map_err(|_| error("the key is not in base64"))?;
        let (byte, raw) = key.split_first().ok_or(error("the key is empty"))?;
        let signature_type = SignatureType::ALL
            .into_iter()
            .find(|known| known.byte() == *byte)
            .ok_or(Error::new(Category::Unsupported, "the signature type is not supported"))?;
        let key = PublicKey::from_raw(signature_type.key_type(), raw)?;
        let found = Self::new(name, signature_type, key)?;
        if found.id_text() == id {
            Ok(found)
        } else {
            Err(error("the id does not belong to the name and the key"))
        }
    }
}

impl KeyLine {
    /// True if a signature line cannot tell the two keys, which have the same
    /// name, apart.
    pub(crate) fn has_id_of(&self, other: &Self) -> bool {
        self.id == other.id
    }

    fn id_text(&self) -> String {
        format!("{:08x}", u32::from_be_bytes(self.id))
    }
}

impl fmt::Display for KeyLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = [&[self.signature_type.byte()], self.key.as_raw()].concat();
        write!(f, "{}+{}+{}", self.name, self.id_text(), STANDARD.encode(key))
    }
}

/// What a log says of itself at one moment: its name, size and root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    origin: String,
    size: u64,
    root: Hash,
    extensions: Vec<String>,
}

impl Checkpoint {
    /// The checkpoint of the log `origin`.
    ///
    /// # Errors
    ///
    /// [`Category::Note`] if the origin is not 1 to 255 bytes without `+`,
    /// spaces and control characters, if the size is over
    /// [`MAX_SIZE`], or if a tree without entries has another root than
    /// [`EMPTY_ROOT`].
    pub fn new(origin: &str, size: u64, root: Hash) -> Result<Self, Error> {
        let checkpoint = Self::with_any_root(origin, size, root)?;
        checkpoint.check_root()?;
        Ok(checkpoint)
    }

    fn with_any_root(origin: &str, size: u64, root: Hash) -> Result<Self, Error> {
        if !is_name(origin) {
            return Err(note("the origin has a wrong form"));
        }
        if size > MAX_SIZE {
            return Err(note("a tree has at most 2^63 - 1 entries"));
        }
        Ok(Self { origin: origin.to_owned(), size, root, extensions: Vec::new() })
    }

    /// Refuses the root of a tree without entries if it is not [`EMPTY_ROOT`].
    pub(crate) fn check_root(&self) -> Result<(), Error> {
        if self.size == 0 && self.root != EMPTY_ROOT {
            return Err(note("a tree without entries has another root"));
        }
        Ok(())
    }

    /// Reads the lines before the signatures. The caller has to
    /// [check the root](Self::check_root).
    fn read(text: &str) -> Result<Self, Error> {
        let mut lines = text.split('\n');
        let (Some(origin), Some(size), Some(root)) = (lines.next(), lines.next(), lines.next())
        else {
            return Err(note("a checkpoint has fewer than three lines"));
        };
        let size = read_number(size).ok_or(note("the size is not a number in its short form"))?;
        let root = read_hash(root).ok_or(note("the root is not 32 bytes in base64"))?;
        let mut checkpoint = Self::with_any_root(origin, size, root)?;
        checkpoint.extensions = lines.map(str::to_owned).collect();
        if checkpoint.extensions.iter().any(String::is_empty) {
            return Err(note("an extension line is empty"));
        }
        Ok(checkpoint)
    }

    /// The name of the log.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The number of entries.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The root of the tree.
    #[must_use]
    pub const fn root(&self) -> &Hash {
        &self.root
    }

    /// Lines that a log added after the three that every checkpoint has. They
    /// have no meaning here, and [`SignatureType::MlDsa44Cosignature`] does
    /// not cover them: **treat them as text that nobody signed**.
    #[must_use]
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }

    /// The bytes that the holder of `key` signs. `time` is in seconds since
    /// 1970; [`SignatureType::Ed25519`] has no time and does not use it.
    #[must_use]
    pub fn to_be_signed(&self, key: &KeyLine, time: u64) -> Vec<u8> {
        match key.signature_type {
            SignatureType::Ed25519 => self.to_string().into_bytes(),
            SignatureType::Ed25519Cosignature => {
                format!("cosignature/v1\ntime {time}\n{self}").into_bytes()
            }
            SignatureType::MlDsa44Cosignature => {
                let mut out = b"subtree/v1\n\0".to_vec();
                push_name(&mut out, &key.name);
                out.extend_from_slice(&time.to_be_bytes());
                push_name(&mut out, &self.origin);
                out.extend_from_slice(&0_u64.to_be_bytes());
                out.extend_from_slice(&self.size.to_be_bytes());
                out.extend_from_slice(&self.root);
                out
            }
        }
    }
}

/// Adds the length of `name` in one byte, and `name`.
fn push_name(out: &mut Vec<u8>, name: &str) {
    // A name has at most 255 bytes: `is_name`.
    out.extend(u8::try_from(name.len()));
    out.extend_from_slice(name.as_bytes());
}

/// The text of the checkpoint without signatures, each line with its end.
impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}\n{}\n{}", self.origin, self.size, STANDARD.encode(self.root))?;
        self.extensions.iter().try_for_each(|line| writeln!(f, "{line}"))
    }
}

/// A line `— name base64` under a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SignatureLine {
    name: String,
    id: [u8; 4],
    /// The time, if the type has one, and the signature.
    value: Vec<u8>,
}

impl SignatureLine {
    fn read(line: &str) -> Result<Self, Error> {
        let (name, value) = line
            .strip_prefix("\u{2014} ")
            .and_then(|rest| rest.split_once(' '))
            .ok_or(note("a signature line has a wrong form"))?;
        if name.is_empty() || name.contains('+') || name.chars().any(char::is_whitespace) {
            return Err(note("the name in a signature line has a wrong form"));
        }
        let value =
            STANDARD.decode(value).map_err(|_| note("a signature is not in canonical base64"))?;
        match value.split_first_chunk() {
            Some((id, value)) if !value.is_empty() => {
                Ok(Self { name: name.to_owned(), id: *id, value: value.to_vec() })
            }
            _ => Err(note("a signature line has no signature")),
        }
    }

    fn is_by(&self, key: &KeyLine) -> bool {
        self.name == key.name && self.id == key.id
    }

    /// Checks the signature. Returns its time, 0 if the type has none.
    fn verify(&self, key: &KeyLine, checkpoint: &Checkpoint) -> Result<u64, Error> {
        let (time, signature) = if key.signature_type.has_time() {
            let (time, signature) = self
                .value
                .split_first_chunk()
                .ok_or(Error::new(Category::Signature, "a cosignature has no time"))?;
            let time = u64::from_be_bytes(*time);
            key.signature_type.check_time(time)?;
            (time, signature)
        } else {
            (0, self.value.as_slice())
        };
        key.key.verify_raw(&checkpoint.to_be_signed(key, time), signature)?;
        Ok(time)
    }
}

impl fmt::Display for SignatureLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = [&self.id[..], &self.value].concat();
        writeln!(f, "\u{2014} {} {}", self.name, STANDARD.encode(value))
    }
}

/// A checkpoint with its signatures, **not** checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpoint {
    checkpoint: Checkpoint,
    signatures: Vec<SignatureLine>,
}

impl SignedCheckpoint {
    /// A checkpoint that nobody has signed yet.
    #[must_use]
    pub const fn new(checkpoint: Checkpoint) -> Self {
        Self { checkpoint, signatures: Vec::new() }
    }

    /// Reads a checkpoint with at least one signature. No signature is
    /// checked.
    ///
    /// # Errors
    ///
    /// [`Category::Note`] if the text has another form, and
    /// [`Category::Limit`] if it is over [`MAX_LEN`] or
    /// [`MAX_SIGNATURES`].
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        let signed = Self::read_with_any_root(text)?;
        signed.checkpoint.check_root()?;
        Ok(signed)
    }

    /// The same for a witness, which has an answer of its own to the wrong
    /// root of a tree without entries. It has to
    /// [check the root](Checkpoint::check_root) itself.
    pub(crate) fn read_with_any_root(text: &[u8]) -> Result<Self, Error> {
        let text = read_text(text)?;
        let (body, signatures) =
            text.rsplit_once("\n\n").ok_or(note("there is no empty line before the signatures"))?;
        let mut signed = Self::new(Checkpoint::read(body)?);
        signed.add_lines(signatures)?;
        Ok(signed)
    }

    /// Adds the signature that the holder of `key` made over
    /// [`Checkpoint::to_be_signed`] with the same `time`. It is not checked.
    ///
    /// # Errors
    ///
    /// [`Category::Signature`] if it has the wrong length, or is one by
    /// ML-DSA with the time 0,
    /// [`Category::Note`] if there is one by this key already, and
    /// [`Category::Limit`].
    pub fn add_signature(
        &mut self,
        key: &KeyLine,
        time: u64,
        signature: &[u8],
    ) -> Result<(), Error> {
        key.key.key_type().check_signature_len(signature)?;
        key.signature_type.check_time(time)?;
        let time = time.to_be_bytes();
        let time = if key.signature_type.has_time() { &time[..] } else { &[] };
        let value = [time, signature].concat();
        self.push(SignatureLine { name: key.name.clone(), id: key.id, value })
    }

    /// Adds the signatures that a witness answered to an `add-checkpoint`
    /// request ([tlog-witness](https://c2sp.org/tlog-witness@v1.1.0)), if they
    /// are by one of `witnesses` and not there yet. Signatures by other keys
    /// are ignored. Returns how many were added.
    ///
    /// # Errors
    ///
    /// The checkpoint is then unchanged.
    ///
    /// - [`Category::Note`]: a line has another form.
    /// - [`Category::Signature`]: a signature by one of the witnesses does not
    ///   verify.
    /// - [`Category::Key`]: one of the witnesses has a key for logs.
    /// - [`Category::Limit`]: there are too many signatures.
    pub fn add_witness_answer(
        &mut self,
        answer: &[u8],
        witnesses: &[KeyLine],
    ) -> Result<usize, Error> {
        check_witness_keys(witnesses)?;
        let text = read_text(answer)?;
        let mut with = self.clone();
        for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
            let line = SignatureLine::read(line)?;
            let known = witnesses.iter().find(|witness| line.is_by(witness));
            if let Some(witness) = known.filter(|_| !with.has(&line)) {
                line.verify(witness, &with.checkpoint)?;
                with.push(line)?;
            }
        }
        let added = with.signatures.len() - self.signatures.len();
        *self = with;
        Ok(added)
    }

    fn add_lines(&mut self, lines: &str) -> Result<(), Error> {
        let lines = lines.strip_suffix('\n').unwrap_or(lines);
        lines.split('\n').try_for_each(|line| self.push(SignatureLine::read(line)?))
    }

    /// True if there is a signature with the name and the key id of `line`.
    fn has(&self, line: &SignatureLine) -> bool {
        self.signatures.iter().any(|other| other.name == line.name && other.id == line.id)
    }

    fn push(&mut self, line: SignatureLine) -> Result<(), Error> {
        if self.signatures.len() >= MAX_SIGNATURES {
            return Err(Error::new(Category::Limit, "the checkpoint has too many signatures"));
        }
        if self.has(&line) {
            return Err(note("two signatures have the same name and key id"));
        }
        self.signatures.push(line);
        Ok(())
    }

    /// The times of the signatures by `keys` that are there. Each has to verify.
    pub(crate) fn times(&self, keys: &[KeyLine]) -> Result<Vec<u64>, Error> {
        let by = |key: &KeyLine| {
            let line = self.signatures.iter().find(|line| line.is_by(key));
            line.map(|line| line.verify(key, &self.checkpoint))
        };
        keys.iter().filter_map(by).collect()
    }

    /// The lines with the signatures by `keys`: what a witness answers with.
    pub(crate) fn lines_by(&self, keys: &[KeyLine]) -> String {
        let lines = self.signatures.iter().filter(|line| keys.iter().any(|key| line.is_by(key)));
        lines.map(ToString::to_string).collect()
    }

    /// The checkpoint. **Whether anybody signed it is not checked.**
    #[must_use]
    pub const fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Checks that the log signed the checkpoint, and which witnesses did.
    ///
    /// `log` has the keys of the log. One that signed is enough, and the
    /// result says which did. A caller who wants a post-quantum signature
    /// (ML-DSA, FIPS 204) gives the ML-DSA key alone. Keys with another name than the
    /// checkpoint's origin do not count.
    ///
    /// Signatures by keys that are not given are ignored. Two of the
    /// `witnesses` with the same public key count as one, the first.
    ///
    /// # Errors
    ///
    /// - [`Category::Issuer`]: no key in `log` has the origin as its name.
    /// - [`Category::Signature`]: the log did not sign it, or a signature by
    ///   one of the keys given does not verify.
    /// - [`Category::Key`]: a witness has a key of the type
    ///   [`SignatureType::Ed25519`], which signs no time.
    pub fn verify(
        &self,
        log: &[KeyLine],
        witnesses: &[KeyLine],
    ) -> Result<VerifiedCheckpoint, Error> {
        let of_log = || log.iter().filter(|key| key.name == self.checkpoint.origin);
        if of_log().next().is_none() {
            return Err(Error::new(Category::Issuer, "the checkpoint is not from this log"));
        }
        let time = |key: &KeyLine| {
            let line = self.signatures.iter().find(|line| line.is_by(key));
            line.map(|line| line.verify(key, &self.checkpoint)).transpose()
        };
        let mut log_keys: Vec<KeyLine> = Vec::new();
        for key in of_log() {
            if time(key)?.is_some() && !log_keys.contains(key) {
                log_keys.push(key.clone());
            }
        }
        if log_keys.is_empty() {
            return Err(Error::new(Category::Signature, "the log did not sign the checkpoint"));
        }
        let mut cosignatures: Vec<Cosignature> = Vec::new();
        check_witness_keys(witnesses)?;
        for witness in witnesses {
            if let Some(time) = time(witness)? {
                if !cosignatures.iter().any(|other| other.witness.key == witness.key) {
                    cosignatures.push(Cosignature { witness: witness.clone(), time });
                }
            }
        }
        Ok(VerifiedCheckpoint { note: self.clone(), log_keys, cosignatures })
    }
}

/// Refuses keys of the type that signs no time.
pub(crate) fn check_witness_keys(witnesses: &[KeyLine]) -> Result<(), Error> {
    if witnesses.iter().all(|witness| witness.signature_type.has_time()) {
        Ok(())
    } else {
        Err(Error::new(Category::Key, "the key of a witness is one for logs"))
    }
}

/// The text as a file or a server has it.
impl fmt::Display for SignedCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.checkpoint)?;
        self.signatures.iter().try_for_each(|line| line.fmt(f))
    }
}

/// `bytes` as a text whose last line is complete, without control characters.
pub(crate) fn read_text(bytes: &[u8]) -> Result<&str, Error> {
    if bytes.len() > MAX_LEN {
        return Err(Error::new(Category::Limit, "the text is too long"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| note("the text is not UTF-8"))?;
    if !text.ends_with('\n') {
        return Err(note("the last line has no end"));
    }
    if text.bytes().any(|byte| byte < 0x20 && byte != b'\n') {
        return Err(note("the text has a control character"));
    }
    Ok(text)
}

/// A witness that signed a checkpoint, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cosignature {
    /// The witness.
    pub witness: KeyLine,
    /// The time that the witness stated, in seconds since 1970.
    pub time: u64,
}

/// A checkpoint that the log signed. Its witnesses are listed; whether they
/// are enough is for a [`Policy`](crate::policy::Policy) to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    note: SignedCheckpoint,
    log_keys: Vec<KeyLine>,
    cosignatures: Vec<Cosignature>,
}

/// How a second checkpoint of a log follows the first.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "it can be a fork"]
#[non_exhaustive]
pub enum Relation {
    /// Both have the same size and root.
    Same,
    /// The second tree starts with all entries of the first.
    Extends,
    /// The log signed two roots for one size: **it shows different logs to
    /// different people**, or it lost entries and went on.
    Fork(Box<Fork>),
}

/// Two checkpoints that no honest log signs both. Each is a complete text with
/// its signatures, so that they convince anybody who knows the log's key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Fork {
    /// The first checkpoint.
    pub first: SignedCheckpoint,
    /// The second one.
    pub second: SignedCheckpoint,
}

impl VerifiedCheckpoint {
    /// The checkpoint.
    #[must_use]
    pub const fn checkpoint(&self) -> &Checkpoint {
        &self.note.checkpoint
    }

    /// The checkpoint with all its signatures, also those that were not
    /// checked.
    #[must_use]
    pub const fn note(&self) -> &SignedCheckpoint {
        &self.note
    }

    /// The checkpoint with the signatures of the log and of `others` alone.
    /// The ones of the log are checked.
    pub(crate) fn into_note(self, others: &[KeyLine]) -> SignedCheckpoint {
        let Self { mut note, log_keys, .. } = self;
        note.signatures.retain(|line| log_keys.iter().chain(others).any(|key| line.is_by(key)));
        note
    }

    /// The keys of the log that signed it, at least one.
    #[must_use]
    pub fn log_keys(&self) -> &[KeyLine] {
        &self.log_keys
    }

    /// The witnesses that signed it, in the order in which the caller named
    /// them.
    #[must_use]
    pub fn cosignatures(&self) -> &[Cosignature] {
        &self.cosignatures
    }

    /// Says how `newer` follows this checkpoint. `path` is the consistency
    /// proof from this size to the newer one, empty for equal sizes.
    ///
    /// # Errors
    ///
    /// [`Category::Issuer`] if they are from two logs, and
    /// [`Category::Proof`] if the path does not show that `newer` extends this
    /// one. That alone is no evidence against the log: the path can be wrong.
    pub fn compare(&self, newer: &Self, path: &[Hash]) -> Result<Relation, Error> {
        let (first, second) = (self.checkpoint(), newer.checkpoint());
        if first.origin != second.origin {
            return Err(Error::new(Category::Issuer, "the checkpoints are from two logs"));
        }
        if first.size == second.size && first.root != second.root {
            let fork = Fork { first: self.note.clone(), second: newer.note.clone() };
            return Ok(Relation::Fork(Box::new(fork)));
        }
        tree::verify_consistency(first.size, second.size, path, &first.root, &second.root)?;
        Ok(if first.size == second.size { Relation::Same } else { Relation::Extends })
    }
}

/// The body of an `add-checkpoint` request to a witness
/// ([tlog-witness](https://c2sp.org/tlog-witness@v1.1.0)): `path` is the
/// consistency proof from `older_size`, the size that the witness signed last,
/// or 0 if it never signed a checkpoint of this log.
///
/// # Errors
///
/// [`Category::Proof`] if the path cannot belong to these sizes, and
/// [`Category::Note`] if the checkpoint has no signature.
pub fn add_checkpoint_request(
    older_size: u64,
    path: &[Hash],
    signed: &SignedCheckpoint,
) -> Result<String, Error> {
    if signed.signatures.is_empty() {
        return Err(note("the checkpoint has no signature"));
    }
    let any = [0; 32];
    match tree::verify_consistency(older_size, signed.checkpoint.size, path, &any, &any) {
        Ok(()) | Err(TreeError::RootMismatch | TreeError::OlderRootMismatch) => {}
        Err(error) => return Err(error.into()),
    }
    let path: String = path.iter().map(|hash| STANDARD.encode(hash) + "\n").collect();
    Ok(format!("old {older_size}\n{path}\n{signed}"))
}

/// The size in the answer of a witness with the status 409: that of the
/// newest checkpoint it signed.
///
/// # Errors
///
/// [`Category::Note`] if the body is not one number and the end of the line.
pub fn read_conflict(body: &[u8]) -> Result<u64, Error> {
    let line = read_text(body)?;
    line.strip_suffix('\n').and_then(read_number).ok_or(note("the answer is not a tree size"))
}
