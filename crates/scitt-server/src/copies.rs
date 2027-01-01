// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Copies of a log: what everybody can read of it, checked again.

mod copy;
mod export;
mod follow;
mod http;
mod replay;
mod restore;
mod search;
mod seen;
mod source;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use scitt::checkpoint::{KeyLine, SignatureType, SignedCheckpoint};
use scitt::tile::WIDTH;
use scitt::tree::Hash;

pub use export::{export, name_of};
pub use follow::{Followed, Watch, follow};
pub use restore::{Restored, restore};
pub use search::{Filter, Found, SearchedCopy, search};

use crate::clock::Ahead;
use crate::tiles::{HASHES, root_of};
use crate::tls::Demands;
use crate::verify::{NewestCheckpoint, Verified};
use crate::{Error, ErrorKind, service};
use replay::{Checked, CheckedNote, Known, Replay, fork};
use seen::Seen;
use source::{Bundle, Source, Split};

/// Where the public files of a log are below its address or in an export.
pub(crate) const LOG: &str = "tlog/1";

/// How many entries are checked at once, and about how many bytes.
const PART_LEN: usize = 4096;
const MAX_PART_BYTES: usize = 32 << 20;

/// The length of one part of any work. A build for tests makes them shorter if
/// `SCITT_SERVER_TEST_PART` says so, to be stopped between two parts of a log that
/// is not long. A release does not read it.
fn part(len: usize) -> usize {
    static MOST: OnceLock<Option<usize>> = OnceLock::new();
    if !cfg!(debug_assertions) {
        return len;
    }
    let most = || std::env::var("SCITT_SERVER_TEST_PART").ok()?.parse().ok();
    MOST.get_or_init(most).map_or(len, |most: usize| len.min(most.max(1)))
}

/// How a service is reached.
#[derive(Debug, Clone, Default)]
pub(crate) struct Network {
    authorities: Option<PathBuf>,
    demands: Demands,
    allow_http: bool,
}

/// A log as everybody can read it: a service, an export of [`export`], or a
/// copy that [`follow`] keeps.
#[derive(Debug, Clone)]
pub struct PublicLog {
    place: String,
    key: Option<KeyLine>,
    network: Network,
}

impl PublicLog {
    /// `place` is the address of a service, `https` unless
    /// [`allow_http`](Self::allow_http) is called, or the path of a directory.
    #[must_use]
    pub fn new(place: &str) -> Self {
        Self { place: place.to_owned(), key: None, network: Network::default() }
    }

    /// The keys of the log, each a line of the file
    /// `checkpoint-public-keys.txt`. Only the one with ML-DSA-44 counts, which
    /// never changes. **Without it the key in the log itself is taken**, which
    /// shows only that the log agrees with itself.
    ///
    /// # Errors
    ///
    /// [`Error`] if there is not exactly one such key among them.
    pub fn checkpoint_keys(mut self, lines: &str) -> Result<Self, Error> {
        let lines = lines.lines().filter(|line| !line.is_empty()).map(str::parse::<KeyLine>);
        let lines = lines.collect::<Result<Vec<_>, _>>()?;
        let mut keys = lines
            .into_iter()
            .filter(|line| line.signature_type() == SignatureType::MlDsa44Cosignature);
        let (Some(key), None) = (keys.next(), keys.next()) else {
            return Err(Error::new("one checkpoint key with ML-DSA-44 is needed, no more"));
        };
        self.key = Some(key);
        Ok(self)
    }

    /// Whether [`checkpoint_keys`](Self::checkpoint_keys) were given.
    #[must_use]
    pub const fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Trusts the certificate authorities in this PEM file in place of those of
    /// the system.
    #[must_use]
    pub fn authorities(mut self, file: &Path) -> Self {
        self.network.authorities = Some(file.to_owned());
        self
    }

    /// Allows a connection without the post-quantum key exchange ML-KEM of FIPS 203.
    #[must_use]
    pub const fn allow_classical_tls(mut self) -> Self {
        self.network.demands.allow_classical = true;
        self
    }

    /// Demands that the service and all who vouch for its certificate sign with ML-DSA
    /// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). A classical signature
    /// is then refused, before anything is sent. As far as we know no public
    /// authority issues such certificates, so this goes together with
    /// [`authorities`](Self::authorities).
    #[must_use]
    pub const fn require_post_quantum_certificate(mut self) -> Self {
        self.network.demands.post_quantum_certificate = true;
        self
    }

    /// Takes an address with `http` too, on a loopback address only. While the
    /// service is down, any local program can take its port and answer in its place.
    #[must_use]
    pub const fn allow_http(mut self) -> Self {
        self.network.allow_http = true;
        self
    }

    fn open(&self) -> Result<Source, Error> {
        Source::open(&self.place, &self.network)
    }

    /// The key that was given, or the one that the log has in entry 1.
    fn key(&self, source: &Source) -> Result<KeyLine, Error> {
        if let Some(key) = &self.key {
            return Ok(key.clone());
        }
        let bundle = source.bundles(0, 2, false).next()?;
        let mut replay = Replay::new();
        replay.take(bundle.as_ref().map_or(&[], |bundle| &bundle.entries))?;
        key_of(&replay)
    }
}

/// The checkpoint key with ML-DSA-44 that the log names.
fn key_of(replay: &Replay) -> Result<KeyLine, Error> {
    let key = replay.rules().and_then(|rules| rules.keys.checkpoint.first());
    key.cloned().ok_or_else(|| Error::new("the log has no policy and keys"))
}

/// A checkpoint that the log signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signed {
    pub(crate) size: u64,
    pub(crate) root: Hash,
    /// The time in the signature with ML-DSA-44.
    time: u64,
    /// With all signatures, as it came.
    note: Vec<u8>,
}

impl Signed {
    pub(crate) fn read(note: Vec<u8>, key: &KeyLine) -> Result<Self, Error> {
        let keys = std::slice::from_ref(key);
        let verified = SignedCheckpoint::read(&note)?.verify(keys, keys)?;
        let time = verified.cosignatures().first().map_or(0, |signature| signature.time);
        let (size, root) = (verified.checkpoint().size(), *verified.checkpoint().root());
        if size < 2 {
            return Err(Error::new("a log has two entries at least: its policy and its keys"));
        }
        Ok(Self { size, root, time, note })
    }

    /// The checkpoints that somebody kept.
    fn read_known(known: &[Vec<u8>], key: &KeyLine) -> Result<Known, Error> {
        let mut roots = BTreeMap::new();
        for note in known {
            let found = Self::read(note.clone(), key);
            let found = found.map_err(|error| error.within("a checkpoint that was given"))?;
            if roots.insert(found.size, found.root).is_some_and(|other| other != found.root) {
                return Err(fork(found.size));
            }
        }
        Ok(Known::given(roots))
    }
}

/// Whether the tree of `newest` starts with an older one, of which the size and
/// the root are given. `Some` has the hashes that show that it does not.
///
/// # Errors
///
/// [`Error`] if the source gives something else than the tree that was signed.
/// That says nothing about the log.
fn find_fork(
    source: &Source,
    (size, root): (u64, Hash),
    newest: &Signed,
) -> Result<Option<Split>, Error> {
    let split = source.tree(newest.size).split(size)?;
    if split.root != newest.root {
        return Err(Error::new("the tiles do not give the root of the checkpoint"));
    }
    Ok((split.older_root != root).then_some(split))
}

/// The log has fewer entries than somebody knows.
fn entries_lost(size: u64, known: u64, by: &str) -> Error {
    let text = format!("the log has {size} entries, and {by} has {known}: entries are lost");
    Error::of(ErrorKind::EntriesLost, text)
}

/// Checks the entries from where `replay` is up to the checkpoint `to`, and hands
/// them on in order.
fn replay_to(
    source: &Source,
    replay: &mut Replay,
    to: &Signed,
    key: &KeyLine,
    mut tiles: Option<&mut Tiles<'_>>,
    mut each: impl FnMut(Vec<Checked>) -> Result<(), Error>,
) -> Result<CheckedNote, Error> {
    let mut bundles = source.bundles(replay.size(), to.size, tiles.is_some());
    loop {
        // So many that they are worth the threads that check them.
        let (mut entries, mut found, mut bytes) = (Vec::new(), Vec::new(), 0);
        while entries.len() < part(PART_LEN)
            && bytes < MAX_PART_BYTES
            && let Some(Bundle { entries: next, tiles }) = bundles.next()?
        {
            bytes += next.iter().map(|entry| entry.statement.len()).sum::<usize>();
            found.extend(tiles.map(|tiles| (entries.len(), tiles)));
            entries.extend(next);
        }
        if entries.is_empty() {
            break;
        }
        let first = replay.size();
        let checked = replay.take(&entries)?;
        if first == 0 && key_of(replay)? != *key {
            return Err(Error::new("entry 1: the log names another checkpoint key"));
        }
        if let Some(tiles) = tiles.as_deref_mut() {
            for (at, [hashes, ids]) in &found {
                let end = (at + usize::from(WIDTH)).min(checked.len());
                let number = (first + *at as u64) / HASHES;
                tiles.compare(number, &checked[*at..end], hashes, ids)?;
            }
        }
        each(checked)?;
    }
    replay.is_at(to.size, &to.root, to.time)?;
    replay.check_note(to)
}

/// The tiles that the entries give, compared with those that the log serves.
struct Tiles<'a> {
    source: &'a Source,
    size: u64,
    /// The last tile of each level above 0, which is not full.
    above: Vec<Vec<Hash>>,
}

impl<'a> Tiles<'a> {
    const fn new(source: &'a Source, size: u64) -> Self {
        Self { source, size, above: Vec::new() }
    }

    /// Tile `number` of level 0, and those above that are full with it.
    fn compare(
        &mut self,
        number: u64,
        entries: &[Checked],
        hashes: &[u8],
        ids: &[u8],
    ) -> Result<(), Error> {
        let expected: Vec<Hash> =
            entries.iter().map(|entry| scitt::tree::leaf_hash(&entry.entry.id)).collect();
        let expected_ids =
            scitt::tile::encode_entries(entries.iter().map(|entry| entry.entry.id.as_slice()))?;
        if hashes != expected.as_flattened() {
            return Err(wrong_tile("0", number));
        }
        if ids != expected_ids {
            return Err(wrong_tile("entries", number));
        }
        let mut tile = expected;
        let mut number = number;
        for level in 1_u8.. {
            if tile.len() as u64 != HASHES {
                break;
            }
            let at = usize::from(level - 1);
            if at == self.above.len() {
                self.above.push(Vec::new());
            }
            self.above[at].push(root_of(&tile)?);
            if self.above[at].len() as u64 != HASHES {
                break;
            }
            tile = std::mem::take(&mut self.above[at]);
            number /= HASHES;
            self.compare_above(level, number, &tile)?;
        }
        Ok(())
    }

    fn compare_above(&self, level: u8, number: u64, expected: &[Hash]) -> Result<(), Error> {
        if self.source.hashes(level, number, self.size)? != expected.as_flattened() {
            return Err(wrong_tile(&level.to_string(), number));
        }
        Ok(())
    }

    /// Compares those that are not full.
    fn finish(&self) -> Result<(), Error> {
        for (level, tile) in (1_u8..).zip(&self.above) {
            if !tile.is_empty() {
                let number = self.size >> (8 * (u32::from(level) + 1));
                self.compare_above(level, number, tile)?;
            }
        }
        Ok(())
    }
}

fn wrong_tile(kind: &str, number: u64) -> Error {
    Error::new(format!("tile {number} of {kind} is not the one that the entries give"))
}

/// Checks a whole log from what everybody can read of it: every decision of its
/// operator, each tile, and that the entries give its newest checkpoint.
/// `known` has checkpoints that somebody kept, as in [`verify`](crate::verify()).
///
/// The identifiers of more than a million entries are compared in a file, in the
/// directory of `TMPDIR` or in `/var/tmp`: 40 bytes for each.
///
/// The time of an entry is not in the tree. Only one that goes back, or that is
/// after the checkpoint, is found to be wrong.
///
/// # Errors
///
/// As for [`verify`](crate::verify()), and [`Error`] if the log cannot be
/// reached.
pub fn verify_public(log: &PublicLog, known: &[Vec<u8>]) -> Result<Verified, Error> {
    let source = log.open()?;
    if let Source::Database(db) = &source
        && copy::has_fork(db)?
    {
        return Err(Error::of(ErrorKind::Fork, copy::FORKED));
    }
    let key = log.key(&source)?;
    let newest = Signed::read(source.checkpoint()?, &key)?;
    let mut seen = Seen::new();
    let mut replay = Replay::new().with(Signed::read_known(known, &key)?);
    let mut classical = BTreeMap::new();
    let mut ahead = Ahead::of(service::now()?);
    let mut tiles = Tiles::new(&source, newest.size);
    let note = replay_to(&source, &mut replay, &newest, &key, Some(&mut tiles), |entries| {
        for Checked { entry, issuer, .. } in entries {
            seen.add(entry.id, entry.index)?;
            ahead.add(entry.index, entry.time);
            if entry.classical {
                *classical.entry(issuer).or_default() += 1;
            }
        }
        Ok(())
    })?;
    tiles.finish()?;
    seen.finish()?;
    let name = replay.rules().map_or("", |rules| rules.policy.name()).to_owned();
    let known = replay.into_known().largest()?;
    if known > newest.size {
        return Err(entries_lost(newest.size, known, "a checkpoint that was given"));
    }
    let witnesses = note.cosignatures.iter();
    Ok(Verified {
        size: newest.size,
        root: newest.root,
        name,
        checkpoints: 1,
        classical,
        newest: Some(NewestCheckpoint {
            time: newest.time,
            witnesses: witnesses.map(|one| (one.witness.name().to_owned(), one.time)).collect(),
            has_quorum: note.has_quorum,
        }),
        ahead: ahead.found,
    })
}
