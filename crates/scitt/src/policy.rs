// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Which logs and which witnesses a caller trusts: a file in the format of
//! [tlog-policy](https://c2sp.org/tlog-policy).
//!
//! ```text
//! log log.example/1+7e061b72+AXNL...
//! witness w1 witness1.example+e5286426+BDxe...
//! witness w2 witness2.example+09a180d4+BJPJ...
//! witness w3 witness3.example+1464ff11+BE67...
//! group most 2 w1 w2 w3
//! quorum most
//! ```
//!
//! # How large a quorum
//!
//! With k of n witnesses required, a log that shows two versions of itself
//! needs witnesses that sign both. 2k - n dishonest ones are enough, and if 2k
//! is not more than n, none is needed: two halves can each see another log.
//! With 2 of 3, one is enough. With 3 of 4, two are needed.
//! [`Policy::witnesses_for_a_second_log`] says the number for any quorum.

use std::collections::HashSet;

use crate::checkpoint::{KeyLine, SignatureType, SignedCheckpoint, VerifiedCheckpoint, note};
use crate::{Category, Error};

/// The most logs, witnesses and groups, each.
const MAX_ENTRIES: usize = 32;

/// The most names of witnesses for which every pair of sets is tried.
const MAX_TRIED: usize = 10;

/// The longest file read, in bytes.
const MAX_LEN: usize = 262_144;

/// A log that a [`Policy`] trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Log {
    /// The key and the origin.
    pub key: KeyLine,
    /// The URL, if the file has one.
    pub url: Option<String>,
}

/// A witness that a [`Policy`] trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Witness {
    /// The key.
    pub key: KeyLine,
    /// The URL, if the file has one.
    pub url: Option<String>,
}

/// What a name in the file stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Member {
    /// The one with this number in the list of witnesses.
    Witness(usize),
    /// At least `needed` of the members, which come earlier in the list.
    Group { needed: usize, members: Vec<usize> },
}

/// Trusted logs and witnesses, and which witnesses are enough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    logs: Vec<Log>,
    witnesses: Vec<Witness>,
    /// The witnesses and groups in the order of the file.
    members: Vec<Member>,
    quorum: Quorum,
}

/// Which witnesses are enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quorum {
    /// None are needed.
    Nobody,
    /// Those of this member.
    Of(usize),
}

/// A checkpoint that the log and enough witnesses signed.
///
/// What enough is, its [`Policy`] says. With `quorum none` it is nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessedCheckpoint(VerifiedCheckpoint);

impl WitnessedCheckpoint {
    /// The checkpoint with its log and its witnesses.
    #[must_use]
    pub const fn verified(&self) -> &VerifiedCheckpoint {
        &self.0
    }
}

impl Policy {
    /// Reads a policy file.
    ///
    /// # Errors
    ///
    /// [`Category::Note`] if a line has another form or uses a name that no
    /// line before it defines, [`Category::Key`] or [`Category::Unsupported`]
    /// for a key, and [`Category::Limit`] if there are more than 32 logs,
    /// witnesses or groups.
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        if text.len() > MAX_LEN {
            return Err(Error::new(Category::Limit, "the policy is too long"));
        }
        if text.iter().any(|byte| matches!(byte, 0..=8 | 11..=31 | 127)) {
            return Err(note("the policy has a control character"));
        }
        let mut reader = Reader::default();
        for line in text.split(|byte| *byte == b'\n') {
            let words: Vec<&[u8]> = line
                .split(|byte| matches!(byte, b' ' | b'\t'))
                .filter(|word| !word.is_empty())
                .collect();
            if words.first().is_some_and(|word| !word.starts_with(b"#")) {
                reader.line(&words)?;
            }
        }
        let quorum = reader.quorum.ok_or(note("the policy has no quorum"))?;
        let Reader { logs, witnesses, members, .. } = reader;
        Ok(Self { logs, witnesses, members, quorum })
    }

    /// The trusted logs.
    #[must_use]
    pub fn logs(&self) -> &[Log] {
        &self.logs
    }

    /// The trusted witnesses.
    #[must_use]
    pub fn witnesses(&self) -> &[Witness] {
        &self.witnesses
    }

    /// Checks that a log of this policy signed the checkpoint, and which of
    /// its witnesses did. [`witnessed`](Self::witnessed) says whether they are
    /// enough.
    ///
    /// # Errors
    ///
    /// Those of [`SignedCheckpoint::verify`].
    pub fn verify(&self, signed: &SignedCheckpoint) -> Result<VerifiedCheckpoint, Error> {
        let logs: Vec<KeyLine> = self.logs.iter().map(|log| log.key.clone()).collect();
        let witnesses: Vec<KeyLine> =
            self.witnesses.iter().map(|witness| witness.key.clone()).collect();
        signed.verify(&logs, &witnesses)
    }

    /// The checkpoint as one that enough witnesses signed, or `None` if they
    /// are not enough, or if the log is not one of this policy.
    ///
    /// A policy without logs leaves it to the caller which log it is.
    #[must_use]
    pub fn witnessed(&self, checkpoint: &VerifiedCheckpoint) -> Option<WitnessedCheckpoint> {
        let known = self.logs.is_empty()
            || self.logs.iter().any(|log| checkpoint.log_keys().contains(&log.key));
        let enough = self.has_quorum(checkpoint, |_| true);
        (known && enough).then(|| WitnessedCheckpoint(checkpoint.clone()))
    }

    /// Whether the witnesses that signed the checkpoint are enough, if only
    /// signatures of the types that `counts` takes are looked at.
    pub(crate) fn has_quorum(
        &self,
        checkpoint: &VerifiedCheckpoint,
        counts: impl Fn(SignatureType) -> bool,
    ) -> bool {
        self.is_enough(|known| {
            let mut witnesses = checkpoint.cosignatures().iter().map(|found| &found.witness);
            witnesses
                .any(|witness| witness.key() == known.key.key() && counts(witness.signature_type()))
        })
    }

    /// Whether the quorum is satisfied if those witnesses have signed for which
    /// `signed` is true, and no other. This checks no signature: it tells what a
    /// quorum needs, for example whether the witnesses with ML-DSA keys are
    /// enough by themselves. [`witnessed`](Self::witnessed) is for a checkpoint.
    #[must_use]
    pub fn is_enough(&self, signed: impl Fn(&Witness) -> bool) -> bool {
        let mut satisfied: Vec<bool> = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let enough = match member {
                Member::Witness(number) => signed(&self.witnesses[*number]),
                Member::Group { needed, members } => {
                    members.iter().filter(|member| satisfied[**member]).count() >= *needed
                }
            };
            satisfied.push(enough);
        }
        match self.quorum {
            Quorum::Nobody => true,
            Quorum::Of(member) => satisfied[member],
        }
    }

    /// How many dishonest witnesses are enough to hide a second log: the
    /// smallest number that two sets of witnesses have in common if each of them
    /// satisfies the quorum. `Some(0)` means that **the quorum does not show
    /// that there is one log only**, and that needs no dishonest witness.
    ///
    /// Witnesses with the same name count as one: one operator has their keys.
    /// Whether two names belong to one operator, or a witness to the operator of
    /// the log, nobody can see here.
    ///
    /// `None` is a number that is not known. It is so only if two witnesses have
    /// the same name, and there are more than 10 names.
    #[must_use]
    pub fn witnesses_for_a_second_log(&self) -> Option<usize> {
        let Quorum::Of(quorum) = self.quorum else { return Some(0) };
        let mut names = HashSet::new();
        self.shared_by_groups(quorum, &mut names).or_else(|| self.shared_by_trying())
    }

    /// The number for one member, from those of its own members, of which each is
    /// a member only here. `None` if two witnesses have the same name.
    fn shared_by_groups<'a>(
        &'a self,
        member: usize,
        names: &mut HashSet<&'a str>,
    ) -> Option<usize> {
        match &self.members[member] {
            Member::Witness(number) => {
                names.insert(self.witnesses[*number].key.name()).then_some(1)
            }
            Member::Group { needed, members } => {
                let shared = members.iter().map(|one| self.shared_by_groups(*one, names));
                let mut shared = shared.collect::<Option<Vec<_>>>()?;
                // Two sets with `needed` members each have this many in common
                // at least, and choose the cheapest ones.
                shared.sort_unstable();
                Some(shared.iter().take((2 * needed).saturating_sub(members.len())).sum())
            }
        }
    }

    /// The number, by trying every pair of sets that satisfy the quorum.
    fn shared_by_trying(&self) -> Option<usize> {
        let mut names: Vec<&str> = self.witnesses.iter().map(|one| one.key.name()).collect();
        names.sort_unstable();
        names.dedup();
        if names.len() > MAX_TRIED {
            return None;
        }
        // A bit for each name.
        let bit = |witness: &Witness| {
            names.iter().position(|name| *name == witness.key.name()).map_or(0, |at| 1_u32 << at)
        };
        let enough = |set: &u32| self.is_enough(|witness| set & bit(witness) != 0);
        let sets: Vec<u32> = (0..1 << names.len()).filter(enough).collect();
        let pairs = sets.iter().flat_map(|first| sets.iter().map(move |second| first & second));
        pairs.map(|both| both.count_ones() as usize).min()
    }
}

/// The part of a policy file that is read.
#[derive(Default)]
struct Reader<'a> {
    logs: Vec<Log>,
    witnesses: Vec<Witness>,
    members: Vec<Member>,
    /// The names of `members`, in the same order.
    names: Vec<&'a [u8]>,
    /// Which of `members` are in a group.
    grouped: HashSet<usize>,
    quorum: Option<Quorum>,
}

impl<'a> Reader<'a> {
    fn line(&mut self, words: &[&'a [u8]]) -> Result<(), Error> {
        match words {
            [b"log", key, url @ ..] => {
                let key = key_line(key)?;
                self.check_new(&key)?;
                self.logs.push(Log { key, url: read_url(url)? });
                check_count(self.logs.len())
            }
            [b"witness", name, key, url @ ..] => {
                let key = key_line(key)?;
                if key.signature_type() == SignatureType::Ed25519 {
                    return Err(note("the key of a witness is one for logs"));
                }
                self.check_new(&key)?;
                self.define(name, Member::Witness(self.witnesses.len()))?;
                self.witnesses.push(Witness { key, url: read_url(url)? });
                check_count(self.witnesses.len())
            }
            [b"group", name, needed, members @ ..] if !members.is_empty() => {
                let mut indexes = Vec::with_capacity(members.len());
                for member in members {
                    let index = self.find(member)?;
                    // Else one witness would count in two ways.
                    if !self.grouped.insert(index) {
                        return Err(note("a name of the policy is a member of a group twice"));
                    }
                    indexes.push(index);
                }
                let needed = match *needed {
                    b"any" => 1,
                    b"all" => indexes.len(),
                    number => read_count(number)
                        .filter(|number| (1..=indexes.len()).contains(number))
                        .ok_or(note("a group needs a number of members that it does not have"))?,
                };
                self.define(name, Member::Group { needed, members: indexes })?;
                check_count(self.members.len() - self.witnesses.len())
            }
            [b"quorum", name] => {
                if self.quorum.is_some() {
                    return Err(note("the policy has two quorums"));
                }
                self.quorum = Some(match *name {
                    b"none" => Quorum::Nobody,
                    name => Quorum::Of(self.find(name)?),
                });
                Ok(())
            }
            _ => Err(note("a line of the policy has a wrong form")),
        }
    }

    /// Refuses a public key that is there already, also one that a log and a
    /// witness share: the log would be its own witness. Refuses one too that a
    /// signature line cannot tell from another one.
    fn check_new(&self, key: &KeyLine) -> Result<(), Error> {
        let logs = self.logs.iter().map(|log| &log.key);
        for known in logs.chain(self.witnesses.iter().map(|witness| &witness.key)) {
            if known.key() == key.key() {
                return Err(note("the policy has a public key twice"));
            }
            if known.name() == key.name() && known.has_id_of(key) {
                return Err(note("two keys of the policy have the same name and key id"));
            }
        }
        Ok(())
    }

    fn define(&mut self, name: &'a [u8], member: Member) -> Result<(), Error> {
        if name == b"none" || self.names.contains(&name) {
            return Err(note("a name of the policy is defined twice"));
        }
        self.names.push(name);
        self.members.push(member);
        Ok(())
    }

    fn find(&self, name: &[u8]) -> Result<usize, Error> {
        let found = self.names.iter().position(|known| *known == name);
        found.ok_or(note("a name of the policy is not defined before it is used"))
    }
}

fn check_count(count: usize) -> Result<(), Error> {
    if count > MAX_ENTRIES {
        return Err(Error::new(Category::Limit, "the policy has more than 32 of a kind"));
    }
    Ok(())
}

fn key_line(word: &[u8]) -> Result<KeyLine, Error> {
    std::str::from_utf8(word).map_err(|_| note("a key of the policy is not a text"))?.parse()
}

fn read_url(words: &[&[u8]]) -> Result<Option<String>, Error> {
    match words {
        [] => Ok(None),
        [url] => match std::str::from_utf8(url) {
            Ok(url) => Ok(Some(url.to_owned())),
            Err(_) => Err(note("a URL of the policy is not UTF-8")),
        },
        _ => Err(note("a line of the policy has too many words")),
    }
}

fn read_count(word: &[u8]) -> Option<usize> {
    let number = crate::checkpoint::read_number(std::str::from_utf8(word).ok()?)?;
    usize::try_from(number).ok()
}
