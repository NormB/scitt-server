// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Whether an identifier is there twice, for logs of any length: the identifiers
//! are sorted in runs of limited length, which a file without a name holds.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use scitt::tree::Hash;

use super::part;
use crate::Error;

/// How many identifiers are sorted at once: 40 MB.
const RUN_LEN: usize = 1 << 20;
/// What an identifier and the number of its entry take.
const LEN: usize = 40;
/// How much of each run is in memory when they are compared.
const BUFFER_LEN: usize = 16_384;

type Item = (Hash, u64);

/// The identifiers of the entries so far.
pub(crate) struct Seen {
    /// How many are sorted at once.
    run_len: usize,
    last: Vec<Item>,
    file: Option<File>,
    /// Where each run ends in the file.
    ends: Vec<u64>,
}

impl Seen {
    pub(crate) fn new() -> Self {
        Self::with_runs_of(part(RUN_LEN))
    }

    const fn with_runs_of(run_len: usize) -> Self {
        Self { run_len, last: Vec::new(), file: None, ends: Vec::new() }
    }

    pub(crate) fn add(&mut self, id: Hash, number: u64) -> Result<(), Error> {
        self.last.push((id, number));
        if self.last.len() < self.run_len {
            return Ok(());
        }
        self.sort()?;
        let bytes: Vec<u8> = self.last.iter().flat_map(to_bytes).collect();
        self.last.clear();
        let (directory, file) = match &mut self.file {
            Some(file) => (directory(), file),
            none => {
                let directory = directory();
                let file = without_name(&directory)?;
                (directory, none.insert(file))
            }
        };
        file.write_all(&bytes).map_err(Error::file(&directory))?;
        self.ends.push(self.ends.last().unwrap_or(&0) + bytes.len() as u64);
        Ok(())
    }

    fn sort(&mut self) -> Result<(), Error> {
        self.last.sort_unstable();
        match self.last.array_windows().find(|[one, other]| one.0 == other.0) {
            Some([one, other]) => Err(twice(one.1, other.1)),
            None => Ok(()),
        }
    }

    /// Compares all of them.
    pub(crate) fn finish(mut self) -> Result<(), Error> {
        self.sort()?;
        let Some(file) = &self.file else { return Ok(()) };
        let starts = std::iter::once(&0).chain(&self.ends);
        let mut runs: Vec<_> = starts
            .zip(&self.ends)
            .map(|(at, end)| BufReader::with_capacity(BUFFER_LEN, Run { file, at: *at, end: *end }))
            .collect();
        let mut last = self.last.into_iter();
        let count = runs.len();
        let mut next = |run: usize| match runs.get_mut(run) {
            Some(run) => read_item(run).map_err(Error::file(&directory())),
            None => Ok(last.next()),
        };
        let mut first = BinaryHeap::new();
        for run in 0..=count {
            first.extend(next(run)?.map(|item| Reverse((item, run))));
        }
        let mut before: Option<Item> = None;
        while let Some(Reverse((item, run))) = first.pop() {
            if let Some(before) = before.filter(|before| before.0 == item.0) {
                return Err(twice(before.1, item.1));
            }
            before = Some(item);
            first.extend(next(run)?.map(|item| Reverse((item, run))));
        }
        Ok(())
    }
}

/// The log takes a statement once (SRV-106).
pub(crate) fn twice(one: u64, other: u64) -> Error {
    let (first, second) = (one.min(other), one.max(other));
    Error::new(format!("entry {second}: it has the identifier of entry {first}"))
}

fn to_bytes(item: &Item) -> [u8; LEN] {
    let mut bytes = [0; LEN];
    bytes[..32].copy_from_slice(&item.0);
    bytes[32..].copy_from_slice(&item.1.to_be_bytes());
    bytes
}

fn read_item(run: &mut impl Read) -> std::io::Result<Option<Item>> {
    let (mut id, mut number) = ([0; 32], [0; 8]);
    match run.read_exact(&mut id) {
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        read => read?,
    }
    run.read_exact(&mut number)?;
    Ok(Some((id, u64::from_be_bytes(number))))
}

/// A part of the file.
struct Run<'a> {
    file: &'a File,
    at: u64,
    end: u64,
}

impl Read for Run<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let left = usize::try_from(self.end - self.at).unwrap_or(usize::MAX).min(bytes.len());
        let read = self.file.read_at(&mut bytes[..left], self.at)?;
        self.at += read as u64;
        Ok(read)
    }
}

/// Where the file is: `/tmp` can be in memory.
fn directory() -> PathBuf {
    let disk = Path::new("/var/tmp");
    if std::env::var_os("TMPDIR").is_none() && disk.is_dir() {
        return disk.to_owned();
    }
    std::env::temp_dir()
}

/// A new file that goes away with this process.
fn without_name(directory: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create_new(true).mode(0o600);
    let mut number = 0_u32;
    loop {
        let path = directory.join(format!("scitt-server-{}-{number}", std::process::id()));
        match options.open(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => number += 1,
            file => {
                let file = file.map_err(Error::file(&path))?;
                std::fs::remove_file(&path).map_err(Error::file(&path))?;
                return Ok(file);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(number: u64) -> Hash {
        scitt::tree::leaf_hash(&number.to_be_bytes())
    }

    /// In one run, over two runs, and in the part that is still in memory.
    #[test]
    fn an_identifier_that_comes_again_is_found() {
        const RUN: u64 = 1000;
        let count = 2 * RUN + 100;
        let check = |twice: Option<(u64, u64)>| {
            let mut seen = Seen::with_runs_of(1000);
            for number in 0..count {
                let from = twice.filter(|(_, second)| *second == number).map(|(first, _)| first);
                seen.add(id(from.unwrap_or(number)), number)?;
            }
            seen.finish()
        };
        assert_eq!(check(None), Ok(()), "each once");
        for (first, second) in [(5, 9), (0, RUN), (RUN + 7, 2 * RUN + 99), (3, count - 1)] {
            let error = check(Some((first, second))).expect_err("twice").to_string();
            assert!(error.contains(&format!("entry {second}:")), "{error}");
            assert!(error.contains(&format!("entry {first}")), "{error}");
        }
    }
}
