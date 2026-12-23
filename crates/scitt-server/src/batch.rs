// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! One commit, and one sync of the disk, for all statements that came while
//! the commit before was under way.
//!
//! There is no thread for writing. When nobody writes, the first who waits
//! writes for all who wait, and the others find their result. So nobody waits
//! longer for the sake of a larger batch.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};

use scitt::receipt::InclusionProof;

use crate::checkpoint::Signer;
use crate::store::{New, Store};
use crate::{Error, RegisterError};

/// The most statements in one commit.
const MAX_BATCH: usize = 1000;

/// Where an entry is in the log, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) time: u64,
    pub(crate) proof: InclusionProof,
    /// The entry was not in the log before.
    pub(crate) is_new: bool,
}

#[derive(Debug)]
struct Job {
    new: New,
    done: Arc<OnceLock<Result<Option<Place>, RegisterError>>>,
}

/// The statements that wait to be written.
#[derive(Debug, Default)]
pub(crate) struct Queue {
    state: Mutex<State>,
    /// Somebody has finished writing.
    written: Condvar,
}

#[derive(Debug, Default)]
struct State {
    waiting: VecDeque<Job>,
    writing: bool,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, Error> {
    mutex.lock().map_err(|_| poisoned())
}

fn poisoned() -> Error {
    Error::new("an earlier use of the log panicked")
}

/// Lets the next one write, also if this one panics.
struct Turn<'a>(&'a Queue);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.writing = false;
        }
        self.0.written.notify_all();
    }
}

impl Queue {
    /// Puts a checked statement into the log, if it is not there yet. Returns
    /// when it is on the disk; `None` if it was too late for its certificates.
    pub(crate) fn register(
        &self,
        store: &Mutex<Store>,
        signer: &Signer,
        now: impl Fn() -> Result<u64, Error>,
        new: New,
    ) -> Result<Option<Place>, RegisterError> {
        let done = Arc::new(OnceLock::new());
        let mut state = lock(&self.state)?;
        state.waiting.push_back(Job { new, done: Arc::clone(&done) });
        loop {
            if let Some(result) = done.get() {
                return result.clone();
            }
            if state.writing {
                state = self.written.wait(state).map_err(|_| poisoned())?;
                continue;
            }
            if state.waiting.is_empty() {
                // Somebody took this statement, and panicked.
                return Err(poisoned().into());
            }
            state.writing = true;
            let count = state.waiting.len().min(MAX_BATCH);
            let jobs: Vec<Job> = state.waiting.drain(..count).collect();
            drop(state);
            let turn = Turn(self);
            write(store, signer, &now, jobs);
            drop(turn);
            state = lock(&self.state)?;
        }
    }
}

/// Writes the statements of `jobs`, and tells each its result.
fn write(
    store: &Mutex<Store>,
    signer: &Signer,
    now: &impl Fn() -> Result<u64, Error>,
    jobs: Vec<Job>,
) {
    let (statements, places): (Vec<_>, Vec<_>) =
        jobs.into_iter().map(|job| (job.new, job.done)).unzip();
    let written = now().map_err(RegisterError::from).and_then(|time| {
        let mut store = lock(store)?;
        // A witness can have shown a newer state while these waited.
        store.standing()?.check()?;
        Ok(store.register(statements, time, signer)?)
    });
    // Nobody else sets a result: each job was taken once.
    match written {
        Ok(found) => {
            for (place, done) in found.into_iter().zip(places) {
                let _ = done.set(Ok(place));
            }
        }
        Err(error) => {
            for done in places {
                let _ = done.set(Err(error.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::Role;
    use crate::store::{Entry, Standing};

    fn id(number: u16) -> [u8; 32] {
        let mut id = [7; 32];
        id[..2].copy_from_slice(&number.to_be_bytes());
        id
    }

    /// Lets the entries `waiting` wait in the queue of a log of two entries, 0 and
    /// 1, until `last` comes and somebody writes. Returns their places and the
    /// sizes of all checkpoints, one for each commit.
    fn write_all(
        name: &str,
        waiting: impl IntoIterator<Item = u16>,
        last: u16,
    ) -> (Vec<Place>, Vec<u64>) {
        let name = format!("scitt-server-{name}-{}.sqlite", std::process::id());
        let path = std::env::temp_dir().join(name);
        let anchor = path.with_extension("anchor");
        let first = [0, 1].map(|number: u16| Entry {
            index: number.into(),
            id: id(number),
            time: 1,
            statement: vec![1],
            classical: false,
        });
        let signer = Signer::generate(Role::Log, "log.example/tlog/1", false).expect("keys");
        Store::create(&path, "https://log.example", &anchor, &first, &signer).expect("a log");
        let mut store = Store::open(&path).expect("the log");
        assert_eq!(store.confirm(&anchor, false), Ok(()));
        assert_eq!(store.standing(), Ok(Standing::Confirmed));
        let store = Mutex::new(store);

        let queue = Queue::default();
        let new = |number| New {
            id: id(number),
            statement: vec![1],
            classical: false,
            certificates: None,
        };
        let wait = |number| {
            let done = Arc::new(OnceLock::new());
            let job = Job { new: new(number), done: Arc::clone(&done) };
            lock(&queue.state).expect("the queue").waiting.push_back(job);
            done
        };
        let waiting: Vec<_> = waiting.into_iter().map(wait).collect();
        let last = queue.register(&store, &signer, || Ok(1), new(last));
        let place = |done: Arc<OnceLock<_>>| done.get().cloned().expect("a result");
        let places = waiting.into_iter().map(place).chain([last]);
        let places = places
            .collect::<Result<Option<Vec<_>>, _>>()
            .expect("no error")
            .expect("a place for each");

        let store = store.into_inner().expect("the log");
        let has = |size: &u64| store.checkpoint(Some(*size)).expect("the log").is_some();
        let sizes = (0..=store.size()).filter(has).collect();
        drop(store);
        std::fs::remove_file(&path).expect("the file");
        std::fs::remove_file(&anchor).expect("the anchor file");
        (places, sizes)
    }

    /// SRV-302.
    #[test]
    fn all_that_wait_are_written_together_up_to_a_limit() {
        let (_, sizes) = write_all("limit", 2..=1002, 1003);
        assert_eq!(sizes, [2, 1002, 1004], "1,000 statements, and then the other two");
    }

    /// SRV-106: also if the log does not have it yet.
    #[test]
    fn the_same_statement_twice_in_a_batch_is_one_entry() {
        let (places, sizes) = write_all("twice", [2, 3, 2], 2);
        assert_eq!(sizes, [2, 4], "two new entries in one commit");
        let place = |number: usize| (places[number].time, &places[number].proof);
        assert!(place(0) == place(2) && place(0) == place(3), "one place: {places:?}");
        assert!(place(0) != place(1), "another place: {places:?}");
        let new = [0, 2, 3].into_iter().filter(|number| places[*number].is_new);
        assert_eq!(new.count(), 1, "it counts once for its issuer: {places:?}");
    }
}
