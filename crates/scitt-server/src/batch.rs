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
use scitt::tree::Hash;

use crate::Error;
use crate::checkpoint::Signer;
use crate::store::Store;

/// The most statements in one commit.
const MAX_BATCH: usize = 1000;

/// Where an entry is in the log, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) time: u64,
    pub(crate) proof: InclusionProof,
}

#[derive(Debug)]
struct Job {
    id: Hash,
    statement: Vec<u8>,
    done: Arc<OnceLock<Result<Place, Error>>>,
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
    /// when it is on the disk.
    pub(crate) fn register(
        &self,
        store: &Mutex<Store>,
        signer: &Signer,
        now: impl Fn() -> Result<u64, Error>,
        (id, statement): (Hash, Vec<u8>),
    ) -> Result<Place, Error> {
        let done = Arc::new(OnceLock::new());
        let mut state = lock(&self.state)?;
        state.waiting.push_back(Job { id, statement, done: Arc::clone(&done) });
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
                return Err(poisoned());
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
        jobs.into_iter().map(|job| ((job.id, job.statement), job.done)).unzip();
    let written = now().and_then(|time| lock(store)?.register(statements, time, signer));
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
