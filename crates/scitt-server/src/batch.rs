// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! One commit, and one sync of the disk, for all statements that came while
//! the commit before was under way.
//!
//! If nobody writes, the thread that brings a statement writes it at once. What
//! comes meanwhile is for the writer thread, which goes on until nothing waits.
//! Nobody waits for more statements, so nobody waits longer for the sake of a
//! larger batch. Everything that needs no order, such as signatures and proofs,
//! is done by the threads that ask.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

use crate::checkpoint::Signer;
use crate::reader::State;
use crate::store::{New, SharedStore, lock, poisoned};
use crate::{Error, RegisterError, roots};

/// The most statements in one commit, and the most bytes. The free space that a
/// service needs has room for both.
const MAX_BATCH: usize = 4096;
const MAX_BATCH_BYTES: usize = 32 << 20;

/// Where an entry is in the log and since when, and a published state that
/// covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) index: u64,
    pub(crate) time: u64,
    /// The entry was not in the log before.
    pub(crate) is_new: bool,
    pub(crate) state: State,
}

/// Takes the result of one statement. It is dropped without a call if the
/// writer panicked.
type Done = Box<dyn FnOnce(Result<Place, RegisterError>) + Send>;

struct Job {
    new: New,
    done: Done,
}

/// What waits to be written. At most one thread writes at a time.
#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Some thread writes, and looks here again when it is done.
    is_writing: bool,
    /// That is the writer thread.
    is_handed_over: bool,
    /// The writer thread ends when nothing waits, or has ended.
    is_closed: bool,
}

impl Queue {
    /// The statements for the next commit.
    fn next(&mut self) -> (Vec<New>, Vec<Done>) {
        let (mut statements, mut waiting, mut bytes) = (Vec::new(), Vec::new(), 0);
        while statements.len() < MAX_BATCH
            && bytes < MAX_BATCH_BYTES
            && let Some(Job { new, done }) = self.jobs.pop_front()
        {
            bytes += new.statement.len();
            statements.push(new);
            waiting.push(done);
        }
        (statements, waiting)
    }
}

/// The time for new entries, or why there can be none now.
type Clock = Box<dyn Fn() -> Result<u64, RegisterError> + Send + Sync>;

struct Shared {
    queue: Mutex<Queue>,
    /// Tells the writer thread that it is to write, or to end.
    handed_over: Condvar,
    store: Arc<SharedStore>,
    signer: Signer,
    now: Clock,
}

impl Shared {
    fn queue(&self) -> Result<MutexGuard<'_, Queue>, Error> {
        lock(&self.queue)
    }

    /// Makes one commit, and tells those who wait for it.
    fn write(&self, (statements, waiting): (Vec<New>, Vec<Done>)) {
        let written = (self.now)().and_then(|time| {
            let mut store = self.store.lock()?;
            // A witness can have shown a newer state while these waited.
            store.standing()?.check()?;
            Ok(store.register(statements, time, &self.signer)?)
        });
        match written {
            Ok(places) => waiting.into_iter().zip(places).for_each(|(done, place)| {
                done(place.ok_or_else(|| roots::expired().into()));
            }),
            Err(error) => waiting.into_iter().for_each(|done| done(Err(error.clone()))),
        }
    }

    /// The writer thread.
    fn run(&self) -> Result<(), Error> {
        let mut queue = self.queue()?;
        loop {
            while !queue.is_handed_over {
                if queue.is_closed {
                    return Ok(());
                }
                queue = self.handed_over.wait(queue).map_err(|_| poisoned())?;
            }
            while !queue.jobs.is_empty() {
                let next = queue.next();
                drop(queue);
                self.write(next);
                queue = self.queue()?;
            }
            (queue.is_writing, queue.is_handed_over) = (false, false);
        }
    }
}

/// Lets the writer thread go on after the one commit of another thread, even
/// if that thread panicked.
struct Turn<'a>(&'a Shared);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut queue) = self.0.queue() {
            queue.is_handed_over = !queue.jobs.is_empty();
            queue.is_writing = queue.is_handed_over;
            if queue.is_handed_over {
                self.0.handed_over.notify_one();
            }
        }
    }
}

/// Closes the queue when the writer thread ends. After a panic nobody would
/// write what waits: those who wait hear of it, because it is dropped.
struct Closed<'a>(&'a Shared);

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        if let Ok(mut queue) = self.0.queue() {
            queue.is_closed = true;
            queue.jobs.clear();
        }
    }
}

/// Writes new statements to the log. At the end it writes what waits.
pub(crate) struct Writer {
    shared: Arc<Shared>,
    /// Taken only by the end.
    thread: Option<JoinHandle<()>>,
}

impl Writer {
    pub(crate) fn start(
        store: Arc<SharedStore>,
        signer: Signer,
        now: impl Fn() -> Result<u64, RegisterError> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            handed_over: Condvar::new(),
            store,
            signer,
            now: Box::new(now),
        });
        let writer = Arc::clone(&shared);
        let thread = std::thread::Builder::new().name("log-writer".to_owned());
        let thread = thread.spawn(move || {
            let _closed = Closed(&writer);
            // Only a panic elsewhere leaves an error, and is told there.
            let _ = writer.run();
        });
        let thread = thread.map_err(|error| Error::new(format!("threads: {error}")))?;
        Ok(Self { shared, thread: Some(thread) })
    }

    /// Lets a checked statement be put into the log, if it is not there yet.
    /// `done` is called when it is on the disk: by this thread, before this
    /// returns, if nobody else writes.
    pub(crate) fn add(
        &self,
        new: New,
        done: impl FnOnce(Result<Place, RegisterError>) + Send + 'static,
    ) -> Result<(), Error> {
        let mut queue = self.shared.queue()?;
        if queue.is_closed {
            return Err(poisoned());
        }
        queue.jobs.push_back(Job { new, done: Box::new(done) });
        if queue.is_writing {
            return Ok(());
        }
        queue.is_writing = true;
        let next = queue.next();
        drop(queue);
        let _turn = Turn(&self.shared);
        self.shared.write(next);
        Ok(())
    }
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Writer").finish_non_exhaustive()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Ok(mut queue) = self.shared.queue() {
            queue.is_closed = true;
            self.shared.handed_over.notify_one();
        }
        if let Some(thread) = self.thread.take() {
            // Its panic has been told to those who waited.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    use super::*;
    use crate::checkpoint::Role;
    use crate::store::{Entry, Standing, Store};

    fn id(number: u16) -> [u8; 32] {
        let mut id = [7; 32];
        id[..2].copy_from_slice(&number.to_be_bytes());
        id
    }

    /// A new log of two entries, 0 and 1.
    fn new_log(name: &str) -> (PathBuf, Store, Signer) {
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
        assert_eq!(store.confirm(&anchor, false, true), Ok(()));
        assert_eq!(store.standing(), Ok(Standing::Confirmed));
        (path, store, signer)
    }

    /// The sizes of all checkpoints, one for each commit. Removes the log.
    fn sizes_of(path: &Path) -> Vec<u64> {
        let store = Store::open(path).expect("the log");
        let has = |size: &u64| store.checkpoint(Some(*size)).expect("the log").is_some();
        let sizes = (0..=store.size()).filter(has).collect();
        drop(store);
        std::fs::remove_file(path).expect("the file");
        std::fs::remove_file(path.with_extension("anchor")).expect("the anchor file");
        sizes
    }

    fn new(number: u16, bytes: usize) -> New {
        New { id: id(number), statement: vec![1; bytes], classical: false, certificates: None }
    }

    /// Lets `statements` wait for the writer thread. Returns their places and
    /// the sizes of all checkpoints.
    fn write_all(
        name: &str,
        statements: impl IntoIterator<Item = (u16, usize)>,
    ) -> (Vec<Place>, Vec<u64>) {
        let (path, store, signer) = new_log(name);
        let (done, places) = mpsc::channel();
        let jobs = statements.into_iter().map(|(number, bytes)| {
            let done = done.clone();
            let done = Box::new(move |place| done.send(place).expect("the test waits"));
            Job { new: new(number, bytes), done }
        });
        let queue =
            Queue { jobs: jobs.collect(), is_writing: true, is_handed_over: true, is_closed: true };
        drop(done);
        let shared = Shared {
            queue: Mutex::new(queue),
            handed_over: Condvar::new(),
            store: Arc::new(SharedStore::new(store)),
            signer,
            now: Box::new(|| Ok(1)),
        };
        assert_eq!(shared.run(), Ok(()));
        drop(shared);
        let places = places.iter().collect::<Result<_, _>>().expect("a place for each");
        (places, sizes_of(&path))
    }

    #[test]
    fn what_comes_while_another_writes_is_for_the_writer_thread() {
        let (path, store, signer) = new_log("turns");
        let (begun, begins) = mpsc::channel();
        let (go, waits) = mpsc::channel();
        let waits = Mutex::new(waits);
        let now = move || {
            begun.send(std::thread::current().id()).expect("the test waits");
            waits.lock().expect("no panic").recv().expect("the test lets it go");
            Ok(1)
        };
        let writer = Writer::start(Arc::new(SharedStore::new(store)), signer, now);
        let writer = writer.expect("a thread");
        let (done, places) = mpsc::channel();
        let add = |number| {
            let done = done.clone();
            let done = move |place| done.send((number, place)).expect("the test waits");
            writer.add(new(number, 1), done)
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(|| (add(2), std::thread::current().id()));
            let by = begins.recv().expect("the first writes");
            assert_eq!(add(3), Ok(()), "it does not wait for the first");
            assert!(places.try_recv().is_err(), "nothing is written");
            go.send(()).expect("the first");
            assert_eq!(first.join().expect("no panic"), (Ok(()), by), "it wrote itself");
        });
        let first = places.try_recv().expect("written before `add` returned");
        assert_eq!((first.0, first.1.expect("a place").index), (2, 2));
        go.send(()).expect("the writer thread");
        let second = places.recv().expect("the thread goes on");
        assert_eq!((second.0, second.1.expect("a place").index), (3, 3));
        // Nobody writes now, so the next writes itself again.
        go.send(()).expect("the third");
        assert_eq!(add(4), Ok(()));
        drop(writer);
        assert_eq!(sizes_of(&path), [2, 3, 4, 5]);
    }

    /// SRV-302.
    #[test]
    fn all_that_wait_are_written_together_up_to_a_limit() {
        let (_, sizes) = write_all("limit", (2..=4099).map(|number| (number, 1)));
        assert_eq!(sizes, [2, 4098, 4100], "4,096 statements, and then the other two");
        let (_, sizes) = write_all("bytes", (2..=4).map(|number| (number, 16 << 20)));
        assert_eq!(sizes, [2, 4, 5], "32 MiB, and then the other one");
    }

    /// SRV-106: also if the log does not have it yet.
    #[test]
    fn the_same_statement_twice_in_a_batch_is_one_entry() {
        let (places, sizes) = write_all("twice", [2, 3, 2, 2].map(|number| (number, 1)));
        assert_eq!(sizes, [2, 4], "two new entries in one commit");
        let place = |number: usize| (places[number].time, places[number].index);
        assert!(place(0) == place(2) && place(0) == place(3), "one place: {places:?}");
        assert!(place(0) != place(1), "another place: {places:?}");
        let new = [0, 2, 3].into_iter().filter(|number| places[*number].is_new);
        assert_eq!(new.count(), 1, "it counts once for its issuer: {places:?}");
    }
}
