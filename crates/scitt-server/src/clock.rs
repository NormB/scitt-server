// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Whether the clock of this machine can be right (SRV-314). The time of an
//! entry never goes back and is never taken out again, so one wrong entry would
//! give every later one a wrong time too.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use crate::metrics::LogNumbers;
use crate::{Error, certificate, files};

/// How far the clock can be ahead of the last good time that the log knows.
const MAX_STEP: u64 = 31 * 86_400;

/// How often a running service writes down that the clock was good.
const INTERVAL: u64 = 3600;

/// 29 December 2026. This program is newer, so a clock before it is wrong, and no
/// time to compare with.
const PROGRAM_IS_NEWER: u64 = 1_798_502_400;

/// How far an entry can be ahead of the clock before somebody has to hear of it. A
/// clock that was set back a little hurts nobody.
const MAX_AHEAD: u64 = 3600;

/// A log that is made more than ten years after this program most likely has a
/// wrong clock.
const TOO_LATE: u64 = PROGRAM_IS_NEWER + 3653 * 86_400;

/// Whether the first entry of a log can have the time `now`. Nothing is there to
/// compare it with, but this program.
pub(crate) fn check_first(now: u64, is_confirmed: bool) -> Result<(), Error> {
    let says = certificate::utc(now);
    if now < PROGRAM_IS_NEWER {
        return Err(Error::new(format!(
            "the clock of this machine says {says}, and this program is newer. Put the clock right: \
             the time of an entry cannot be changed later"
        )));
    }
    if now > TOO_LATE && !is_confirmed {
        return Err(Error::new(format!(
            "the clock of this machine says {says}, more than ten years after this program was \
             made. Put the clock right, or say with --confirm-clock that it is: the time of an \
             entry cannot be changed later"
        )));
    }
    Ok(())
}

/// The entries of a log that are more than an hour ahead of the clock.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ahead {
    limit: u64,
    /// The number of the first one, and how many there are.
    pub(crate) found: Option<(u64, u64)>,
}

impl Ahead {
    pub(crate) const fn of(now: u64) -> Self {
        Self { limit: now.saturating_add(MAX_AHEAD), found: None }
    }

    /// The next entry of the log.
    pub(crate) fn add(&mut self, index: u64, time: u64) {
        if time > self.limit {
            let (first, entries) = self.found.unwrap_or((index, 0));
            self.found = Some((first, entries + 1));
        }
    }
}

/// What the operator has to hear if the newest entry is `behind` seconds ahead of
/// the clock.
pub(crate) fn behind_warning(behind: u64) -> Option<String> {
    if behind <= 300 {
        return None;
    }
    let mut text = format!(
        "CLOCK: the newest entry is {behind} seconds ahead of the clock of this machine. New \
         entries get its time until the clock has passed it."
    );
    if behind > MAX_AHEAD {
        text += " If the clock is right, the times in this log are wrong. From version 0.5.0 on, \
                 such a log registers nothing without an option that says so.";
    }
    Some(text)
}

type Source = Box<dyn Fn() -> Result<u64, Error> + Send + Sync>;

/// The clock, and what the log knows of the time.
pub(crate) struct Clock {
    source: Source,
    /// Where the last good time is. It is no part of the log, and nothing is lost
    /// without it: the time of the newest entry is left.
    path: PathBuf,
    numbers: Arc<LogNumbers>,
    /// The last good time that was seen, or 0.
    seen: AtomicU64,
    /// The one in the file.
    written: AtomicU64,
    /// The operator was told that nothing is registered.
    is_told: AtomicBool,
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Clock").field("seen", &self.seen).finish_non_exhaustive()
    }
}

/// The clock is too far ahead.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FarAhead {
    now: u64,
    known: u64,
}

impl std::fmt::Display for FarAhead {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the clock of this machine says {}, and the last good time that this log knows is {}. \
             Put the clock right, and the log goes on by itself. If the clock is right, start \
             `serve` once with --confirm-clock",
            certificate::utc(self.now),
            certificate::utc(self.known)
        )
    }
}

impl Clock {
    /// For the log in `directory`, whose newest entry `numbers` has.
    pub(crate) fn new(directory: &Path, numbers: Arc<LogNumbers>, source: Source) -> Self {
        let path = directory.join(files::CLOCK);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let seen = text.trim_end().parse().unwrap_or(0);
        Self {
            source,
            path,
            numbers,
            seen: AtomicU64::new(seen),
            written: AtomicU64::new(seen),
            is_told: AtomicBool::new(false),
        }
    }

    /// The time, in seconds since 1970.
    pub(crate) fn now(&self) -> Result<u64, Error> {
        (self.source)()
    }

    /// Whether an entry can be made at the time `now` of the clock. If so, it is
    /// the last good time.
    pub(crate) fn check(&self, now: u64) -> Result<(), FarAhead> {
        let known = self.numbers.not_before(self.seen.load(Relaxed));
        if now > known.saturating_add(MAX_STEP) {
            return Err(FarAhead { now, known });
        }
        self.saw(now);
        Ok(())
    }

    fn saw(&self, now: u64) {
        if now >= PROGRAM_IS_NEWER {
            self.seen.store(now, Relaxed);
        }
    }

    /// The operator says that the clock is right. Returns what it says.
    pub(crate) fn confirm(&self) -> Result<u64, Error> {
        let now = self.now()?;
        self.saw(now);
        self.write()?;
        Ok(now)
    }

    /// Writes down the last good time if the file has one of another hour.
    fn write(&self) -> Result<(), Error> {
        let seen = self.seen.load(Relaxed);
        if seen.abs_diff(self.written.load(Relaxed)) < INTERVAL {
            return Ok(());
        }
        // After an error too: the next hour is soon enough to try again.
        self.written.store(seen, Relaxed);
        files::replace(&self.path, &format!("{seen}\n"))
    }

    /// Looks at the clock while the service runs. Returns what the operator has to
    /// hear: when registration ends and when it goes on, once each.
    pub(crate) fn watch(&self) -> Result<Option<String>, Error> {
        let now = self.now()?;
        match self.check(now) {
            Err(far) if !self.is_told.swap(true, Relaxed) => Ok(Some(format!(
                "READ-ONLY: {far}. Until then receipts are given, and nothing is registered."
            ))),
            Err(_) => Ok(None),
            Ok(()) => {
                let was_told = self.is_told.swap(false, Relaxed);
                self.write()?;
                Ok(was_told.then(|| {
                    let now = certificate::utc(now);
                    format!("READ-ONLY ended: the clock of this machine says {now}, which can be.")
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    /// The first second of a year.
    const Y2000: u64 = 946_684_800;
    const Y2027: u64 = 1_798_761_600;
    const Y2080: u64 = 3_471_292_800;
    const Y2099: u64 = 4_070_908_800;
    const Y2150: u64 = 5_680_281_600;

    struct Test {
        directory: PathBuf,
        time: Arc<AtomicU64>,
        numbers: Arc<LogNumbers>,
    }

    impl Test {
        /// A log whose newest entry has this time.
        fn new(name: &str, newest: u64) -> Self {
            let name = format!("scitt-clock-{name}-{}", std::process::id());
            let directory = std::env::temp_dir().join(name);
            std::fs::create_dir(&directory).expect("a new directory");
            let numbers = Arc::new(LogNumbers::default());
            numbers.set_newest_time(newest);
            Self { directory, time: Arc::default(), numbers }
        }

        /// A start of the program at this time.
        fn start(&self, now: u64) -> Clock {
            self.time.store(now, Relaxed);
            let time = Arc::clone(&self.time);
            let source = Box::new(move || Ok(time.load(Relaxed)));
            Clock::new(&self.directory, Arc::clone(&self.numbers), source)
        }

        fn file(&self) -> Option<String> {
            std::fs::read_to_string(self.directory.join("clock")).ok()
        }
    }

    impl Drop for Test {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn a_first_entry_is_neither_before_the_program_nor_long_after_it() {
        assert!(check_first(PROGRAM_IS_NEWER - 1, true).is_err(), "nobody can confirm that");
        assert_eq!(check_first(PROGRAM_IS_NEWER, false), Ok(()));
        assert_eq!(check_first(TOO_LATE, false), Ok(()));
        let error = check_first(TOO_LATE + 1, false).expect_err("not confirmed").to_string();
        assert!(error.contains("2036-12-29 00:00:01 UTC"), "{error}");
        assert_eq!(check_first(TOO_LATE + 1, true), Ok(()));
    }

    #[test]
    fn an_entry_more_than_an_hour_ahead_is_told() {
        let mut ahead = Ahead::of(Y2027);
        ahead.add(7, Y2027 + 3600);
        assert_eq!(ahead.found, None);
        ahead.add(8, Y2027 + 3601);
        ahead.add(9, Y2099);
        assert_eq!(ahead.found, Some((8, 2)));
        assert_eq!(behind_warning(300), None);
        let has_more = |behind| behind_warning(behind).map(|text| text.contains("0.5.0"));
        assert_eq!([301, 3600, 3601].map(has_more), [Some(false), Some(false), Some(true)]);
    }

    #[test]
    fn the_limit_is_31_days_after_the_later_time() {
        let test = Test::new("limit", Y2027);
        let last = Y2027 + 31 * DAY;
        let clock = test.start(last + 1);
        assert_eq!(clock.check(last + 1), Err(FarAhead { now: last + 1, known: Y2027 }));
        assert_eq!(clock.check(last), Ok(()));
        // That is a good time now, and it is later than the newest entry.
        assert_eq!(clock.check(last + 31 * DAY), Ok(()));
        // An entry can be later than what the clock said last.
        test.numbers.set_newest_time(last + 40 * DAY);
        assert_eq!(clock.check(last + 71 * DAY), Ok(()));
        assert!(clock.check(last + 102 * DAY + 1).is_err());
    }

    /// The operator hears of the beginning and of the end, once each.
    #[test]
    fn a_jump_while_it_runs_is_told_and_ends_by_itself() {
        let test = Test::new("jump", Y2027);
        let clock = test.start(Y2027 + 10);
        assert_eq!(clock.watch(), Ok(None));
        test.time.store(Y2099, Relaxed);
        let told = clock.watch().expect("a clock").expect("a message");
        assert!(told.starts_with("READ-ONLY: "), "{told}");
        assert!(told.contains("says 2099-01-01 00:00:00 UTC"), "{told}");
        assert!(told.contains("knows is 2027-01-01 00:00:10 UTC"), "{told}");
        assert_eq!(clock.watch(), Ok(None));
        test.time.store(Y2027 + 20, Relaxed);
        let told = clock.watch().expect("a clock").expect("a message");
        assert!(told.starts_with("READ-ONLY ended: "), "{told}");
        assert_eq!(clock.watch(), Ok(None));
        assert_eq!(clock.check(Y2027 + 20), Ok(()));
    }

    /// It is written once an hour, so that a quiet log stays usable.
    #[test]
    fn a_good_time_is_written_down_each_hour() {
        let test = Test::new("file", Y2027);
        let clock = test.start(Y2027 + 10);
        for (now, file) in [(10, 10), (3609, 10), (3610, 3610), (30 * DAY, 30 * DAY)] {
            test.time.store(Y2027 + now, Relaxed);
            assert_eq!(clock.watch(), Ok(None));
            assert_eq!(test.file(), Some(format!("{}\n", Y2027 + file)), "after {now}");
        }
        let later = Y2027 + 60 * DAY;
        assert_eq!(test.start(later).check(later), Ok(()));
        // A bad time is never written.
        let clock = test.start(Y2099);
        clock.watch().expect("a clock").expect("a message");
        assert_eq!(test.file(), Some(format!("{}\n", Y2027 + 30 * DAY)));
        for damaged in ["", "x", "-1\n", "99999999999999999999\n"] {
            std::fs::write(test.directory.join("clock"), damaged).expect("a file");
            assert!(test.start(later).check(later).is_err(), "{damaged:?} counts as none");
        }
    }

    #[test]
    fn a_confirmed_clock_is_a_good_one_from_then_on() {
        let test = Test::new("confirm", Y2027);
        let later = Y2027 + 400 * DAY;
        assert!(test.start(later).check(later).is_err());
        assert_eq!(test.start(later).confirm(), Ok(later));
        assert_eq!(test.start(later).check(later), Ok(()));
        // It was wrong all the same, and no entry was made: once the clock is right,
        // that time counts no more.
        let clock = test.start(Y2027 + 10);
        assert_eq!(clock.watch(), Ok(None));
        assert!(clock.check(later).is_err());
        assert!(test.start(later).check(later).is_err());
    }

    /// A log that has an entry of 2099 already. Every new entry gets that time,
    /// whatever the clock says before it, so no such clock does harm.
    #[test]
    fn an_entry_of_2099_lets_no_later_year_in() {
        for now in [Y2027, Y2080] {
            let test = Test::new(&format!("2099-{now}"), Y2099);
            assert_eq!(test.start(now).check(now), Ok(()));
            assert_eq!(test.numbers.not_before(now), Y2099, "the time of a new entry");
        }
        let test = Test::new("2099", Y2099);
        assert!(test.start(Y2150).check(Y2150).is_err());
    }

    /// A machine without a battery starts in 2000 and gets the time a little later.
    #[test]
    fn a_start_in_the_year_2000_does_not_stop_the_right_clock() {
        let test = Test::new("2000", Y2027);
        let clock = test.start(Y2000);
        assert_eq!(clock.watch(), Ok(None));
        assert_eq!(test.file(), None, "no time to compare with");
        test.time.store(Y2027 + DAY, Relaxed);
        assert_eq!(clock.watch(), Ok(None));
        assert_eq!(clock.check(Y2027 + DAY), Ok(()));
        // Nor does it take the time that was written down before.
        let clock = test.start(Y2000);
        assert_eq!(clock.watch(), Ok(None));
        assert_eq!(test.file(), Some(format!("{}\n", Y2027 + DAY)));
        assert_eq!(clock.check(Y2027 + 32 * DAY), Ok(()));
    }
}
