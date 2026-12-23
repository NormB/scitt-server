// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Numbers about the service for its operator, in the text format of
//! [Prometheus](https://prometheus.io/docs/instrumenting/exposition_formats/).
//! No issuer, no subject and no address is in them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// The upper ends of the ranges in which commit times are counted.
const BUCKETS: [(&str, Duration); 9] = [
    ("0.001", Duration::from_millis(1)),
    ("0.0025", Duration::from_micros(2_500)),
    ("0.005", Duration::from_millis(5)),
    ("0.01", Duration::from_millis(10)),
    ("0.025", Duration::from_millis(25)),
    ("0.05", Duration::from_millis(50)),
    ("0.1", Duration::from_millis(100)),
    ("0.25", Duration::from_millis(250)),
    ("1", Duration::from_secs(1)),
];

/// What the log has done.
#[derive(Debug, Default)]
pub(crate) struct LogNumbers {
    entries: AtomicU64,
    /// Those that their issuers signed without ML-DSA.
    classical: AtomicU64,
    /// The time of the newest entry, in seconds since 1970.
    newest_time: AtomicU64,
    commits: AtomicU64,
    commit_micros: AtomicU64,
    /// Commits that took at most the time of each bucket.
    within: [AtomicU64; BUCKETS.len()],
}

impl LogNumbers {
    pub(crate) fn set_newest_time(&self, time: u64) {
        self.newest_time.store(time, Relaxed);
    }

    /// How many seconds the newest entry is ahead of `now`.
    pub(crate) fn ahead_of(&self, now: u64) -> u64 {
        self.newest_time.load(Relaxed).saturating_sub(now)
    }

    pub(crate) fn add_entries(&self, entries: u64, classical: u64) {
        self.entries.fetch_add(entries, Relaxed);
        self.classical.fetch_add(classical, Relaxed);
    }

    pub(crate) fn add_commit(&self, time: Duration) {
        self.commits.fetch_add(1, Relaxed);
        self.commit_micros.fetch_add(u64::try_from(time.as_micros()).unwrap_or(u64::MAX), Relaxed);
        for (count, (_, limit)) in self.within.iter().zip(BUCKETS) {
            if time <= limit {
                count.fetch_add(1, Relaxed);
            }
        }
    }
}

/// How TLS connections were made.
#[derive(Debug, Default)]
pub(crate) struct TlsNumbers {
    pub(crate) post_quantum: AtomicU64,
    pub(crate) classical: AtomicU64,
    /// Refused, because the client offered no key exchange with ML-KEM.
    pub(crate) without_ml_kem: AtomicU64,
    pub(crate) failed: AtomicU64,
}

/// How often a request was refused, by the first word of the detail.
#[derive(Debug, Default)]
pub(crate) struct Refusals(Mutex<BTreeMap<String, u64>>);

impl Refusals {
    pub(crate) fn add(&self, word: &str) {
        if let Ok(mut counts) = self.0.lock() {
            match counts.get_mut(word) {
                Some(count) => *count += 1,
                None => {
                    counts.insert(word.to_owned(), 1);
                }
            }
        }
    }
}

/// The free bytes on two disks, `None` where the system does not say.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Disks {
    pub(crate) log: Option<u64>,
    pub(crate) anchor: Option<u64>,
    /// One has less than the operator wants.
    pub(crate) too_low: bool,
}

/// What is true at the moment of the question.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Now {
    /// The time, in seconds since 1970.
    pub(crate) time: u64,
    /// Requests that use the log or wait for it.
    pub(crate) queue: usize,
    pub(crate) disks: Disks,
    /// The anchor file does not confirm the state of the log.
    pub(crate) unconfirmed: bool,
}

/// What the HTTP side counts.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    pub(crate) refusals: Refusals,
    pub(crate) tls: TlsNumbers,
    /// The operator allows TLS without ML-KEM.
    pub(crate) classical_tls_allowed: bool,
}

/// The whole text.
pub(crate) fn text(log: &LogNumbers, counts: &Counts, now: Now) -> String {
    let mut out = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, lines: &[(String, String)]| {
        // Writing to a string does not fail.
        let _ = writeln!(out, "# HELP scitt_{name} {help}\n# TYPE scitt_{name} {kind}");
        for (suffix, value) in lines {
            let _ = writeln!(out, "scitt_{name}{suffix} {value}");
        }
    };
    let one = |value: String| [(String::new(), value)];
    let version = (format!("{{version=\"{}\"}}", env!("CARGO_PKG_VERSION")), "1".to_owned());
    metric("build_info", "gauge", "The version of the program.", &[version]);
    let entries = log.entries.load(Relaxed);
    metric("entries", "gauge", "Entries in the log.", &one(entries.to_string()));
    let classical = log.classical.load(Relaxed);
    let kinds = [("post-quantum", entries.saturating_sub(classical)), ("classical", classical)];
    let line =
        |(kind, count): (&str, u64)| (format!("{{signature=\"{kind}\"}}"), count.to_string());
    let help = "Entries by the signature of the issuer: ML-DSA, or a classical algorithm.";
    metric("entries_by_signature", "gauge", help, &kinds.map(line));

    let tls = &counts.tls;
    let kinds = [
        ("post-quantum", &tls.post_quantum),
        ("classical", &tls.classical),
        ("refused-without-ml-kem", &tls.without_ml_kem),
        ("failed", &tls.failed),
    ];
    let line = |(kind, count): (&str, &AtomicU64)| {
        (format!("{{result=\"{kind}\"}}"), count.load(Relaxed).to_string())
    };
    let help = "TLS handshakes, by the key exchange or the reason of the refusal.";
    metric("tls_handshakes_total", "counter", help, &kinds.map(line));
    let allowed = u8::from(counts.classical_tls_allowed).to_string();
    let help = "1 if clients without a post-quantum key exchange are let in.";
    metric("classical_tls_allowed", "gauge", help, &one(allowed));

    let commits = log.commits.load(Relaxed);
    let mut lines: Vec<(String, String)> = BUCKETS
        .iter()
        .zip(&log.within)
        .map(|((limit, _), count)| (format!("_bucket{{le=\"{limit}\"}}"), count.load(Relaxed)))
        .chain([("_bucket{le=\"+Inf\"}".to_owned(), commits), ("_count".to_owned(), commits)])
        .map(|(suffix, count)| (suffix, count.to_string()))
        .collect();
    let time = Duration::from_micros(log.commit_micros.load(Relaxed));
    lines.push(("_sum".to_owned(), time.as_secs_f64().to_string()));
    let help = "Time to write a batch of entries and sync it to the disk.";
    metric("commit_seconds", "histogram", help, &lines);

    if let Ok(refusals) = counts.refusals.0.lock() {
        let line =
            |(word, count): (&String, &u64)| (format!("{{reason=\"{word}\"}}"), count.to_string());
        let lines: Vec<_> = refusals.iter().map(line).collect();
        let help = "Requests refused, by the first word of the detail.";
        metric("refusals_total", "counter", help, &lines);
    }
    let help = "Seconds that the newest entry is ahead of the clock. New entries get its time.";
    metric("clock_behind_seconds", "gauge", help, &one(log.ahead_of(now.time).to_string()));
    let help = "Requests that use the log or wait for it.";
    metric("queue", "gauge", help, &one(now.queue.to_string()));
    let free = [("log", now.disks.log), ("anchor", now.disks.anchor)];
    let line = |(disk, free): (&str, Option<u64>)| {
        Some((format!("{{disk=\"{disk}\"}}"), free?.to_string()))
    };
    let free: Vec<_> = free.into_iter().filter_map(line).collect();
    metric("disk_free_bytes", "gauge", "Free space for the log and its anchor file.", &free);
    let reasons = [("disk", now.disks.too_low), ("anchor", now.unconfirmed)];
    let reasons = reasons
        .map(|(reason, holds)| (format!("{{reason=\"{reason}\"}}"), u8::from(holds).to_string()));
    metric("read_only", "gauge", "1 if nothing is registered, and why.", &reasons);
    out
}
