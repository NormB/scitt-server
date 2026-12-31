// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Numbers about the service for its operator, in the text format of
//! [Prometheus](https://prometheus.io/docs/instrumenting/exposition_formats/).
//! No issuer, no subject and no address is in them. Those of a witness name the
//! logs that its operator listed.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::rates::Seats;
use crate::tls::{CertificateNumbers, Kind};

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
    /// Those that their issuers signed without ML-DSA, as far as they are
    /// counted.
    classical: AtomicU64,
    /// Entries that the check beside the service has still to compare.
    unchecked: AtomicU64,
    /// When every entry was compared last, in seconds since 1970.
    complete_check: AtomicU64,
    /// The time of the newest entry, in seconds since 1970.
    newest_time: AtomicU64,
    commits: AtomicU64,
    commit_micros: AtomicU64,
    /// Commits that took at most the time of each bucket.
    within: [AtomicU64; BUCKETS.len()],
    /// Reads of the log for these numbers that failed.
    errors: AtomicU64,
    /// The size of the newest checkpoint that enough witnesses have signed.
    quorum_size: AtomicU64,
    /// If the log has newer entries: since it has them, or since that checkpoint
    /// got its last signature, whichever is later.
    uncovered_since: Mutex<Option<Instant>>,
}

impl LogNumbers {
    pub(crate) fn entries(&self) -> u64 {
        self.entries.load(Relaxed)
    }

    pub(crate) fn add_error(&self) {
        self.errors.fetch_add(1, Relaxed);
    }

    /// The newest checkpoint with a quorum has `quorum` entries, and the log
    /// `size`.
    pub(crate) fn set_quorum(&self, quorum: u64, size: u64) {
        let advances = self.quorum_size.swap(quorum, Relaxed) != quorum;
        if let Ok(mut since) = self.uncovered_since.lock() {
            if quorum >= size {
                *since = None;
            } else if advances || since.is_none() {
                *since = Some(Instant::now());
            }
        }
    }

    /// For how long no new checkpoint got a quorum although the log has newer
    /// entries than the last one that did.
    pub(crate) fn uncovered(&self) -> Option<Duration> {
        self.uncovered_since.lock().ok()?.map(|since| since.elapsed())
    }

    pub(crate) fn set_newest_time(&self, time: u64) {
        self.newest_time.store(time, Relaxed);
    }

    /// `now`, or the time of the newest entry if that is later.
    pub(crate) fn not_before(&self, now: u64) -> u64 {
        now.max(self.newest_time.load(Relaxed))
    }

    /// How many seconds the newest entry is ahead of `now`.
    pub(crate) fn ahead_of(&self, now: u64) -> u64 {
        self.newest_time.load(Relaxed).saturating_sub(now)
    }

    pub(crate) fn add_entries(&self, entries: u64, classical: u64) {
        self.entries.fetch_add(entries, Relaxed);
        self.classical.fetch_add(classical, Relaxed);
    }

    /// What a start found: `unchecked` entries are left, and the log has
    /// `classical` ones.
    pub(crate) fn set_checked(&self, unchecked: u64, classical: u64) {
        self.set_unchecked(unchecked);
        self.classical.store(classical, Relaxed);
    }

    pub(crate) fn set_unchecked(&self, entries: u64) {
        self.unchecked.store(entries, Relaxed);
    }

    pub(crate) fn set_complete_check(&self, time: u64) {
        self.complete_check.store(time, Relaxed);
    }

    /// How many entries wait to be checked.
    pub(crate) fn unchecked(&self) -> u64 {
        self.unchecked.load(Relaxed)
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
    /// Refused, because the client can check no certificate of the service.
    pub(crate) without_signature: AtomicU64,
    /// Ended by the client, because it does not trust the authority.
    pub(crate) unknown_authority: AtomicU64,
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
    /// The disk of the log has less than the operator wants.
    pub(crate) log_too_low: bool,
    /// One of the two has.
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
    /// The clock is too far ahead of the log, or behind it, for a new entry.
    pub(crate) wrong_clock: bool,
}

/// The rate limits, and what they did.
#[derive(Debug, Default)]
pub(crate) struct RateNumbers {
    /// Requests a minute from one address, `None` for no limit.
    pub(crate) address: Option<NonZeroU32>,
    /// Networks with another number.
    pub(crate) networks: usize,
    /// New entries a minute of one issuer.
    pub(crate) issuer: Option<NonZeroU32>,
    /// Issuers with another number.
    pub(crate) issuers: usize,
    /// Requests refused because of their address.
    pub(crate) by_address: AtomicU64,
    /// Statements refused because of their issuer.
    pub(crate) by_issuer: AtomicU64,
    /// Addresses that lost their place to others before the time was over for
    /// which they have to be known.
    pub(crate) forgotten: AtomicU64,
}

/// What a key of a witness has signed for this log.
#[derive(Debug, Default)]
pub(crate) struct CosignerNumbers {
    /// The size of the last checkpoint that it signed.
    pub(crate) size: AtomicU64,
    /// The time in that signature, 0 if there is none.
    pub(crate) time: AtomicU64,
}

/// What the log knows of its witnesses.
#[derive(Debug)]
pub(crate) struct WitnessState<'a> {
    /// The name and the id of each key, its numbers, and how often its witness
    /// gave no signature that can be used.
    pub(crate) keys: Vec<(&'a str, String, &'a CosignerNumbers, u64)>,
    /// They are being asked for what they know, after a start.
    pub(crate) are_asked: bool,
    /// One has shown a state that the log does not have.
    pub(crate) contradict: bool,
    /// If receipts wait for the witnesses: how many entries have none, and the time
    /// of the oldest of them.
    pub(crate) waiting: Option<(u64, Option<u64>)>,
}

/// What the HTTP side counts.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    pub(crate) refusals: Refusals,
    pub(crate) tls: TlsNumbers,
    /// The connections of each address.
    pub(crate) seats: Seats,
    /// The room that the long answers of each address take.
    pub(crate) long_answers: Seats,
    /// The operator allows TLS without ML-KEM.
    pub(crate) classical_tls_allowed: bool,
    pub(crate) certificates: Arc<CertificateNumbers>,
}

/// What a witness has done for one log.
#[derive(Debug, Default)]
pub(crate) struct WitnessNumbers {
    /// The size of the last checkpoint that it signed.
    pub(crate) size: AtomicU64,
    /// The time of that signature, 0 if there is none.
    pub(crate) time: AtomicU64,
    /// Checkpoints signed since the start.
    pub(crate) signed: AtomicU64,
    /// Requests since the start that showed a fork.
    pub(crate) forks: AtomicU64,
    pub(crate) fork_kept: AtomicBool,
    /// Checkpoints that are kept because their proof was wrong.
    pub(crate) suspects: AtomicU64,
    /// The log has not shown its checkpoint since the start.
    pub(crate) unanswered: AtomicBool,
    /// The log has shown that the state of the witness is an older copy.
    pub(crate) old_copy: AtomicBool,
}

/// One metric after the other.
struct Text(String);

/// A name as the value of a label.
fn label(name: &str) -> String {
    name.replace('\\', "\\\\").replace('"', "\\\"")
}

fn one(value: &impl ToString) -> [(String, String); 1] {
    [(String::new(), value.to_string())]
}

/// A limit, in the form of Prometheus.
fn number(limit: Option<NonZeroU32>) -> String {
    limit.map_or_else(|| "+Inf".to_owned(), |limit| limit.to_string())
}

impl Text {
    fn new() -> Self {
        let mut text = Self(String::new());
        let version = (format!("{{version=\"{}\"}}", env!("CARGO_PKG_VERSION")), "1".to_owned());
        text.metric("build_info", "gauge", "The version of the program.", &[version]);
        text
    }

    fn metric(&mut self, name: &str, kind: &str, help: &str, lines: &[(String, String)]) {
        // Writing to a string does not fail.
        let _ = writeln!(self.0, "# HELP scitt_{name} {help}\n# TYPE scitt_{name} {kind}");
        for (suffix, value) in lines {
            let _ = writeln!(self.0, "scitt_{name}{suffix} {value}");
        }
    }

    fn tls(&mut self, counts: &Counts) {
        let tls = &counts.tls;
        let kinds = [
            ("post-quantum", &tls.post_quantum),
            ("classical", &tls.classical),
            ("refused-without-ml-kem", &tls.without_ml_kem),
            ("refused-without-common-signature", &tls.without_signature),
            ("ended-by-client-unknown-ca", &tls.unknown_authority),
            ("failed", &tls.failed),
        ];
        let line = |(kind, count): (&str, &AtomicU64)| {
            (format!("{{result=\"{kind}\"}}"), count.load(Relaxed).to_string())
        };
        let help = "TLS handshakes, by the key exchange or the reason of the refusal.";
        self.metric("tls_handshakes_total", "counter", help, &kinds.map(line));
        let help = "1 if clients without a post-quantum key exchange are let in.";
        let allowed = u8::from(counts.classical_tls_allowed);
        self.metric("classical_tls_allowed", "gauge", help, &one(&allowed));
        let certificates = &counts.certificates;
        let there = Kind::ALL.into_iter().filter(|kind| certificates.is_there(*kind));
        let line = |kind: Kind, number: u64| {
            (format!("{{certificate=\"{}\"}}", kind.as_str()), number.to_string())
        };
        let ends = there.clone().map(|kind| (kind, certificates.end(kind)));
        let ends = ends.filter(|(_, end)| *end > 0).map(|(kind, end)| line(kind, end));
        let ends: Vec<_> = ends.collect();
        let chosen: Vec<_> = there.map(|kind| line(kind, certificates.chosen(kind))).collect();
        if !ends.is_empty() {
            let help = "When a certificate of the service ends, in seconds since 1970, by the \
                        kind of its key.";
            self.metric("tls_certificate_end_timestamp_seconds", "gauge", help, &ends);
        }
        if !chosen.is_empty() {
            let help =
                "How often this certificate was chosen. A handshake with a retry counts twice.";
            self.metric("tls_certificate_chosen_total", "counter", help, &chosen);
        }
    }

    fn refusals(&mut self, counts: &Counts, help: &str) {
        let Ok(refusals) = counts.refusals.0.lock() else { return };
        let line =
            |(word, count): (&String, &u64)| (format!("{{reason=\"{word}\"}}"), count.to_string());
        let lines: Vec<_> = refusals.iter().map(line).collect();
        self.metric("refusals_total", "counter", help, &lines);
    }

    fn connections(&mut self, seats: &Seats) {
        let help = "Connections that one address can have, +Inf if there is no limit.";
        self.metric("connections_per_address", "gauge", help, &one(&number(seats.most)));
        let help = "Connections refused because their address had too many.";
        let refused = seats.refused.load(Relaxed);
        self.metric("connections_refused_total", "counter", help, &one(&refused));
    }

    fn rates(&mut self, rates: &RateNumbers) {
        let by = |by: &str| format!("{{by=\"{by}\"}}");
        let limits = [("address", rates.address), ("issuer", rates.issuer)];
        let limits = limits.map(|(name, limit)| (by(name), number(limit)));
        let help = "What one client can use in a minute, +Inf if there is no limit.";
        self.metric("rate_limit_per_minute", "gauge", help, &limits);
        let own = [("address", rates.networks), ("issuer", rates.issuers)];
        let own = own.map(|(name, count)| (by(name), count.to_string()));
        let help = "Networks and issuers with a limit of their own.";
        self.metric("rate_limit_exceptions", "gauge", help, &own);
        let kinds = [("address", &rates.by_address), ("issuer", &rates.by_issuer)];
        let line = |(name, count): (&str, &AtomicU64)| (by(name), count.load(Relaxed).to_string());
        let help = "Requests refused because of a rate limit, by the limit.";
        self.metric("rate_limited_total", "counter", help, &kinds.map(line));
        let help = "Addresses forgotten too early, because there were too many to limit each.";
        let forgotten = rates.forgotten.load(Relaxed);
        self.metric("rate_forgotten_addresses_total", "counter", help, &one(&forgotten));
    }

    fn cosigners(&mut self, log: &LogNumbers, state: &WitnessState<'_>, now: u64) {
        let of_each = |value: fn(&CosignerNumbers, u64) -> u64| -> Vec<(String, String)> {
            let line = |(name, id, numbers, failures): &(&str, String, &CosignerNumbers, u64)| {
                let name = label(name);
                let labels = format!("{{witness=\"{name}\",key=\"{id}\"}}");
                (labels, value(numbers, *failures).to_string())
            };
            state.keys.iter().map(line).collect()
        };
        let help = "Entries of the last checkpoint that each witness signed.";
        let lines = of_each(|key, _| key.size.load(Relaxed));
        self.metric("cosignature_size", "gauge", help, &lines);
        let help = "Time of its last signature, in seconds since 1970, or 0.";
        let lines = of_each(|key, _| key.time.load(Relaxed));
        self.metric("cosignature_timestamp_seconds", "gauge", help, &lines);
        let help = "Attempts that gave no signature of the witness that can be used.";
        self.metric("cosignature_failures_total", "counter", help, &of_each(|_, count| count));
        let help = "Entries of the newest checkpoint that enough witnesses signed.";
        self.metric("quorum_size", "gauge", help, &one(&log.quorum_size.load(Relaxed)));
        let help = "For how long no new one came although the log has newer entries.";
        let seconds = log.uncovered().map_or(0, |time| time.as_secs());
        self.metric("quorum_missing_seconds", "gauge", help, &one(&seconds));
        if let Some((entries, oldest)) = state.waiting {
            let help = "Entries whose receipt waits for the signatures of witnesses.";
            self.metric("receipts_waiting", "gauge", help, &one(&entries));
            let help = "Seconds since the oldest of them was registered, or 0.";
            let seconds = oldest.map_or(0, |time| now.saturating_sub(time));
            self.metric("receipts_waiting_seconds", "gauge", help, &one(&seconds));
        }
    }

    fn queue(&mut self, queue: usize) {
        self.metric("queue", "gauge", "Requests that use the log or wait for it.", &one(&queue));
    }
}

/// The text of a witness, with the name of each log.
pub(crate) fn witness_text<'a>(
    logs: impl Iterator<Item = (&'a str, &'a WitnessNumbers)>,
    counts: &Counts,
    queue: usize,
) -> String {
    let logs: Vec<_> = logs.map(|(origin, numbers)| (label(origin), numbers)).collect();
    let of_each = |value: fn(&WitnessNumbers) -> u64| -> Vec<(String, String)> {
        let line = |(log, numbers): &(String, &WitnessNumbers)| {
            (format!("{{log=\"{log}\"}}"), value(numbers).to_string())
        };
        logs.iter().map(line).collect()
    };
    let mut out = Text::new();
    let help = "Entries of the last checkpoint that the witness signed.";
    out.metric("witness_size", "gauge", help, &of_each(|log| log.size.load(Relaxed)));
    let help = "Time of its last signature, in seconds since 1970, or 0.";
    let lines = of_each(|log| log.time.load(Relaxed));
    out.metric("witness_last_signature_seconds", "gauge", help, &lines);
    let help = "Checkpoints that the witness signed.";
    out.metric("witness_signed_total", "counter", help, &of_each(|log| log.signed.load(Relaxed)));
    let help = "Requests that showed two versions of a log.";
    out.metric("witness_forks_total", "counter", help, &of_each(|log| log.forks.load(Relaxed)));
    let help = "1 if two versions of the log are kept as evidence.";
    let lines = of_each(|log| log.fork_kept.load(Relaxed).into());
    out.metric("witness_fork_kept", "gauge", help, &lines);
    let help = "Checkpoints kept because their proof was wrong. This proves nothing.";
    out.metric("witness_suspects", "gauge", help, &of_each(|log| log.suspects.load(Relaxed)));
    let lines: Vec<_> = logs
        .iter()
        .flat_map(|(log, numbers)| {
            [("no-answer", &numbers.unanswered), ("old-copy", &numbers.old_copy)].map(
                |(reason, holds)| {
                    let labels = format!("{{log=\"{log}\",reason=\"{reason}\"}}");
                    (labels, u8::from(holds.load(Relaxed)).to_string())
                },
            )
        })
        .collect();
    let help = "1 if nothing is signed for the log, and why.";
    out.metric("witness_not_signing", "gauge", help, &lines);
    out.tls(counts);
    out.refusals(counts, "Requests refused, by the reason.");
    out.connections(&counts.seats);
    out.queue(queue);
    out.0
}

/// The whole text of a log.
pub(crate) fn text(
    log: &LogNumbers,
    counts: &Counts,
    rates: Option<&RateNumbers>,
    now: Now,
    witnesses: Option<&WitnessState<'_>>,
) -> String {
    let mut out = Text::new();
    let entries = log.entries.load(Relaxed);
    out.metric("entries", "gauge", "Entries in the log.", &one(&entries));
    let unchecked = log.unchecked();
    let help = "Older entries that the check beside the service has still to compare.";
    out.metric("unchecked_entries", "gauge", help, &one(&unchecked));
    let complete = log.complete_check.load(Relaxed);
    let help = "Time when every entry had been compared last, in seconds since 1970, or 0.";
    out.metric("last_complete_check_timestamp_seconds", "gauge", help, &one(&complete));
    let classical = log.classical.load(Relaxed);
    let kinds = [("post-quantum", entries.saturating_sub(classical)), ("classical", classical)];
    let line =
        |(kind, count): (&str, u64)| (format!("{{signature=\"{kind}\"}}"), count.to_string());
    let help = "Entries by the signature of the issuer: ML-DSA, or a classical algorithm.";
    out.metric("entries_by_signature", "gauge", help, &kinds.map(line));
    out.tls(counts);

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
    out.metric("commit_seconds", "histogram", help, &lines);

    out.refusals(counts, "Requests refused, by the first word of the detail.");
    out.connections(&counts.seats);
    let help = "Long answers refused because their address had not read others.";
    let refused = counts.long_answers.refused.load(Relaxed);
    out.metric("long_answers_refused_total", "counter", help, &one(&refused));
    if let Some(rates) = rates {
        out.rates(rates);
    }
    let help = "Seconds that the newest entry is ahead of the clock. New entries get its time.";
    out.metric("clock_behind_seconds", "gauge", help, &one(&log.ahead_of(now.time)));
    out.queue(now.queue);
    let free = [("log", now.disks.log), ("anchor", now.disks.anchor)];
    let line = |(disk, free): (&str, Option<u64>)| {
        Some((format!("{{disk=\"{disk}\"}}"), free?.to_string()))
    };
    let free: Vec<_> = free.into_iter().filter_map(line).collect();
    out.metric("disk_free_bytes", "gauge", "Free space for the log and its anchor file.", &free);
    let mut reasons =
        vec![("disk", now.disks.too_low), ("anchor", now.unconfirmed), ("clock", now.wrong_clock)];
    if let Some(state) = witnesses {
        reasons.extend([("witness", state.contradict), ("witnesses-unasked", state.are_asked)]);
    }
    let line = |(reason, holds): (&str, bool)| {
        (format!("{{reason=\"{reason}\"}}"), u8::from(holds).to_string())
    };
    let reasons: Vec<_> = reasons.into_iter().map(line).collect();
    out.metric("read_only", "gauge", "1 if nothing is registered, and why.", &reasons);
    if let Some(state) = witnesses {
        out.cosigners(log, state, now.time);
    }
    let help = "Numbers that are missing here because the log could not be read.";
    out.metric("metrics_read_errors_total", "counter", help, &one(&log.errors.load(Relaxed)));
    out.0
}
