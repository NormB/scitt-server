// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the operator reads of refused statements (SRV-317). Anybody can send one,
//! so only issuers of the policy are named, and nobody can fill the journal.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::Refusal;

const MINUTE: Duration = Duration::from_secs(60);

/// The most lines in a minute, whatever comes. The rest waits, and is counted.
const MAX_LINES: usize = 30;

/// The refusals that are not told yet, by issuer and first word. There are never
/// more than the policy has issuers, times the few words.
#[derive(Debug, Default)]
pub(crate) struct Refused(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    counts: HashMap<(String, String), Count>,
    /// Since when lines are counted, and how many there were.
    minute: Option<Instant>,
    lines: usize,
}

#[derive(Debug, Default)]
struct Count {
    waiting: u64,
    detail: String,
    told: Option<Instant>,
}

impl Refused {
    /// Counts a refusal of a statement in the name of `issuer`, whom the policy has.
    pub(crate) fn add(&self, issuer: &str, refusal: &Refusal) {
        let Ok(mut state) = self.0.lock() else { return };
        let key = (issuer.to_owned(), refusal.word().to_owned());
        let count = state.counts.entry(key).or_default();
        count.waiting += 1;
        refusal.detail().clone_into(&mut count.detail);
    }

    /// The lines that can be written at `now`: at most one a minute for each issuer
    /// and word.
    pub(crate) fn take(&self, now: Instant) -> Vec<String> {
        let Ok(mut state) = self.0.lock() else { return Vec::new() };
        let is_over = |since: Instant| now.duration_since(since) >= MINUTE;
        let State { counts, minute, lines } = &mut *state;
        if minute.is_none_or(is_over) {
            (*minute, *lines) = (Some(now), 0);
        }
        // What was told a minute ago and did not come again is forgotten.
        counts.retain(|_, count| count.waiting > 0 || !count.told.is_some_and(is_over));
        // The rest that was told a minute ago, or never, came again.
        let due = counts.iter_mut().filter(|(_, count)| count.told.is_none_or(is_over));
        let told: Vec<String> = due
            .take(MAX_LINES - *lines)
            .map(|((issuer, _), count)| {
                let number = std::mem::take(&mut count.waiting);
                count.told = Some(now);
                let statements = if number == 1 { "statement" } else { "statements" };
                format!(
                    "REFUSED: {number} {statements} in the name of {issuer:?}. The reason: {}",
                    count.detail
                )
            })
            .collect();
        *lines += told.len();
        told
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_issuer_and_reason_has_a_line_a_minute_with_a_count() {
        let refused = Refused::default();
        let start = Instant::now();
        let at = |seconds| refused.take(start + Duration::from_secs(seconds));
        let (key, chain) = (Refusal::rejected("key: a"), Refusal::rejected("chain: b"));
        let none: [String; 0] = [];
        assert_eq!(at(0), none);
        refused.add("urn:a", &key);
        let told = "REFUSED: 1 statement in the name of \"urn:a\". The reason: key: a";
        assert_eq!(at(1), [told]);
        refused.add("urn:a", &key);
        refused.add("urn:a", &key);
        assert_eq!(at(60), none, "too soon");
        refused.add("urn:a", &chain);
        refused.add("urn:b", &key);
        assert_eq!(at(60).len(), 2, "another reason, and another issuer");
        let told = "REFUSED: 2 statements in the name of \"urn:a\". The reason: key: a";
        assert_eq!(at(61), [told]);
        assert_eq!(at(500), none, "it is told once");
        assert!(refused.0.lock().expect("a state").counts.is_empty(), "and forgotten");
    }

    #[test]
    fn nobody_can_fill_the_journal() {
        let refused = Refused::default();
        let start = Instant::now();
        for number in 0..70 {
            refused.add(&format!("urn:{number}"), &Refusal::rejected("key: a"));
        }
        let at = |seconds| refused.take(start + Duration::from_secs(seconds)).len();
        assert_eq!([0, 1, 59, 60, 61, 120, 180].map(at), [30, 0, 0, 30, 0, 10, 0]);
    }
}
