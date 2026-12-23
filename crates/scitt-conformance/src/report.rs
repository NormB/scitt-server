// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What a run found, as text and as JSON.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::checks::{ALL, Check, Level, NOT_TESTABLE};

/// What was seen for one check.
#[derive(Debug, Default)]
struct Seen {
    passed: u32,
    failed: Vec<String>,
    /// Why it was not tested, if it was not.
    reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    Fail,
    /// It fails, and `--allow` names it.
    Allowed,
    NotTested,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Allowed => "allowed",
            Self::NotTested => "not-tested",
        }
    }
}

/// A receipt that came.
#[derive(Debug)]
pub(crate) struct ReceiptFacts {
    pub(crate) from: String,
    pub(crate) issuer: Option<String>,
    pub(crate) subject: Option<String>,
    pub(crate) registered_at: Option<i64>,
    pub(crate) algorithm: Option<i64>,
    pub(crate) tree: Option<i64>,
    /// The rule for the entry under which it verified.
    pub(crate) entry_rule: Option<&'static str>,
}

#[derive(Debug, Default)]
pub(crate) struct Report {
    seen: BTreeMap<&'static str, Seen>,
    allowed: Vec<String>,
    pub(crate) receipts: Vec<ReceiptFacts>,
    /// Where the service says that the statement is registered. More than one if
    /// it registered the statement twice.
    pub(crate) entries: Vec<String>,
    /// What it registered though it had to refuse it.
    pub(crate) wrong_entries: Vec<String>,
    /// How many requests were sent, and how many of them were a `POST`.
    pub(crate) requests: u32,
    pub(crate) posts: u32,
    /// What else to know about the run, for example what it left out.
    pub(crate) notes: Vec<String>,
    /// Why a part was not tested: the statement that was given has no receipt, or
    /// the service was too busy.
    pub(crate) incomplete: Option<String>,
}

impl Report {
    pub(crate) fn new(allowed: Vec<String>) -> Self {
        Self { allowed, ..Self::default() }
    }

    pub(crate) fn pass(&mut self, check: &'static Check) {
        self.seen.entry(check.name).or_default().passed += 1;
    }

    pub(crate) fn fail(&mut self, check: &'static Check, why: impl Into<String>) {
        let failed = &mut self.seen.entry(check.name).or_default().failed;
        let why = why.into();
        if !failed.contains(&why) {
            failed.push(why);
        }
    }

    /// Passes if `result` is good, else fails with its reason.
    pub(crate) fn judge(&mut self, check: &'static Check, result: Result<(), String>) -> bool {
        match result {
            Ok(()) => self.pass(check),
            Err(why) => {
                self.fail(check, why);
                return false;
            }
        }
        true
    }

    /// Says why `check` was not tested. It is of no use if the check was tested at
    /// another place of the run. The first reason counts.
    pub(crate) fn skip(&mut self, check: &'static Check, why: impl Into<String>) {
        self.seen.entry(check.name).or_default().reason.get_or_insert_with(|| why.into());
    }

    fn outcome(&self, check: &Check) -> Outcome {
        match self.seen.get(check.name) {
            Some(seen) if !seen.failed.is_empty() => {
                if self.allowed.iter().any(|name| name == check.name) {
                    Outcome::Allowed
                } else {
                    Outcome::Fail
                }
            }
            Some(seen) if seen.passed > 0 => Outcome::Pass,
            _ => Outcome::NotTested,
        }
    }

    fn details(&self, check: &Check) -> Vec<&str> {
        let seen = self.seen.get(check.name);
        match self.outcome(check) {
            Outcome::Pass => Vec::new(),
            Outcome::Fail | Outcome::Allowed => {
                seen.into_iter().flat_map(|seen| &seen.failed).map(String::as_str).collect()
            }
            Outcome::NotTested => {
                let reason = seen.and_then(|seen| seen.reason.as_deref());
                vec![reason.unwrap_or("nothing in this run showed it")]
            }
        }
    }

    fn count(&self, outcome: Outcome) -> usize {
        ALL.iter().filter(|check| self.outcome(check) == outcome).count()
    }

    /// Whether a requirement is broken; with `strict` also one with SHOULD.
    pub(crate) fn has_failed(&self, strict: bool) -> bool {
        ALL.iter().any(|check| {
            self.outcome(check) == Outcome::Fail && (strict || check.level != Level::Should)
        })
    }

    /// Names given to `--allow` whose check passed.
    fn needless(&self) -> Vec<&'static str> {
        let passed = ALL.iter().filter(|check| self.outcome(check) == Outcome::Pass);
        passed
            .map(|check| check.name)
            .filter(|name| self.allowed.iter().any(|a| a == name))
            .collect()
    }

    pub(crate) fn text(&self) -> String {
        let mut out = String::new();
        for check in ALL {
            let outcome = self.outcome(check).as_str().to_ascii_uppercase();
            let place = format!("{} {}", check.document, check.section);
            // Writing to a string does not fail, here and below.
            let _ = writeln!(
                out,
                "{outcome:<11} {:<23} {:<7} {place}",
                check.name,
                check.level.as_str()
            );
            for detail in self.details(check) {
                let _ = writeln!(out, "{:12}{}", "", printable(detail));
            }
        }
        for name in self.needless() {
            let _ = writeln!(out, "\n--allow {name} is not needed: the check passes.");
        }
        let _ = writeln!(
            out,
            "\n{} passed, {} failed, {} allowed, {} not tested. {} more requirements of RFC 10103 \
             cannot be tested from outside: --list names them.",
            self.count(Outcome::Pass),
            self.count(Outcome::Fail),
            self.count(Outcome::Allowed),
            self.count(Outcome::NotTested),
            NOT_TESTABLE.len(),
        );
        let _ = writeln!(
            out,
            "{} requests, {} of them to POST /entries. Entries made, by the answers: {}.",
            self.requests,
            self.posts,
            self.entries.len() + self.wrong_entries.len()
        );
        for (kind, places) in [("entry", &self.entries), ("WRONG ENTRY", &self.wrong_entries)] {
            for place in places {
                let _ = writeln!(out, "  {kind}: {}", printable(place));
            }
        }
        for note in &self.notes {
            let _ = writeln!(out, "Note: {}", printable(note));
        }
        if let Some(why) = &self.incomplete {
            let _ = writeln!(out, "INCOMPLETE: {}", printable(why));
        }
        out
    }

    /// The report as JSON in ASCII.
    pub(crate) fn json(&self, url: &str, status: u8) -> String {
        let checks: Vec<_> = ALL
            .iter()
            .map(|check| {
                json!({
                    "name": check.name,
                    "document": check.document,
                    "section": check.section,
                    "level": check.level.as_str(),
                    "requirement": check.requirement,
                    "result": self.outcome(check).as_str(),
                    "details": self.details(check),
                })
            })
            .collect();
        let receipts: Vec<_> = self
            .receipts
            .iter()
            .map(|receipt| {
                json!({
                    "from": receipt.from,
                    "iss": receipt.issuer,
                    "sub": receipt.subject,
                    "iat": receipt.registered_at,
                    "alg": receipt.algorithm,
                    "vds": receipt.tree,
                    "entry_rule": receipt.entry_rule,
                })
            })
            .collect();
        let report = json!({
            "program": "scitt-conformance",
            "url": url,
            "status": status,
            "incomplete": self.incomplete,
            "notes": self.notes,
            "counts": {
                "pass": self.count(Outcome::Pass),
                "fail": self.count(Outcome::Fail),
                "allowed": self.count(Outcome::Allowed),
                "not-tested": self.count(Outcome::NotTested),
            },
            "allowed_but_passed": self.needless(),
            "requests": self.requests,
            "posts": self.posts,
            "entries": self.entries,
            "wrong_entries": self.wrong_entries,
            "receipts": receipts,
            "checks": checks,
            "not_testable": not_testable(),
        });
        ascii(&format!("{report:#}\n"))
    }
}

fn not_testable() -> Vec<Value> {
    let entry = |(section, level, why): &(&str, Level, &str)| json!({ "document": "RFC 10103", "section": section, "level": level.as_str(), "why": why });
    NOT_TESTABLE.iter().map(entry).collect()
}

/// The text of `--list`.
pub(crate) fn list() -> String {
    let mut out = String::new();
    for check in ALL {
        let level = check.level.as_str();
        let _ = writeln!(out, "{} ({level}, {} {})", check.name, check.document, check.section);
        let _ = writeln!(out, "    {}.", check.requirement);
    }
    let _ = writeln!(out, "\nNo program can test these from outside:");
    for (section, level, why) in NOT_TESTABLE {
        let _ = writeln!(out, "RFC 10103 {section} ({})\n    {why}.", level.as_str());
    }
    out
}

/// JSON with everything but printable ASCII as `\uXXXX`, which means the same.
fn ascii(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for character in json.chars() {
        if matches!(character, ' '..='~' | '\n') {
            out.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

/// `text` without the characters that control a terminal: it can come from the
/// service.
pub(crate) fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, ' '..='~') {
            out.push(character);
        } else {
            out.extend(character.escape_unicode());
        }
    }
    out
}
