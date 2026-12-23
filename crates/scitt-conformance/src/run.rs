// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The requests of a run, and what the answers show.

mod receipts;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ciborium::Value;
use scitt::statement::HashAlgorithm;

use crate::Failure;
use crate::cbor::{self, hex};
use crate::checks::{self, Check};
use crate::http::{Answer, Site, Target};
use crate::keys::{self, ServiceKey};
use crate::report::Report;
use crate::statement::{Issuer, Statement};

const CBOR: &str = "application/cbor";
const COSE: &str = "application/cose";
const PROBLEM: &str = "application/concise-problem-details+cbor";

/// RFC 9943 section 10.2 has a media type of its own for receipts.
const RECEIPT: &[&str] = &[COSE, "application/scitt-receipt+cose"];

const KEYS: &str = "/.well-known/scitt-keys";

/// How often a request is sent while the service says that it is busy.
const TRIES: u32 = 3;

/// The longest wait before a busy service is asked again.
const LONGEST_WAIT: Duration = Duration::from_secs(15);

/// The most keys of a key set that are looked at. An answer has room for so many
/// that a run would not end.
const MAX_KEYS: usize = 256;

/// The most keys that are asked for one by one.
const MAX_SINGLE_KEYS: usize = 16;

/// Everything that needs a statement that the service accepts.
const NEED_REGISTRATION: &[&Check] = &[
    &checks::REGISTER_LOCATION,
    &checks::REGISTER_MEDIA_TYPE,
    &checks::REGISTER_SAME_LOCATION,
    &checks::RESOLVE_STATUS,
    &checks::RESOLVE_MEDIA_TYPE,
    &checks::RESOLVE_NO_STORE,
    &checks::RECEIPT_TAGGED,
    &checks::RECEIPT_HEADERS,
    &checks::RECEIPT_PROOF,
    &checks::RECEIPT_CLAIMS,
    &checks::RECEIPT_KID,
    &checks::RECEIPT_VERIFIES,
    &checks::REFUSED_SIGNATURE,
    &checks::REFUSED_ALGORITHM,
    &checks::REFUSED_NO_PAYLOAD,
    &checks::REFUSED_HEADERS,
    &checks::REFUSED_4XX,
];

/// Why the run cannot go on.
enum Stop {
    /// The service asked for more time than a run has. Whoever goes on all the
    /// same does what `Retry-After` is there to prevent.
    Busy(String),
    NoAnswer(String),
    /// The key set is at another URL.
    Redirect(String),
}

/// An answer, or why there is none.
type Asked = Result<Result<Answer, String>, Stop>;

/// What a leaf of a tree of RFC 9162 is made from. No document says it, so a
/// receipt can only be tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum EntryRule {
    /// One of the two that follow
    Any,
    /// The SHA-256 of the statement with an empty unprotected header
    Sha256,
    /// That statement itself
    Bytes,
    /// Another rule: the receipts are then not verified
    Other,
}

#[derive(Debug)]
pub(crate) struct Options {
    /// How long to wait for a receipt.
    pub(crate) timeout: Duration,
    pub(crate) entry_rule: EntryRule,
    /// How many requests may be sent to find the rate limit.
    pub(crate) rate_limit_requests: u32,
}

/// What the service did with a statement that it has to refuse.
enum Fate {
    /// The status, and whether it came at once and not after a 202.
    Refused {
        status: u16,
        at_once: bool,
    },
    Registered(String),
    Unclear(String),
}

/// How the waiting for a receipt ended.
enum End {
    Receipt(Answer),
    Refused(Answer),
    Late,
    NoAnswer(String),
}

pub(crate) struct Run {
    site: Site,
    options: Options,
    pub(crate) report: Report,
    keys: Vec<ServiceKey>,
}

impl Run {
    pub(crate) const fn new(site: Site, options: Options, report: Report) -> Self {
        Self { site, options, report, keys: Vec::new() }
    }

    /// Runs every check. `issuer` made `statement`, if it is known.
    ///
    /// A failure means that there is nothing to report on.
    pub(crate) fn all(
        mut self,
        statement: Option<&Statement>,
        issuer: Option<&Issuer>,
    ) -> Result<Report, Failure> {
        self.transport();
        match self.requests(statement, issuer) {
            Ok(()) => {}
            Err(Stop::Busy(why)) => {
                for check in checks::ALL {
                    self.report.skip(check, why.as_str());
                }
                self.report.incomplete.get_or_insert(why);
            }
            Err(Stop::NoAnswer(error)) => return Err(Failure::Service(error)),
            Err(Stop::Redirect(place)) => {
                let message = format!("the URL redirects to {place}: test that one");
                return Err(Failure::File(message));
            }
        }
        (self.report.requests, self.report.posts) = self.site.sent();
        Ok(self.report)
    }

    fn requests(
        &mut self,
        statement: Option<&Statement>,
        issuer: Option<&Issuer>,
    ) -> Result<(), Stop> {
        self.key_set()?;
        self.single_keys()?;
        self.unknown_entries()?;
        self.malformed()?;
        self.registration(statement, issuer)?;
        self.rate_limit();
        Ok(())
    }

    fn transport(&mut self) {
        let base = self.site.base();
        if base.is_https() {
            self.report.pass(&checks::TRANSPORT);
        } else if self.site.is_on_this_machine() {
            self.report.skip(&checks::TRANSPORT, "the service is on this machine, without TLS");
        } else {
            self.report.fail(&checks::TRANSPORT, "the URL is http, for another machine");
        }
    }

    /// Sends a request, again if the service is busy, and looks at what every
    /// answer has to have. The answer is never that the service is busy.
    fn ask(&mut self, what: &str, request: impl Fn(&Site) -> Result<Answer, String>) -> Asked {
        let mut tries = 0;
        loop {
            let answer = match request(&self.site) {
                Ok(answer) => answer,
                Err(error) => return Ok(Err(error)),
            };
            self.look_at(what, &answer);
            if !is_busy(answer.status) {
                return Ok(Ok(answer));
            }
            let wait = retry_after(&answer).unwrap_or_else(|| backoff(tries + 2));
            tries += 1;
            if tries == TRIES || wait > LONGEST_WAIT {
                return Err(too_busy(what, &answer));
            }
            std::thread::sleep(wait);
        }
    }

    fn get(&mut self, target: Target<'_>, accept: &str) -> Asked {
        let (Target::Root(path) | Target::Service(path)) = target;
        self.ask(&format!("GET {path}"), |site| site.get(target, accept))
    }

    fn post(&mut self, what: &str, body: &[u8]) -> Asked {
        self.ask(&format!("POST /entries ({what})"), |site| site.post(body))
    }

    /// The rules for every answer.
    fn look_at(&mut self, what: &str, answer: &Answer) {
        let status = answer.status;
        if answer.is_cut {
            self.report.notes.push(format!(
                "{what}: the answer is longer than 1 MiB, and only its beginning was read"
            ));
        }
        if let Some(value) = answer.headers.get("retry-after") {
            let value = value.to_str().unwrap_or_default();
            let good = is_seconds(value) || httpdate::parse_http_date(value).is_ok();
            let result = if good { Ok(()) } else { Err(format!("{what}: {value:?}")) };
            self.report.judge(&checks::RETRY_AFTER, result);
        }
        if status < 400 {
            return;
        }
        if status == 429 {
            self.report.pass(&checks::RATE_LIMIT);
        }
        let place = format!("{what}: {status}");
        self.media_type(&checks::PROBLEM_MEDIA_TYPE, &place, answer, &[PROBLEM]);
        let problem = match cbor::read(&answer.body) {
            Ok(Value::Map(problem)) => Ok(problem),
            Ok(_) => Err("the body is not a map".to_owned()),
            Err(_) if answer.body.is_empty() => Err("there is no body".to_owned()),
            Err(error) => Err(format!("the body is not CBOR: {error}")),
        };
        let problem = problem.map_err(|error| format!("{place}: {error}"));
        let problem = match problem {
            Ok(problem) => problem,
            Err(why) => return self.report.fail(&checks::PROBLEM_OBJECT, why),
        };
        self.report.pass(&checks::PROBLEM_OBJECT);
        for (check, label) in [(&checks::PROBLEM_TITLE, -1), (&checks::PROBLEM_DETAIL, -2)] {
            let result = match cbor::get(&problem, label).map(text) {
                Some(Some(text)) if !text.is_empty() => Ok(()),
                Some(_) => Err(format!("{place}: the member {label} is not a text with content")),
                None => Err(format!("{place}: there is no member {label}")),
            };
            self.report.judge(check, result);
        }
    }

    fn media_type(
        &mut self,
        check: &'static Check,
        place: &str,
        answer: &Answer,
        expected: &[&str],
    ) {
        let found = answer.media_type();
        let result = if expected.contains(&found.as_str()) {
            Ok(())
        } else {
            Err(format!("{place}: the Content-Type is {found:?} and not {}", expected.join(" or ")))
        };
        self.report.judge(check, result);
    }

    fn key_set(&mut self) -> Result<(), Stop> {
        let answer = self.get(Target::Root(KEYS), CBOR)?.map_err(Stop::NoAnswer)?;
        if let (300..400, Some(place)) = (answer.status, answer.header("location")) {
            return Err(Stop::Redirect(place.to_owned()));
        }
        if answer.status != 200 {
            let why = format!("GET {KEYS} is answered with {}", answer.status);
            for check in [
                &checks::KEYS_MEDIA_TYPE,
                &checks::KEYS_SET,
                &checks::KEYS_USABLE,
                &checks::KEYS_PUBLIC,
                &checks::KEYS_THUMBPRINT,
                &checks::KEYS_DISTINCT,
                &checks::KEY_BASE64URL,
                &checks::KEY_RAW,
                &checks::KEY_MEDIA_TYPE,
                &checks::KEY_SAME,
            ] {
                self.report.skip(check, why.as_str());
            }
            self.report.fail(&checks::KEYS_STATUS, why);
            return Ok(());
        }
        self.report.pass(&checks::KEYS_STATUS);
        self.media_type(&checks::KEYS_MEDIA_TYPE, KEYS, &answer, &[CBOR]);
        let keys = match cbor::read(&answer.body) {
            Ok(Value::Array(keys)) if keys.is_empty() => Err("there is no key in it".to_owned()),
            Ok(Value::Array(keys)) => Ok(keys),
            Ok(_) => Err("it is not an array".to_owned()),
            Err(error) => Err(format!("it is not CBOR: {error}")),
        };
        let mut result = Ok(());
        let keys = keys.unwrap_or_else(|error| {
            result = Err(error);
            Vec::new()
        });
        for (most, how) in [(MAX_KEYS, "looked at"), (MAX_SINGLE_KEYS, "asked for one by one")] {
            if keys.len() > most {
                let count = keys.len();
                let note =
                    format!("the key set has {count} keys: only the first {most} were {how}");
                self.report.notes.push(note);
            }
        }
        for key in keys.into_iter().take(MAX_KEYS) {
            match ServiceKey::read(&key) {
                Ok(key) => self.keys.push(key),
                Err(error) => result = Err(error),
            }
        }
        self.report.judge(&checks::KEYS_SET, result);
        self.key_contents();
        Ok(())
    }

    fn key_contents(&mut self) {
        for key in &self.keys {
            let name = key.name();
            match key.usable() {
                Ok(Some(_)) => self.report.pass(&checks::KEYS_USABLE),
                Ok(None) => {
                    let why = format!("{name} is of a type that this program does not have");
                    self.report.skip(&checks::KEYS_USABLE, why);
                }
                Err(error) => self.report.fail(&checks::KEYS_USABLE, format!("{name}: {error}")),
            }
            let result = if key.is_public() {
                Ok(())
            } else {
                Err(format!("{name} IS SENT WITH ITS PRIVATE PART: whoever asks can sign receipts"))
            };
            self.report.judge(&checks::KEYS_PUBLIC, result);
            match key.has_thumbprint() {
                Some(true) => self.report.pass(&checks::KEYS_THUMBPRINT),
                Some(false) => {
                    let why = format!("{name}: its kid is not its thumbprint with SHA-256");
                    self.report.fail(&checks::KEYS_THUMBPRINT, why);
                }
                None => {
                    let why = format!("the thumbprint of {name} cannot be computed here");
                    self.report.skip(&checks::KEYS_THUMBPRINT, why);
                }
            }
        }
        if self.keys.iter().any(|key| key.kid().is_some()) {
            let clash = keys::clash(&self.keys);
            self.report.judge(&checks::KEYS_DISTINCT, clash.map_or(Ok(()), Err));
        }
    }

    fn single_keys(&mut self) -> Result<(), Stop> {
        let with_kid: Vec<_> =
            self.keys.iter().filter(|key| key.kid().is_some()).cloned().collect();
        for key in with_kid.iter().take(MAX_SINGLE_KEYS) {
            let kid = key.kid().unwrap_or_default();
            self.single_key(&checks::KEY_BASE64URL, key, &keys::encoded(kid))?;
            if let Some(segment) = keys::as_segment(kid) {
                self.single_key(&checks::KEY_RAW, key, segment)?;
            }
        }
        for check in [
            &checks::KEY_BASE64URL,
            &checks::KEY_MEDIA_TYPE,
            &checks::KEY_SAME,
            &checks::KEYS_DISTINCT,
        ] {
            self.report.skip(check, "the key set has no key with a kid");
        }
        self.report.skip(&checks::KEY_RAW, "no key has a kid that a URL can have as it is");

        let unknown = keys::encoded(&unknown("key"));
        let result = match self.get(Target::Root(&format!("{KEYS}/{unknown}")), CBOR)? {
            Ok(Answer { status: 404, .. }) => Ok(()),
            Ok(answer) => Err(format!("the kid {unknown} is answered with {}", answer.status)),
            Err(error) => Err(format!("no answer: {error}")),
        };
        self.report.judge(&checks::KEY_UNKNOWN, result);
        Ok(())
    }

    fn single_key(
        &mut self,
        check: &'static Check,
        key: &ServiceKey,
        segment: &str,
    ) -> Result<(), Stop> {
        let path = format!("{KEYS}/{segment}");
        let answer = match self.get(Target::Root(&path), CBOR)? {
            Ok(answer) if answer.status == 200 => answer,
            other => {
                let why = other.map_or_else(|error| error, |answer| answer.status.to_string());
                self.report.fail(check, format!("GET {path}: {why}"));
                return Ok(());
            }
        };
        self.report.pass(check);
        self.media_type(&checks::KEY_MEDIA_TYPE, &path, &answer, &[CBOR]);
        let found = cbor::read(&answer.body).and_then(|value| ServiceKey::read(&value));
        let result = match found {
            Ok(found) if found.kid().is_some_and(|kid| Some(kid) != key.kid()) => {
                Err("it has another kid".to_owned())
            }
            Ok(found) if found.is_same_as(key) => Ok(()),
            Ok(_) => Err("it is not the key that the key set has under this kid".to_owned()),
            Err(error) => Err(error),
        };
        let result = result.map_err(|error| format!("GET {path}: {error}"));
        self.report.judge(&checks::KEY_SAME, result);
        Ok(())
    }

    fn unknown_entries(&mut self) -> Result<(), Stop> {
        for id in [hex(&unknown("entry")).as_str(), "no-such-entry"] {
            let path = format!("/entries/{id}");
            let result = match self.get(Target::Service(&path), COSE)? {
                Ok(answer) if (400..500).contains(&answer.status) => Ok(()),
                Ok(answer) => Err(format!("GET {path}: {}", answer.status)),
                Err(error) => Err(format!("GET {path}: {error}")),
            };
            self.report.judge(&checks::ENTRY_UNKNOWN, result);
        }
        Ok(())
    }

    fn malformed(&mut self) -> Result<(), Stop> {
        // The first is no CBOR at all, and the second is an empty map.
        for body in [b"\xffthis is not a statement".as_slice(), b"\xa0"] {
            self.refused(&checks::REFUSED_MALFORMED, "not a statement", body)?;
        }
        Ok(())
    }

    /// Sends something that the service must not register.
    fn refused(&mut self, check: &'static Check, what: &str, body: &[u8]) -> Result<(), Stop> {
        match self.fate(what, body)? {
            Fate::Refused { status, at_once } => {
                self.report.pass(check);
                // RFC 10103 section 2 allows a 5xx for what is no statement at all.
                if at_once && check.name != checks::REFUSED_MALFORMED.name {
                    let result = if status < 500 {
                        Ok(())
                    } else {
                        Err(format!("POST /entries ({what}): {status}"))
                    };
                    self.report.judge(&checks::REFUSED_4XX, result);
                }
            }
            Fate::Registered(location) => {
                self.report.fail(check, format!("POST /entries ({what}): it is registered"));
                self.report.wrong_entries.push(location);
            }
            Fate::Unclear(why) => {
                self.report.fail(check, format!("POST /entries ({what}): {why}"));
            }
        }
        Ok(())
    }

    fn fate(&mut self, what: &str, body: &[u8]) -> Result<Fate, Stop> {
        let answer = match self.post(what, body)? {
            Ok(answer) => answer,
            Err(error) => return Ok(Fate::Unclear(format!("no answer: {error}"))),
        };
        let status = answer.status;
        let location = answer.header("location").unwrap_or("without a Location").to_owned();
        Ok(match status {
            400.. => Fate::Refused { status, at_once: true },
            // A service can look at the statement after it has answered. A
            // registration that failed is then a 404 (RFC 10103 section 2.4.3).
            202 | 300..400 => match self.site.target_of(&location) {
                Ok(target) => match self.wait_for_receipt(&target, false).inspect_err(|_| {
                    self.report.notes.push(format!(
                        "POST /entries ({what}): {status} with {location}, and it is not known \
                         whether that was registered"
                    ));
                })? {
                    End::Receipt(_) => Fate::Registered(location),
                    End::Refused(answer) => Fate::Refused { status: answer.status, at_once: false },
                    End::Late => Fate::Unclear(format!("{status}, and nothing more in time")),
                    End::NoAnswer(error) => Fate::Unclear(format!("{status}, then {error}")),
                },
                Err(error) => Fate::Unclear(format!("{status}: {error}")),
            },
            _ => Fate::Registered(location),
        })
    }

    fn registration(
        &mut self,
        statement: Option<&Statement>,
        issuer: Option<&Issuer>,
    ) -> Result<(), Stop> {
        let Some(statement) = statement else {
            let why = "it needs a statement that the service accepts: --statement or --key";
            self.report.skip(&checks::REGISTER_STATUS, why);
            self.skip_registration(why);
            return Ok(());
        };
        let first = match self.post("the statement", &statement.bytes)? {
            Ok(answer) if answer.status < 400 => answer,
            Ok(answer) => {
                let why = format!(
                    "the service refused the statement with {}: {}",
                    answer.status,
                    problem_text(&answer)
                );
                self.incomplete(why);
                return Ok(());
            }
            Err(error) => {
                self.report.fail(&checks::REGISTER_STATUS, format!("no answer: {error}"));
                self.incomplete(format!("no answer to the statement: {error}"));
                return Ok(());
            }
        };
        let status = first.status;
        let result = match status {
            201 | 202 => Ok(()),
            _ => Err(format!("the statement is answered with {status}")),
        };
        self.report.judge(&checks::REGISTER_STATUS, result);
        if status == 201 && !first.body.is_empty() {
            let place = "the answer 201 to POST /entries";
            self.media_type(&checks::REGISTER_MEDIA_TYPE, place, &first, RECEIPT);
            self.receipt(place, &first.body, statement)?;
        }
        self.report.skip(&checks::REGISTER_MEDIA_TYPE, "no receipt came with the first answer");
        let Some(target) = self.location(&first) else {
            return self.after_registration(statement, issuer);
        };
        match self.wait_for_receipt(&target, true)? {
            End::Receipt(answer) => {
                let place = "the answer 200 to GET of the Location";
                self.media_type(&checks::RESOLVE_MEDIA_TYPE, place, &answer, RECEIPT);
                self.receipt(place, &answer.body, statement)?;
                if status == 202 {
                    self.register_again(statement, &target, &answer.body)?;
                }
            }
            End::Refused(answer) => self.incomplete(format!(
                "the service accepted the statement, and then gave no receipt: {} {}",
                answer.status,
                problem_text(&answer)
            )),
            End::Late => self.incomplete(format!(
                "no receipt came in {} seconds; --timeout gives it longer",
                self.options.timeout.as_secs()
            )),
            End::NoAnswer(error) => {
                self.report.fail(&checks::RESOLVE_STATUS, format!("no answer: {error}"));
            }
        }
        self.after_registration(statement, issuer)
    }

    /// The registered statement, changed: only now is it known that the service
    /// refuses a change, and not the statement itself.
    fn after_registration(
        &mut self,
        statement: &Statement,
        issuer: Option<&Issuer>,
    ) -> Result<(), Stop> {
        let why = "the first answer was not 202: only a service that answers with 201 and with \
                   202 can break the rule";
        self.report.skip(&checks::REGISTER_SAME_LOCATION, why);
        self.report.skip(&checks::RESOLVE_NO_STORE, "no answer had the status 204");
        self.refused(
            &checks::REFUSED_SIGNATURE,
            "a changed signature",
            &statement.with_other_signature(),
        )?;
        self.refused(
            &checks::REFUSED_ALGORITHM,
            "an algorithm that does not exist",
            &statement.with_unknown_algorithm(),
        )?;
        if statement.has_payload() {
            self.refused(&checks::REFUSED_NO_PAYLOAD, "no payload", &statement.without_payload())?;
        } else {
            let why = "the statement that was given has no payload itself";
            self.report.skip(&checks::REFUSED_NO_PAYLOAD, why);
        }
        if let Some(issuer) = issuer {
            for (what, body) in statement.without_headers(issuer) {
                self.refused(&checks::REFUSED_HEADERS, what, &body)?;
            }
        } else {
            let why = "it needs new signatures: --key instead of --statement";
            self.report.skip(&checks::REFUSED_HEADERS, why);
        }
        Ok(())
    }

    /// Keeps why nothing is known about a registration.
    fn incomplete(&mut self, why: String) {
        self.report.skip(&checks::REGISTER_STATUS, why.as_str());
        self.skip_registration(&why);
        self.report.incomplete = Some(why);
    }

    fn skip_registration(&mut self, why: &str) {
        for check in NEED_REGISTRATION {
            self.report.skip(check, why);
        }
    }

    /// The path that the Location of an answer to the statement names.
    fn location(&mut self, answer: &Answer) -> Option<String> {
        let location = answer.header("location");
        let entry = location.unwrap_or("without a Location").to_owned();
        if !self.report.entries.contains(&entry) {
            self.report.entries.push(entry);
        }
        let found = location.ok_or("there is no Location".to_owned());
        let found = found.and_then(|location| self.site.target_of(location));
        match found {
            Ok(target) => {
                self.report.pass(&checks::REGISTER_LOCATION);
                Some(target)
            }
            Err(error) => {
                let why = format!("the answer {}: {error}", answer.status);
                self.report.skip(&checks::RESOLVE_STATUS, why.as_str());
                self.report.skip(&checks::RESOLVE_MEDIA_TYPE, why.as_str());
                self.report.fail(&checks::REGISTER_LOCATION, why);
                None
            }
        }
    }

    /// Once more, after a 202: a service that has the receipt now can answer with
    /// 201. No document says that it has to know the statement again: a second
    /// entry has a Location of its own, and breaks nothing.
    fn register_again(
        &mut self,
        statement: &Statement,
        target: &str,
        receipt: &[u8],
    ) -> Result<(), Stop> {
        let check = &checks::REGISTER_SAME_LOCATION;
        let second = match self.post("the statement again", &statement.bytes)? {
            Ok(answer) if matches!(answer.status, 201 | 202) => answer,
            Ok(answer) => {
                let why = format!("the statement sent again is answered with {}", answer.status);
                self.report.skip(check, why);
                return Ok(());
            }
            Err(error) => {
                self.report.skip(check, error);
                return Ok(());
            }
        };
        let Some(found) = self.location(&second) else { return Ok(()) };
        if found == target {
            self.report.pass(check);
        } else if second.status != 201 {
            let why = "both answers were 202: only a service that also answers with 201 can \
                       break the rule";
            self.report.skip(check, why);
        } else if receipts::is_same_entry(receipt, &second.body) {
            let why =
                format!("one entry, by its receipts: 202 with {target}, then 201 with {found}");
            self.report.fail(check, why);
        } else {
            let why = "the statement sent again has another Location, and no receipts that show \
                       that both are one entry";
            self.report.skip(check, why);
        }
        Ok(())
    }

    /// Asks until there is a receipt or the time is over. With `judge` the
    /// statement is a good one, and every other answer breaks a rule.
    fn wait_for_receipt(&mut self, target: &str, judge: bool) -> Result<End, Stop> {
        let start = Instant::now();
        let mut polls = 0;
        loop {
            let answer = match self.site.get(Target::Service(target), COSE) {
                Ok(answer) => answer,
                Err(error) => return Ok(End::NoAnswer(error)),
            };
            let status = answer.status;
            self.look_at(&format!("GET {target}"), &answer);
            if judge && !is_busy(status) {
                let result = match status {
                    200 | 204 => Ok(()),
                    _ => Err(format!("GET {target}: {status}")),
                };
                self.report.judge(&checks::RESOLVE_STATUS, result);
            }
            if status == 204 {
                let cache = answer.header("cache-control").unwrap_or_default().to_ascii_lowercase();
                let kept_out = cache.split(',').any(|part| part.trim() == "no-store");
                let result = if kept_out {
                    Ok(())
                } else {
                    Err(format!("GET {target}: Cache-Control is {cache:?}"))
                };
                self.report.judge(&checks::RESOLVE_NO_STORE, result);
            }
            match status {
                200 => return Ok(End::Receipt(answer)),
                400.. if !is_busy(status) => return Ok(End::Refused(answer)),
                _ => {}
            }
            let wait = retry_after(&answer).unwrap_or_else(|| backoff(polls));
            polls += 1;
            if start.elapsed().saturating_add(wait) >= self.options.timeout {
                if is_busy(status) {
                    return Err(too_busy(&format!("GET {target}"), &answer));
                }
                return Ok(End::Late);
            }
            std::thread::sleep(wait);
        }
    }

    fn rate_limit(&mut self) {
        let most = self.options.rate_limit_requests;
        let check = &checks::RATE_LIMIT;
        if most == 0 {
            let why = "no answer was 429, and this run does not look for the limit: \
                       --rate-limit-requests";
            return self.report.skip(check, why);
        }
        let path = format!("/entries/{}", hex(&unknown("rate")));
        let mut usual = None;
        for number in 1..=most {
            let answer = match self.site.get(Target::Service(&path), COSE) {
                Ok(answer) => answer,
                // That can be a defence, too, which section 4.3 leaves to the service.
                Err(error) => {
                    let why = format!("request {number} got no answer, and none was 429: {error}");
                    return self.report.skip(check, why);
                }
            };
            let status = answer.status;
            self.look_at(&format!("GET {path}"), &answer);
            if status == 429 {
                return;
            }
            if *usual.get_or_insert(status) != status {
                let why = format!("request {number} of the same kind is answered with {status}");
                return self.report.fail(check, why);
            }
        }
        self.report.skip(check, format!("{most} requests one after the other met no limit"));
    }
}

const fn is_busy(status: u16) -> bool {
    matches!(status, 429 | 503)
}

fn too_busy(what: &str, answer: &Answer) -> Stop {
    let status = answer.status;
    let wait = answer.header("retry-after").map_or_else(String::new, |value| {
        let unit = if is_seconds(value) { " seconds" } else { "" };
        format!(", and Retry-After is {value}{unit}")
    });
    Stop::Busy(format!("the service is too busy: {what} is answered with {status}{wait}"))
}

fn is_seconds(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn retry_after(answer: &Answer) -> Option<Duration> {
    let value = answer.header("retry-after")?;
    if is_seconds(value) {
        // A number that is too long is a wait that is too long.
        return Some(value.parse().map_or(Duration::MAX, Duration::from_secs));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default())
}

fn nanoseconds() -> u32 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos()
}

/// RFC 10103 section 5.1 asks a client without a `Retry-After` for longer and
/// longer waits, with some chance in them.
fn backoff(number: u32) -> Duration {
    let full = Duration::from_millis(100 << number.min(6));
    full / 2 + full.mul_f64(f64::from(nanoseconds() % 1000) / 2000.0)
}

/// 32 bytes that no key and no entry has.
fn unknown(purpose: &str) -> Vec<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    HashAlgorithm::Sha256.digest(format!("{purpose} {now} {}", std::process::id()).as_bytes())
}

/// A text of RFC 9290: as it is, or in tag 38 with its language and perhaps its
/// direction.
fn text(value: &Value) -> Option<&str> {
    match value {
        Value::Text(text) => Some(text),
        Value::Tag(38, value) => match value.as_array()?.as_slice() {
            [Value::Text(_), Value::Text(text)] | [Value::Text(_), Value::Text(text), _] => {
                Some(text)
            }
            _ => None,
        },
        _ => None,
    }
}

/// What a problem says, for people.
fn problem_text(answer: &Answer) -> String {
    let Ok(Value::Map(problem)) = cbor::read(&answer.body) else {
        return "without a problem object".to_owned();
    };
    let parts = [-1, -2].map(|label| cbor::get(&problem, label).and_then(text));
    let parts: Vec<_> = parts.into_iter().flatten().collect();
    parts.join(": ").chars().take(300).collect()
}
