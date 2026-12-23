// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The client against docs/vectors/client.json, and the rules of
//! docs/spec.md, section 7, that no vector covers.

mod common;

use std::time::Duration;

use common::{bytes, cases, text, vectors};
use proptest::prelude::*;
use scitt::Category;
use scitt::client::{
    Action, Event, FetchedKeys, Method, Now, Options, Outcome, Problem, ProtocolError,
    Registration, Request, Response, ServiceUrl, StatementError, Unavailable,
};
use scitt::key::Algorithm;
use scitt::statement::{Draft, ProfileError};
use serde_json::{Value, json};

const UNIX_TIME: Duration = Duration::from_secs(1_798_000_000);

/// The vector statement `ed25519-kid`.
fn statement() -> Vec<u8> {
    bytes(&cases(&vectors("statement.json"), "accept")[0], "statement")
}

fn service() -> ServiceUrl {
    ServiceUrl::new("https://log.example").expect("a URL")
}

fn at(millis: u64) -> Now {
    let elapsed = Duration::from_millis(millis);
    Now { elapsed, unix_time: UNIX_TIME + elapsed, random: 255 }
}

fn start(options: Options) -> Registration {
    let mut registration = Registration::new(&service(), statement(), options).expect("a start");
    assert!(matches!(registration.handle(Event::Start, at(0)), Action::Send(_)), "a request");
    registration
}

/// An action in the words of the vectors.
fn in_words(action: &Action<'_>, sent: &[u8]) -> Value {
    match action {
        Action::Send(request) => {
            let mut expected = vec![("Accept", "application/cose")];
            if request.method == Method::Post {
                expected.insert(0, ("Content-Type", "application/cose"));
                assert_eq!(request.body, sent, "the statement is sent as it is");
            } else {
                assert!(request.body.is_empty(), "a GET has no body");
            }
            assert_eq!(request.headers, expected, "the headers");
            assert_eq!(request.max_answer_len, 65_537, "one byte more than a receipt can have");
            json!({ "send": request.method.as_str(), "url": request.url })
        }
        Action::Wait(time) => json!({ "wait": time.as_millis() }),
        Action::End(outcome) => {
            let mut words = outcome_in_words(outcome);
            let members = words.as_object_mut().expect("an object");
            members.retain(|_, value| !value.is_null());
            words
        }
    }
}

fn outcome_in_words(outcome: &Outcome) -> Value {
    match outcome {
        Outcome::Registered { receipt, location } => {
            let receipt = hex::encode(receipt.as_bytes());
            json!({ "end": "registered", "receipt": receipt, "location": location })
        }
        Outcome::Pending { location, .. } => json!({ "end": "pending", "location": location }),
        Outcome::Refused { problem } => json!({ "end": "refused", "status": problem.status }),
        Outcome::Failed { location, problem } => {
            json!({ "end": "failed", "status": problem.status, "location": location })
        }
        Outcome::NotRegistered { .. } => json!({ "end": "not-registered" }),
        Outcome::Unknown { .. } => json!({ "end": "unknown" }),
        Outcome::NotAvailable { location, reason: Unavailable::Problem(problem) } => {
            json!({ "end": "not-available", "status": problem.status, "location": location })
        }
        Outcome::NotAvailable {
            location,
            reason: Unavailable::OtherAlgorithm { receipt, algorithm },
        } => {
            let receipt = hex::encode(receipt.as_bytes());
            json!({
                "end": "not-available", "receipt": receipt, "alg": algorithm, "location": location
            })
        }
        Outcome::Protocol { reason, location } => {
            json!({ "end": "protocol", "reason": reason.as_str(), "location": location })
        }
        _ => panic!("an unknown outcome"),
    }
}

#[test]
fn every_run_of_the_vectors_is_the_same() {
    runs_are_the_same("client.json");
}

#[test]
fn every_run_that_asks_for_an_algorithm_is_the_same() {
    runs_are_the_same("client-algorithm.json");
}

fn runs_are_the_same(file: &str) {
    let file = vectors(file);
    let unix_time = Duration::from_secs(file["start_unix_time"].as_u64().expect("a time"));
    let sent = statement();
    for case in cases(&file, "cases") {
        let name = text(case, "name");
        let option = |option: &str| {
            let given = &case["options"][option];
            if given.is_null() { &file["defaults"][option] } else { given }.clone()
        };
        let mut options = Options::default();
        options.repeatable = option("repeatable").as_bool().unwrap_or_default();
        options.draft_09 = option("draft_09").as_bool().unwrap_or_default();
        let deadline = option("deadline").as_u64().expect("a number");
        assert_eq!(options.deadline.as_millis(), u128::from(deadline), "the default deadline");
        let random = option("jitter").as_u64().and_then(|byte| u8::try_from(byte).ok());
        let service = ServiceUrl::new(option("base").as_str().expect("a text")).expect(name);
        let algorithm = option("alg").as_i64().and_then(Algorithm::from_number);
        let mut registration = match (option("resume").as_str(), algorithm) {
            (Some(location), Some(algorithm)) => {
                Registration::resume_with_algorithm(&service, location, algorithm, options)
                    .expect(name)
            }
            (Some(location), None) => {
                Registration::resume(&service, location, options).expect(name)
            }
            _ => Registration::new(&service, sent.clone(), options).expect(name),
        };
        for step in cases(case, "steps") {
            let elapsed = Duration::from_millis(step["at"].as_u64().expect("a time"));
            let now =
                Now { elapsed, unix_time: unix_time + elapsed, random: random.expect("a byte") };
            let body;
            let event = match text(step, "event") {
                "start" => Event::Start,
                "timer" => Event::Timer,
                "io-error" => Event::Error,
                _ => {
                    body = bytes(step, "body");
                    let status = step["status"].as_u64().and_then(|n| u16::try_from(n).ok());
                    let header = |name: &str| step["headers"][name].as_str();
                    let response = Response::new(status.expect("a status"), &body)
                        .location(header("location"))
                        .retry_after(header("retry-after"))
                        .content_type(header("content-type"));
                    Event::Response(response)
                }
            };
            let action = in_words(&registration.handle(event, now), &sent);
            assert_eq!(action, step["action"], "{name} at {elapsed:?}");
        }
    }
}

#[test]
fn a_statement_is_checked_before_it_is_sent() {
    let refused = |statement: Vec<u8>, options| {
        Registration::new(&service(), statement, options).map(|_| ()).err()
    };
    assert_eq!(refused(statement(), Options::default()), None, "a hash envelope");
    let error = refused(b"no statement".to_vec(), Options::default());
    assert!(matches!(error, Some(StatementError::Invalid(_))), "no statement");
    let content = Draft::with_content("i", "s", "text/plain", b"text".to_vec()).expect("names");
    let content = content.key_id(b"1").prepare(Algorithm::Ed25519).expect("a statement");
    let content = content.finish(&[0; 64]).expect("a signature");
    let profile = Some(StatementError::Profile(ProfileError::ContentPayload));
    assert_eq!(refused(content.clone(), Options::default()), profile, "content");
    let shown = profile.map(|error| error.to_string());
    assert_eq!(shown.as_deref(), Some("the statement breaks the rule content-payload"), "shown");
    let mut options = Options::default();
    options.profile = None;
    assert_eq!(refused(content, options), None, "content that the caller allows");
}

#[test]
fn the_url_of_a_service_has_one_form() {
    let refused = |url: &str| ServiceUrl::new(url).err().map(|error| error.category());
    for (url, shown) in [
        ("https://log.example", "https://log.example"),
        ("https://log.example/", "https://log.example"),
        ("https://log.example:8443/a/b/", "https://log.example:8443/a/b"),
        ("https://[2001:db8::1]:1/", "https://[2001:db8::1]:1"),
    ] {
        assert_eq!(ServiceUrl::new(url).expect(url).to_string(), shown, "{url}");
    }
    for url in [
        "http://log.example",
        "ftp://log.example",
        "log.example",
        "https://u:p@log.example",
        "https://log.example?a",
        "https://log.example/a?b",
        "https://log.example/#a",
        "https://",
    ] {
        assert_eq!(refused(url), Some(Category::Url), "{url}");
    }
    let http = ServiceUrl::allowing_http("http://127.0.0.1:8080").expect("http is allowed");
    assert_eq!(http.to_string(), "http://127.0.0.1:8080", "http");
}

#[test]
fn a_location_is_kept_only_if_it_is_on_the_host() {
    let resume = |location: &str| {
        let registration = Registration::resume(&service(), location, Options::default());
        let mut registration = registration.map_err(|error| error.category())?;
        match registration.handle(Event::Start, at(0)) {
            Action::Send(Request { url, method: Method::Get, .. }) => Ok(url),
            other => panic!("{other:?}"),
        }
    };
    for (location, url) in [
        ("https://log.example/entries/1", "https://log.example/entries/1"),
        ("/entries/1?a=b#c", "https://log.example/entries/1?a=b"),
        ("//LOG.example/1", "https://LOG.example/1"),
        ("entries/1", "https://log.example/entries/1"),
        ("../1", "https://log.example/1"),
        ("/entries/a%2Fb", "https://log.example/entries/a%2Fb"),
    ] {
        assert_eq!(resume(location).as_deref(), Ok(url), "{location}");
    }
    for location in [
        "https://log.example:444/entries/1",
        "https://log.example.other.example/entries/1",
        "//other.example/entries/1",
        "https://log.example@other.example/1",
        "https:\\\\other.example/1",
        "/\\other.example/1",
        "/entries/1\r\nX: y",
    ] {
        assert_eq!(resume(location), Err(Category::Url), "{location:?}");
    }
}

#[test]
fn the_algorithm_asked_for_is_the_last_part_of_the_query() {
    let url = |location: &str| {
        let options = Options::default();
        let run =
            Registration::resume_with_algorithm(&service(), location, Algorithm::MlDsa65, options);
        match run.expect(location).handle(Event::Start, at(0)) {
            Action::Send(request) => request.url,
            other => panic!("{other:?}"),
        }
    };
    for (location, target) in [
        ("/1?", "/1?alg=-49"),
        ("/1?alg=-7", "/1?alg=-49"),
        ("/1?alg", "/1?alg=-49"),
        ("/1?alg=-7&alg=-8&a", "/1?a&alg=-49"),
        ("/1?algo=1&b=alg&&c=%26alg#alg", "/1?algo=1&b=alg&&c=%26alg&alg=-49"),
    ] {
        assert_eq!(url(location), format!("https://log.example{target}"), "{location}");
    }
    let refused = |location: &str, algorithm| {
        let options = Options::default();
        Registration::resume_with_algorithm(&service(), location, algorithm, options)
            .err()
            .map(|error| error.category())
    };
    assert_eq!(refused("//other.example/1", Algorithm::Es256), Some(Category::Url), "the host");
    for rsa in [Algorithm::Ps256, Algorithm::Ps384, Algorithm::Ps512, Algorithm::Rs256] {
        assert_eq!(refused("/1", rsa), Some(Category::Unsupported), "{rsa:?} signs no receipt");
    }
}

/// Without an answer a run ends as every other does, with the location that it
/// started from.
#[test]
fn a_run_with_an_algorithm_that_gives_up_is_pending() {
    let mut options = Options::default();
    options.max_polls = 1;
    let mut run =
        Registration::resume_with_algorithm(&service(), "/entries/1", Algorithm::Es256, options)
            .expect("a location");
    let _ = run.handle(Event::Start, at(0));
    let end = run.handle(Event::Response(Response::new(503, b"")), at(10));
    let Action::End(Outcome::Pending { location, last_problem }) = end else { panic!("{end:?}") };
    assert_eq!(location, "https://log.example/entries/1", "the location");
    assert_eq!(last_problem.map(|problem| problem.status), Some(503), "the problem");
}

#[test]
fn a_retry_after_that_is_too_large_ends_the_run() {
    let wait = |value: &str| {
        let mut registration = start(Options::default());
        let busy = Response::new(429, b"").retry_after(Some(value));
        match registration.handle(Event::Response(busy), at(10)) {
            Action::Wait(time) => Some(time.as_millis()),
            Action::End(Outcome::NotRegistered { .. }) => None,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(wait("59"), Some(59_000), "before the deadline");
    assert_eq!(wait(" 1 "), Some(1000), "with spaces");
    assert_eq!(wait("60"), None, "past it");
    assert_eq!(wait("18446744073709551615"), None, "the largest number");
    assert_eq!(wait("99999999999999999999999"), None, "a number too large for the type");
    assert_eq!(wait("Sun, 06 Nov 1994 08:49:37 GMT"), Some(0), "a date in the past");
    for other in ["", "-1", "1.5", "+1", "\u{661}"] {
        assert_eq!(wait(other), Some(250), "{other:?} is ignored");
    }
}

#[test]
fn waits_grow_to_30_seconds() {
    let mut options = Options::default();
    options.deadline = Duration::MAX;
    options.max_polls = 200;
    let mut registration = start(options);
    let accepted = Response::new(202, b"").location(Some("/1"));
    let mut waits = Vec::new();
    let mut event = Event::Response(accepted);
    for _ in 0..200 {
        let Action::Wait(time) = registration.handle(event, at(0)) else { panic!("a wait") };
        waits.push(time.as_millis());
        let Action::Send(_) = registration.handle(Event::Timer, at(0)) else { panic!("a poll") };
        event = Event::Response(Response::new(204, b""));
    }
    assert_eq!(waits[..8], [250, 500, 1000, 2000, 4000, 8000, 16_000, 30_000], "doubled");
    assert!(waits[8..].iter().all(|wait| *wait == 30_000), "and no longer");
}

#[test]
fn a_run_tells_the_time_left_and_the_last_problem() {
    let mut registration = start(Options::default());
    let busy = Response::new(503, b"later");
    let action = registration.handle(Event::Response(busy), at(1000));
    assert!(matches!(action, Action::Wait(_)), "it waits");
    let Action::Send(request) = registration.handle(Event::Timer, at(1250)) else {
        panic!("a second attempt")
    };
    assert_eq!(request.time_left, Some(Duration::from_millis(58_750)), "the time left");
    let Action::End(Outcome::NotRegistered { last_problem }) =
        registration.handle(Event::Response(Response::new(503, b"later")), at(59_900))
    else {
        panic!("the end")
    };
    let problem = last_problem.expect("the service said why");
    assert_eq!((problem.status, problem.detail.as_deref()), (503, Some("later")), "why");
}

/// Draft 09 answers a poll with 302. Without the option it has no meaning.
#[test]
fn a_redirect_of_a_poll_needs_the_option() {
    let poll = |draft_09: bool| {
        let mut options = Options::default();
        options.draft_09 = draft_09;
        let registration = Registration::resume(&service(), "/entries/1", options);
        let mut registration = registration.expect("a location");
        let _ = registration.handle(Event::Start, at(0));
        let answer = Response::new(302, b"").location(Some("/entries/1"));
        match registration.handle(Event::Response(answer), at(10)) {
            Action::Wait(_) => None,
            Action::End(Outcome::Protocol { reason, .. }) => Some(reason),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(poll(true), None, "still running");
    assert_eq!(poll(false), Some(ProtocolError::Status), "no meaning");
}

/// A caller that slept too long does not send any more: the time left would be
/// zero, which some HTTP libraries read as no limit.
#[test]
fn nothing_is_sent_after_the_deadline() {
    let late = |at_timer: u64| {
        let mut registration = start(Options::default());
        let busy = Event::Response(Response::new(429, b""));
        let _ = registration.handle(busy, at(10));
        match registration.handle(Event::Timer, at(at_timer)) {
            Action::Send(request) => request.time_left,
            Action::End(Outcome::NotRegistered { .. }) => None,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(late(59_999), Some(Duration::from_millis(1)), "just before it");
    assert_eq!(late(60_000), None, "at the deadline");
    assert_eq!(late(100_000), None, "after it");
    let mut options = Options::default();
    options.deadline = Duration::ZERO;
    let mut registration =
        Registration::resume(&service(), "/entries/1", options).expect("a location");
    let end = registration.handle(Event::Start, at(0));
    assert!(matches!(end, Action::End(Outcome::Pending { .. })), "no time at all: {end:?}");
}

#[test]
fn an_event_that_cannot_happen_changes_nothing() {
    let mut registration =
        Registration::new(&service(), statement(), Options::default()).expect("a start");
    let early = registration.handle(Event::Error, at(0));
    assert_eq!(early, Action::Wait(Duration::ZERO), "nothing has started");
    assert!(matches!(registration.handle(Event::Start, at(0)), Action::Send(_)), "the start");
    let again = registration.handle(Event::Timer, at(1));
    assert!(matches!(again, Action::Send(_)), "the request is still open");
    let created = || Event::Response(Response::new(201, b"r"));
    let busy = Event::Response(Response::new(429, b""));
    assert_eq!(registration.handle(busy, at(2)), Action::Wait(Duration::from_millis(250)), "wait");
    let early = registration.handle(created(), at(3));
    assert_eq!(early, Action::Wait(Duration::from_millis(250)), "no request is open");
    let _ = registration.handle(Event::Timer, at(300));
    let end = registration.handle(created(), at(301));
    assert!(matches!(&end, Action::End(Outcome::Registered { .. })), "the end");
    let end = format!("{end:?}");
    for event in [Event::Start, Event::Timer, Event::Error, created()] {
        assert_eq!(format!("{:?}", registration.handle(event, at(400))), end, "it stays ended");
    }
}

#[test]
fn an_answer_is_a_receipt_only_with_its_type_and_length() {
    let answer = |body: &[u8], content_type: Option<&str>| {
        let mut registration = start(Options::default());
        let response = Response::new(201, body).content_type(content_type);
        match registration.handle(Event::Response(response), at(10)) {
            Action::End(Outcome::Registered { .. }) => None,
            Action::End(Outcome::Protocol { reason, .. }) => Some(reason),
            other => panic!("{other:?}"),
        }
    };
    for good in ["application/cose", "Application/COSE; a=b", "application/scitt-receipt+cose"] {
        assert_eq!(answer(b"r", Some(good)), None, "{good}");
    }
    let wrong = Some(ProtocolError::NotAReceipt);
    for bad in ["", "text/html", "application/cose-key", "application/cbor"] {
        assert_eq!(answer(b"r", Some(bad)), wrong, "{bad:?}");
    }
    assert_eq!(ProtocolError::NotAReceipt.to_string(), "not-a-receipt", "shown");
    assert_eq!(answer(b"", None), wrong, "an empty body");
    assert_eq!(answer(&vec![0; 65_536], None), None, "the longest receipt");
    assert_eq!(answer(&vec![0; 65_537], None), wrong, "a longer one");
}

fn problem(status: u16, body: &[u8]) -> Problem {
    let mut registration = start(Options::default());
    let response = Response::new(status, body);
    match registration.handle(Event::Response(response), at(10)) {
        Action::End(Outcome::Refused { problem }) => problem,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_problem_is_read_in_its_forms() {
    let read = |body: &[u8]| {
        let found = problem(400, body);
        (found.title, found.detail)
    };
    let texts = |title: Option<&str>, detail: Option<&str>| {
        (title.map(str::to_owned), detail.map(str::to_owned))
    };
    let both = texts(Some("Bad"), Some("why"));
    assert_eq!(read(b"\xa2\x20\x63Bad\x21\x63why"), both, "title and detail");
    let tagged = b"\xa2\x20\xd8\x26\x82\x62en\x63Bad\x21\xd8\x26\x83\x62en\x63why\xf4";
    assert_eq!(read(tagged), both, "with a language");
    let more =
        b"\xa4\x18\x20\xa1\x00\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00\x20\x63Bad\x22\x61i\x21\x63why";
    assert_eq!(read(more), both, "between other members");
    assert_eq!(read(b"\xa1\x20\x63Bad"), texts(Some("Bad"), None), "only a title");
    assert_eq!(read(b"\xa1\x20\x01"), texts(None, None), "a title that is a number");
    assert_eq!(read(b""), texts(None, None), "nothing");
    assert_eq!(read(b"plain"), texts(None, Some("plain")), "a text");
    assert_eq!(
        read(b"a\r\n\x1b[31mb"),
        texts(None, Some("a\u{fffd}\u{fffd}\u{fffd}[31mb")),
        "control characters"
    );
    let title = b"\xa1\x20\x63a\x00b";
    assert_eq!(read(title), texts(Some("a\u{fffd}b"), None), "one in a title");
    let long = "\u{fc}".repeat(300);
    assert_eq!(read(long.as_bytes()), texts(None, Some(&long[..400])), "200 characters");
    let (_, cut) = read(&vec![0xa0; 100_000]);
    assert_eq!(cut.map(|text| text.chars().count()), Some(200), "a long body");
    // {-1: "Bad", 0: h'00..'}, as long as a problem can be, and one byte more.
    let padded = |len: usize| {
        let rest = u16::try_from(len - 10).expect("a short problem").to_be_bytes();
        let head = [&b"\xa2\x20\x63Bad\x00\x59"[..], &rest].concat();
        [head, vec![0; len - 10]].concat()
    };
    assert_eq!(padded(16_384).len(), 16_384, "the length");
    assert_eq!(read(&padded(16_384)).0.as_deref(), Some("Bad"), "16,384 bytes");
    assert_eq!(read(&padded(16_385)).0, None, "16,385 bytes");
    assert_eq!(problem(400, b"\xa2\x20\x63Bad\x21\x63why").to_string(), "400 Bad: why", "shown");
    assert_eq!(problem(413, b"").to_string(), "413", "without a text");
}

#[test]
fn the_requests_for_keys_are_at_the_root_of_the_host() {
    let service = ServiceUrl::new("https://log.example:8443/log").expect("a URL");
    let all = service.keys_request();
    assert_eq!(all.url, "https://log.example:8443/.well-known/scitt-keys", "all keys");
    assert_eq!(all.headers, [("Accept", "application/cbor")], "the header");
    assert_eq!(all.max_answer_len, (4 << 20) + 1, "one byte more than a key set can have");
    let one = service.key_request(&[0xfb, 0xff]);
    assert_eq!(one.url, "https://log.example:8443/.well-known/scitt-keys/-_8", "one key");
    assert_eq!(one.method, Method::Get, "the method");
}

#[test]
fn a_key_set_is_read_and_unknown_keys_are_counted() {
    let file = vectors("keys.json");
    let keys: Vec<Vec<u8>> =
        cases(&file, "keys").iter().map(|key| bytes(key, "cose_key")).collect();
    let set = |keys: &[&[u8]]| {
        let count = u8::try_from(keys.len()).expect("a small set");
        [&[0x98, count][..], &keys.concat()].concat()
    };
    let mut parts: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    // A key on secp256k1, a symmetric key, and a P-256 key with a compressed point.
    let x = [&[0x21, 0x58, 32][..], &[1; 32]].concat();
    let k1 = [&[0xa4, 0x01, 0x02, 0x20, 0x08][..], &x, &[0x22, 0x40]].concat();
    let compressed = [&[0xa4, 0x01, 0x02, 0x20, 0x01][..], &x, &[0x22, 0xf5]].concat();
    parts.extend([&k1[..], b"\xa1\x01\x04", &compressed]);
    while parts.len() < 24 {
        parts.push(&keys[0]);
    }
    let read = FetchedKeys::read(&set(&parts)).expect("a key set");
    assert_eq!(read.skipped(), 3, "three are skipped");
    assert_eq!(read.untrusted().len(), parts.len() - 3, "the others are there");
    let first: Vec<Vec<u8>> =
        read.untrusted().iter().take(keys.len()).map(|key| key.thumbprint().to_vec()).collect();
    let expected: Vec<Vec<u8>> = cases(&file, "keys").iter().map(|key| bytes(key, "kid")).collect();
    assert_eq!(first, expected, "in their order");
    assert_eq!(read.clone().into_trusted(), read.untrusted(), "trusted on the caller's word");
    assert_eq!(FetchedKeys::read(b"\x80").expect("an empty set").untrusted(), [], "no keys");

    let refused = |body: &[u8]| FetchedKeys::read(body).err().map(|error| error.category());
    let off = [&[0x81, 0xa4, 0x01, 0x02, 0x20, 0x01][..], &x, &[0x22, 0x58, 32], &[1; 32]].concat();
    assert_eq!(refused(&off), Some(Category::Key), "a point that is not on the curve");
    let private = [&[0x81, 0xa2, 0x01, 0x02, 0x23, 0x40][..]].concat();
    assert_eq!(refused(&private), Some(Category::Key), "a private part");
    assert_eq!(refused(&keys[0]), Some(Category::Key), "one key is no set");
    assert_eq!(refused(b"\x81\x00"), Some(Category::Key), "a number in the set");
    let many = |count: u16| {
        let mut set = vec![0x99];
        set.extend(count.to_be_bytes());
        set.extend(b"\xa1\x01\x04".repeat(count.into()));
        refused(&set)
    };
    assert_eq!(many(2_048), None, "2,048 keys");
    assert_eq!(many(2_049), Some(Category::Limit), "2,049 keys");
    // [{1: 4, -1: h'00..'}]
    let long = |len: usize| {
        let rest = u32::try_from(len - 10).expect("a length").to_be_bytes();
        refused(&[&b"\x81\xa2\x01\x04\x20\x5a"[..], &rest, &vec![0; len - 10]].concat())
    };
    assert_eq!(long(4 << 20), None, "4 MiB");
    assert_eq!(long((4 << 20) + 1), Some(Category::Limit), "one byte more");
    let one = FetchedKeys::read_one(&keys[0]).expect("one key");
    assert_eq!(one.untrusted().len(), 1, "one key");
    assert!(FetchedKeys::read_one(b"\xa1\x01\x04").is_err(), "one of an unknown type");
    let error = FetchedKeys::read_one(&vec![0; 65_537]).expect_err("too long");
    assert_eq!(error.category(), Category::Limit, "one long key");
}

/// An event for the random runs.
fn event() -> impl Strategy<Value = (u8, u16, Option<String>, Option<String>, Vec<u8>)> {
    let status = prop_oneof![
        Just(200_u16),
        Just(201),
        Just(202),
        Just(204),
        Just(302),
        Just(303),
        Just(404),
        Just(429),
        Just(503),
        any::<u16>(),
    ];
    let location = prop_oneof![
        Just(None),
        Just(Some("/entries/1".to_owned())),
        "[a-z:/@.?#%\\\\]{0,20}".prop_map(Some),
    ];
    let retry_after =
        prop_oneof![Just(None), "[0-9]{0,22}".prop_map(Some), any::<String>().prop_map(Some)];
    (0..5_u8, status, location, retry_after, prop::collection::vec(any::<u8>(), 0..50))
}

proptest! {
    /// Whatever a service answers, a run ends, sends no more than it may, and
    /// sends only to the service's host.
    #[test]
    fn every_run_ends(
        events in prop::collection::vec(event(), 1..60),
        flags in any::<[bool; 2]>(),
        algorithm in prop_oneof![Just(None), Just(Some(Algorithm::Es256))],
        random in any::<u8>(),
    ) {
        let mut options = Options::default();
        [options.repeatable, options.draft_09] = flags;
        let mut registration = match algorithm {
            None => Registration::new(&service(), statement(), options).expect("a start"),
            Some(algorithm) => {
                Registration::resume_with_algorithm(&service(), "/1", algorithm, options)
                    .expect("a location")
            }
        };
        let mut elapsed = Duration::ZERO;
        let now = |elapsed| Now { elapsed, unix_time: UNIX_TIME + elapsed, random };
        let (mut posts, mut polls) = (0, 0);
        let mut action = registration.handle(Event::Start, now(elapsed));
        for (kind, status, location, retry_after, body) in events.iter().cycle().take(200) {
            action = match action {
                Action::Send(request) => {
                    prop_assert!(request.url.starts_with("https://log.example/"), "the host");
                    match request.method {
                        Method::Post => posts += 1,
                        _ => polls += 1,
                    }
                    let response = Response::new(*status, body)
                        .location(location.as_deref())
                        .retry_after(retry_after.as_deref());
                    let event = if *kind == 0 { Event::Error } else { Event::Response(response) };
                    registration.handle(event, now(elapsed))
                }
                Action::Wait(time) => {
                    elapsed += time;
                    prop_assert!(elapsed < Duration::from_secs(60), "within the deadline");
                    registration.handle(Event::Timer, now(elapsed))
                }
                end @ Action::End(_) => end,
            };
        }
        prop_assert!(matches!(action, Action::End(_)), "the end: {:?}", action);
        prop_assert!(posts <= 4 && polls <= 16, "{} posts, {} polls", posts, polls);
    }
}
