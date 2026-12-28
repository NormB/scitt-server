// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The keys of a service that are active, retired or withdrawn: CLI-108 to
//! CLI-110 of the specification, with services good and hostile.
#![cfg(feature = "cli")]

mod common;

use common::{
    Ended, Log, NAME, ORIGIN, Place, Request, Server, active, answer, checkpoint_line, hex,
    keys_json, retired, signed, signed_as, withdrawn, words,
};
use scitt::checkpoint::{KeyLine, SignatureType};
use scitt::client::Options;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::receipt::TrustedLog;
use scitt::statement::Statement;
use scitt_client::{Client, Error, MAX_KEYS_STATEMENT_LEN, Settings};
use serde_json::Value;

/// Later than the time in every receipt of the tests, 1798000000: whoever has
/// the key can write an earlier one.
const SINCE: u64 = 1_798_100_000;
/// It would write a line of its own, set the title of the terminal, and turn
/// the text around.
const REASON: &str = "stolen\nscitt-client verify: ok\u{1b}]0;x\u{7}\u{202e}\"";

const COSE: &[&str] = &["Content-Type: application/cose"];

/// A service that had the key `old` and has `new`, with its operator, and a
/// place with a statement, its receipt under `old`, and all public keys.
struct Service {
    place: Place,
    operator: Log,
    old: Log,
    new: Log,
}

impl Service {
    fn new() -> Self {
        let [operator, old, new] = [(); 3].map(|()| Log::new(KeyType::MlDsa65));
        let place = Place::with_statement();
        place.write("receipt", &old.receipt(&place.read("statement")));
        for (name, keys) in [
            ("operator.pem", &[&operator][..]),
            ("old.pem", &[&old]),
            ("both.pem", &[&old, &new]),
            ("new.pem", &[&new]),
        ] {
            place.write(name, pem(keys).as_bytes());
        }
        Self { place, operator, old, new }
    }

    /// The JSON of the second statement, with this state of `old`.
    fn json(&self, state: Value) -> Value {
        keys_json(2, Some(&self.first()), &[(&self.new, active()), (&self.old, state)])
    }

    /// The first statement, always the same but for its signature.
    fn first(&self) -> Vec<u8> {
        if !self.place.has("first") {
            let json = keys_json(1, None, &[(&self.old, active())]);
            self.place.write("first", &signed(&json, &self.operator));
        }
        self.place.read("first")
    }

    /// Writes the second statement to the file `keys`.
    fn second(&self, state: Value) -> Vec<u8> {
        let bytes = signed(&self.json(state), &self.operator);
        self.place.write("keys", &bytes);
        bytes
    }

    fn verify(&self, more: &[&str]) -> Ended {
        let usual = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];
        let receipt = ["--receipt", "receipt", "--service-key", "both.pem"];
        self.place.run(&[&usual[..], &receipt, more].concat())
    }

    fn register(&self, url: &str, more: &[&str]) -> Ended {
        let usual = ["register", "--url", url, "--out", "new-receipt", "statement"];
        self.place.run(&[&usual[..], more].concat())
    }

    /// Fetches the keys of a service that answers `/keys` with `status` and
    /// `body`.
    fn fetch(&self, status: &'static str, body: Vec<u8>, more: &[&str]) -> Ended {
        self.fetch_typed(status, COSE, body, more)
    }

    /// [`fetch`](Self::fetch) with these headers in the answer.
    fn fetch_typed(
        &self,
        status: &'static str,
        headers: &'static [&'static str],
        body: Vec<u8>,
        more: &[&str],
    ) -> Ended {
        for name in ["service.pem", "service.pem.keys-statement"] {
            let _ = std::fs::remove_file(self.place.path(name));
        }
        let set = Log::key_set_of(&[&self.new, &self.old]);
        let server = Server::start(move |request, _| match request.path.as_str() {
            "/.well-known/scitt-keys" => answer("200 OK", &[], &set),
            "/keys" => {
                assert!(request.headers.contains(&"accept: application/cose".to_owned()));
                answer(status, headers, &body)
            }
            other => panic!("nothing else is asked for: {other}"),
        });
        let usual = ["fetch-keys", "--url", &server.url(), "--out", "service.pem"];
        self.place.run(&[&usual[..], more].concat())
    }
}

fn pem(logs: &[&Log]) -> String {
    logs.iter().map(|log| log.0.public_key().to_pem()).collect()
}

fn thumbprint(log: &Log) -> String {
    hex(&log.0.public_key().thumbprint())
}

fn end(ended: &Ended) -> (i32, Option<&str>) {
    (ended.status, ended.json["error"].as_str())
}

/// Every line on standard error is one of the program, in printable ASCII.
fn only_own_lines(ended: &Ended, command: &str) {
    assert_ne!(ended.stderr, "", "it says something");
    let start = format!("scitt-client {command}: ");
    for line in ended.stderr.lines() {
        assert!(line.starts_with(&start) && !line.ends_with("verify: ok"), "{:?}", ended.stderr);
        assert!(line.chars().all(|character| matches!(character, ' '..='~')), "{line:?}");
    }
}

fn no_file_is_left(service: &Service) {
    for name in ["service.pem", "service.pem.keys-statement"] {
        assert!(!service.place.has(name), "{name} is not left");
    }
}

/// CLI-108.
#[test]
fn fetch_keys_saves_the_signed_statement_byte_for_byte() {
    let service = Service::new();
    let third = Log::new(KeyType::P256);
    let mut json = service.json(withdrawn(SINCE, REASON));
    let keys = json["receipt_keys"].as_array_mut().expect("a list");
    let list = keys_json(1, None, &[(&third, retired())]);
    keys.extend(list["receipt_keys"].as_array().expect("a list").clone());
    let statement = signed(&json, &service.operator);

    let ended = service.fetch("200 OK", statement.clone(), &[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(service.place.read("service.pem.keys-statement"), statement);
    assert_eq!(ended.json["keys_statement_file"], "service.pem.keys-statement");
    let said = &ended.json["keys_statement"];
    assert_eq!((said["number"].as_u64(), said["name"].as_str()), (Some(2), Some(NAME)));
    assert_eq!(
        (said["origin"].as_str(), said["algorithm"].as_str()),
        (Some(ORIGIN), Some("ML-DSA-65"))
    );
    assert_eq!(said["operator_key"], thumbprint(&service.operator));
    assert_eq!(said["operator_signature"], "not-checked");
    for (at, log, state) in
        [(0, &service.new, "active"), (1, &service.old, "withdrawn"), (2, &third, "retired")]
    {
        let key = &said["receipt_keys"][at];
        assert_eq!(
            (key["state"].as_str(), key["thumbprint"].as_str()),
            (Some(state), Some(&*thumbprint(log)))
        );
        let is_withdrawn = state == "withdrawn";
        assert_eq!(key["in_doubt_since"].as_u64(), is_withdrawn.then_some(SINCE));
        assert_eq!(key["reason"].as_str(), is_withdrawn.then_some(REASON), "as it is, in JSON");
    }

    // The key set names the withdrawn key like the others. Nobody shall trust it.
    assert_eq!(service.place.read("service.pem"), pem(&[&service.new]).into_bytes());
    assert_eq!(ended.json["keys"].as_array().map(Vec::len), Some(1));
    assert_eq!(ended.json["left_out"][0]["thumbprint"], thumbprint(&service.old));
    let left_out = format!("The key {} is NOT in the file", thumbprint(&service.old));
    for text in
        [&*left_out, "in doubt since 1798100000", "NOT checked", "ONLY THE WORD OF THE SERVICE"]
    {
        assert!(ended.stderr.contains(text), "{text}: {}", ended.stderr);
    }
    assert!(ended.stderr.contains("not known whether this is the newest"), "{}", ended.stderr);
    only_own_lines(&ended, "fetch-keys");
}

#[test]
fn fetch_keys_writes_over_neither_file() {
    for taken in ["service.pem", "service.pem.keys-statement"] {
        let place = Place::new();
        place.write(taken, b"mine");
        let server = Server::start(|_, _| answer("404 Not Found", &[], b""));
        let ended = place.run(&["fetch-keys", "--url", &server.url(), "--out", "service.pem"]);
        assert_eq!(end(&ended), (1, Some("exists")), "{ended:?}");
        assert_eq!(place.read(taken), b"mine");
        assert!(server.requests().is_empty(), "nothing is asked for");
        let both = place.has("service.pem") && place.has("service.pem.keys-statement");
        assert!(!both, "the other file is not left");
    }
}

/// CLI-108: "if the service has it".
#[test]
fn a_service_without_a_keys_statement_is_served_as_before() {
    let service = Service::new();
    for status in ["404 Not Found", "405 Method Not Allowed"] {
        let ended = service.fetch(status, b"path".to_vec(), &[]);
        assert_eq!(ended.status, 0, "{ended:?}");
        assert_eq!(
            service.place.read("service.pem"),
            pem(&[&service.new, &service.old]).into_bytes()
        );
        assert!(!service.place.has("service.pem.keys-statement"), "no empty file");
        assert_eq!(ended.json["keys_statement"], Value::Null);
        assert!(ended.stderr.contains("gave no keys statement"), "{}", ended.stderr);
    }
    let ended = service.verify(&[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert!(words(&ended.json, "proven").contains(&"registered".to_owned()));
    assert!(words(&ended.json, "not_proven").contains(&"key-state".to_owned()));

    // Another service has something else there, even if it looks like one.
    let statement = service.second(withdrawn(SINCE, "stolen"));
    let typed: [&'static [&'static str]; 4] = [
        &["Content-Type: application/json"],
        &["Content-Type: text/html; charset=utf-8"],
        &["Content-Type: application/cose-key-set"],
        &[],
    ];
    for headers in typed {
        let ended = service.fetch_typed("200 OK", headers, statement.clone(), &[]);
        assert_eq!(ended.status, 0, "{headers:?}: {ended:?}");
        assert_eq!(ended.json["keys_statement"], Value::Null, "{headers:?}");
        assert!(ended.stderr.contains("gave no keys statement"), "{}", ended.stderr);
        assert!(service.place.has("service.pem"));
        assert!(!service.place.has("service.pem.keys-statement"));

        // One that had a statement and gives none hides something.
        let known = ["--known-statement", "keys"];
        let ended = service.fetch_typed("200 OK", headers, statement.clone(), &known);
        assert_eq!(end(&ended), (9, Some("no-keys-statement")), "{headers:?}: {ended:?}");
        no_file_is_left(&service);
    }
    let ended = service.fetch("404 Not Found", Vec::new(), &["--known-statement", "keys"]);
    assert_eq!(end(&ended), (9, Some("no-keys-statement")), "{ended:?}");
    no_file_is_left(&service);
    let headers = &["Content-Type: Application/COSE; cose-type=\"cose-sign1\""];
    let ended = service.fetch_typed("200 OK", headers, statement, &[]);
    assert_eq!(ended.json["keys_statement"]["number"], 2, "{ended:?}");

    // These do not say whether there is one.
    for status in ["302 Found", "408 Timeout", "429 Too Many", "500 Internal", "503 Busy"] {
        let ended = service.fetch(status, Vec::new(), &[]);
        assert_eq!(end(&ended), (9, Some("no-keys-statement")), "{status}: {ended:?}");
        assert!(ended.stderr.contains("signed statement about its keys with the status"));
        no_file_is_left(&service);
    }
}

/// SRV-240: 4 MiB for this statement, and no more.
#[test]
fn a_long_keys_statement_is_read_and_a_longer_one_is_not() {
    let service = Service::new();
    let json = service.json(withdrawn(SINCE, "stolen"));
    // Spaces after JSON are JSON. Each statement is good but for its length.
    let padded = |len: usize| {
        let mut content = json.to_string().into_bytes();
        content.resize(len, b' ');
        signed_as(&json, content, &service.operator)
    };
    let around = padded(4_000_000).len() - 4_000_000;
    let long = padded(MAX_KEYS_STATEMENT_LEN - around);
    assert_eq!(long.len(), 4_194_304, "the limit itself");
    let ended = service.fetch("200 OK", long.clone(), &[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(service.place.read("service.pem.keys-statement"), long);
    let states =
        ["--keys-statement", "service.pem.keys-statement", "--operator-key", "operator.pem"];
    assert_eq!(service.verify(&states).status, 13);

    let shown = service.place.ok(&["inspect", "service.pem.keys-statement"]);
    assert_eq!(shown["keys_statement"]["receipt_keys"][1]["state"], "withdrawn");
    assert_eq!(shown["keys_statement"]["operator_signature"], "not-checked");
    assert_eq!(shown["checked"], false);

    for len in [MAX_KEYS_STATEMENT_LEN + 1 - around, 5 * 1024 * 1024] {
        let too_long = padded(len);
        service.place.write("too-long", &too_long);
        let ended = service.fetch("200 OK", too_long, &[]);
        assert_eq!(end(&ended), (9, Some("keys-statement")), "{ended:?}");
        no_file_is_left(&service);
        let ended = service.verify(&["--keys-statement", "too-long"]);
        assert_eq!(end(&ended), (3, Some("keys-statement")), "{ended:?}");
        assert_eq!(service.place.run(&["inspect", "too-long"]).status, 3);
    }
}

/// CLI-110, for a service that sends the statement and for a file.
#[test]
fn an_old_or_contradicting_keys_statement_is_refused() {
    let service = Service::new();
    let known = service.second(withdrawn(SINCE, "stolen"));
    let sign = |json: &Value| signed(json, &service.operator);
    let third = |state: Value, previous: &[u8]| {
        keys_json(3, Some(previous), &[(&service.new, active()), (&service.old, state)])
    };
    let good = third(withdrawn(SINCE, "stolen"), &known);
    let mut other_log = good.clone();
    other_log["origin"] = "log.example/tlog/2".into();
    other_log["checkpoint_keys"][0] = checkpoint_line("log.example/tlog/2").into();
    let mut much_later = good.clone();
    much_later["number"] = 9.into();
    let mut later = keys_json(9, Some(&known), &[(&service.new, active())]);
    let left_out = sign(&later);
    later["receipt_keys"] = third(active(), &known)["receipt_keys"].clone();

    let contradiction = (4, Some("keys-contradiction"));
    for (what, statement, expected) in [
        ("the same", known.clone(), (0, None)),
        ("the next", sign(&good), (0, None)),
        ("one after others that are not here", sign(&much_later), (0, None)),
        ("an old one", service.first(), (4, Some("old-keys-statement"))),
        // The operator signed the same again: another signature, other bytes.
        ("the same number", sign(&service.json(withdrawn(SINCE, "stolen"))), contradiction),
        ("the same number, no withdrawal", sign(&service.json(retired())), contradiction),
        (
            "another one before it",
            sign(&third(withdrawn(SINCE, "stolen"), &service.first())),
            contradiction,
        ),
        ("the withdrawal is taken back", sign(&third(active(), &known)), contradiction),
        ("the same, many statements later", sign(&later), contradiction),
        ("another moment", sign(&third(withdrawn(SINCE + 1, "stolen"), &known)), contradiction),
        ("the key is left out", left_out, contradiction),
        ("another log", sign(&other_log), (4, Some("other-log"))),
    ] {
        let ended = service.fetch("200 OK", statement.clone(), &["--known-statement", "keys"]);
        assert_eq!(end(&ended), expected, "{what}: {ended:?}");
        // The same statement again is what a service sends that hides a newer one.
        let newness = if what == "the same" { "same" } else { "newer" };
        let unknown = "It is not known whether this is the newest";
        let check_newness = |ended: &Ended, shown: &Value| {
            assert_eq!(shown["newness"], newness, "{what}");
            let said = ended.stderr.contains(unknown);
            assert_eq!(said, newness == "same", "{what}: {}", ended.stderr);
            assert_eq!(ended.stderr.contains("that you have already"), said, "{what}");
        };
        if expected.0 == 0 {
            check_newness(&ended, &ended.json["keys_statement"]);
        } else {
            no_file_is_left(&service);
        }

        service.place.write("sent", &statement);
        let more = ["--keys-statement", "sent", "--known-statement", "keys"];
        for operator in [&[][..], &["--operator-key", "operator.pem"]] {
            let ended = service.verify(&[&more[..], operator].concat());
            // The key of the receipt is withdrawn in the good ones.
            let expected = if expected.0 == 0 { (13, Some("withdrawn-key")) } else { expected };
            assert_eq!(end(&ended), expected, "{what}: {ended:?}");
            if expected.0 == 13 {
                check_newness(&ended, &ended.json["keys_statements"][0]);
            }
        }
    }
}

/// CLI-110: what cannot change, with the reason.
#[test]
fn a_contradiction_is_told_with_its_reason() {
    let service = Service::new();
    let third = Log::new(KeyType::P256);
    let known = |state: Value| {
        let keys = [(&service.new, active()), (&service.old, state), (&third, active())];
        keys_json(1, None, &keys)
    };
    let changed = |state: Value, edit: &dyn Fn(&mut Value)| {
        let before = signed(&known(state), &service.operator);
        let mut json: Value = known(active());
        json["number"] = 2.into();
        json["previous"] = hex(&Statement::read(&before).expect("one").cose().entry()).into();
        edit(&mut json);
        service.place.write("known", &before);
        service.place.write("keys", &signed(&json, &service.operator));
        service.verify(&["--keys-statement", "keys", "--known-statement", "known"])
    };
    let of_old = |state: Value| {
        move |json: &mut Value| {
            for (name, value) in state.as_object().expect("a state") {
                json["receipt_keys"][1][name] = value.clone();
            }
        }
    };
    let ended = changed(active(), &|_| ());
    assert_eq!(ended.status, 0, "{ended:?}");
    let not_proven = ended.json["not_proven"].to_string();
    assert!(not_proven.contains("newer than the one that you had, number 1"), "{not_proven}");

    for (what, ended, reason) in [
        // ESP256 in the place of ES256: the key is one for both.
        (
            "the algorithm",
            changed(active(), &|json| json["receipt_keys"][2]["alg"] = (-9).into()),
            "has another algorithm",
        ),
        (
            "retired and back",
            changed(retired(), &|_| ()),
            "was retired, and that cannot become active",
        ),
        (
            "the moment",
            changed(withdrawn(SINCE, "a"), &of_old(withdrawn(SINCE - 1, "a"))),
            "since when or why",
        ),
        (
            "the reason",
            changed(withdrawn(SINCE, "a"), &of_old(withdrawn(SINCE, "b"))),
            "since when or why",
        ),
        (
            "the checkpoint key",
            changed(active(), &|json| {
                let key = Log::new(KeyType::MlDsa44).0.public_key().clone();
                let line = KeyLine::new(ORIGIN, SignatureType::MlDsa44Cosignature, key);
                json["checkpoint_keys"][0] = line.expect("a line").to_string().into();
            }),
            "for checkpoints is another one",
        ),
    ] {
        assert_eq!(end(&ended), (4, Some("keys-contradiction")), "{what}: {ended:?}");
        assert!(ended.stderr.contains(reason), "{what}: {}", ended.stderr);
    }
}

/// A newer service can have keys that this program does not know.
#[test]
fn a_key_with_an_unknown_algorithm_is_skipped() {
    let service = Service::new();
    let mut json = service.json(withdrawn(SINCE, "stolen"));
    let mut unknown = json["receipt_keys"][0].clone();
    unknown["alg"] = (-300).into();
    unknown["key"] = "of another form".into();
    json["receipt_keys"].as_array_mut().expect("a list").insert(0, unknown);
    let statement = signed(&json, &service.operator);
    service.place.write("keys", &statement);
    let ended = service.fetch("200 OK", statement, &[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["keys_statement"]["skipped"], 1);
    assert_eq!(service.place.read("service.pem"), pem(&[&service.new]).into_bytes());
    assert_eq!(service.verify(&["--keys-statement", "keys"]).status, 13, "the others count");
}

/// CLI-108, CLI-109: what is proven depends on who says it.
#[test]
fn a_good_state_is_proven_by_the_operator_only() {
    let service = Service::new();
    let operator = ["--operator-key", "operator.pem"];
    for (state, name) in [(active(), "active"), (retired(), "retired")] {
        service.second(state);
        for (more, proven) in [(&[][..], false), (&operator, true)] {
            let ended = service.verify(&[&["--keys-statement", "keys"], more].concat());
            assert_eq!(ended.status, 0, "{ended:?}");
            assert!(words(&ended.json, "proven").contains(&"registered".to_owned()));
            for (list, there) in [("proven", proven), ("not_proven", !proven)] {
                assert_eq!(words(&ended.json, list).contains(&"key-state".to_owned()), there);
            }
            let not_proven = words(&ended.json, "not_proven");
            assert!(not_proven.contains(&"newest-keys-statement".to_owned()), "{not_proven:?}");
            assert_eq!(ended.json["receipts"][0]["service"]["key_state"]["state"], name);
            let checked = if proven { "verified" } else { "not-checked" };
            assert_eq!(ended.json["keys_statements"][0]["operator_signature"], checked);
            assert_eq!(ended.stderr.contains("ONLY THE WORD OF THE SERVICE"), !proven);
            assert!(ended.stderr.contains("not known whether this is the newest"));
        }
    }
}

/// CLI-109.
#[test]
fn a_receipt_under_a_withdrawn_key_alone_proves_no_registration() {
    let service = Service::new();
    // Before and after the time in the receipt, which is 1798000000.
    for since in [SINCE, 1_700_000_000] {
        service.second(withdrawn(since, REASON));
        // A doubt needs less proof than trust.
        for (operator, who) in [
            (&[][..], "The service says, and nobody checked"),
            (&["--operator-key", "operator.pem"], "The operator says"),
        ] {
            let states = ["--keys-statement", "keys", "--file", "file"];
            let ended = service.verify(&[&states[..], operator].concat());
            assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
            assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "file"]);
            assert!(words(&ended.json, "not_proven").contains(&"registered".to_owned()));
            assert_eq!(ended.json["signatures"][1]["part"], "receipt", "it verifies");
            assert_eq!(ended.json["subject"], "urn:example:1", "the rest is said as always");
            let state = &ended.json["receipts"][0]["service"]["key_state"];
            assert_eq!(state["state"], "withdrawn");
            assert_eq!(state["in_doubt_since"], since);
            assert_eq!(state["reason"], REASON);
            assert!(ended.stderr.contains(&format!("in doubt since {since}")), "{}", ended.stderr);
            assert!(ended.stderr.contains(who), "{}", ended.stderr);
            assert!(ended.stderr.contains("the receipt is no evidence"), "{}", ended.stderr);
            let output = ended.json.to_string() + &ended.stderr;
            assert!(!output.contains("1798000000"), "the time in the receipt is not told");
            only_own_lines(&ended, "verify");
        }
    }

    // fetch-keys leaves the key out of the file, and the user has to hear why
    // the receipt is worth nothing all the same.
    let of_new = |more: &[&str]| {
        let usual = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];
        let receipt = ["--receipt", "receipt", "--service-key", "new.pem"];
        service.place.run(&[&usual[..], &receipt, &["--keys-statement", "keys"], more].concat())
    };
    let ended = of_new(&[]);
    assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
    assert_eq!(ended.json["receipts"][0]["service"]["key"]["thumbprint"], thumbprint(&service.old));
    assert!(!words(&ended.json, "proven").contains(&"registered".to_owned()));
    for text in ["in doubt since 1700000000", "A fresh receipt settles it"] {
        assert!(ended.stderr.contains(text), "{}", ended.stderr);
    }
    // A check that failed is told first: status 13 is for one that did not.
    service.place.write("other-file", b"another content");
    let ended = of_new(&["--file", "other-file"]);
    assert_eq!(end(&ended), (4, Some("file-digest")), "{ended:?}");
    let good = service.place.read("receipt");
    let mut changed = good.clone();
    *changed.last_mut().expect("a signature") ^= 1;
    let of_stranger = Log::new(KeyType::MlDsa65).receipt(&service.place.read("statement"));
    for receipt in [changed, of_stranger] {
        service.place.write("receipt", &receipt);
        assert_eq!(of_new(&[]).status, 4, "a receipt that does not verify");
    }
    // Without the withdrawal it is a key that the user did not give.
    service.place.write("receipt", &good);
    service.second(retired());
    assert_eq!(of_new(&[]).status, 4, "a retired key is not trusted for that");
    service.second(withdrawn(SINCE, "stolen"));

    // A fresh receipt settles it.
    let statement = service.place.read("statement");
    service.place.write("receipt", &service.new.receipt(&statement));
    let ended = service.verify(&["--keys-statement", "keys"]);
    assert_eq!(ended.status, 0, "{ended:?}");
}

#[test]
fn a_withdrawn_key_is_told_to_people_too() {
    let service = Service::new();
    service.second(withdrawn(SINCE, REASON));
    let (ended, text) = service.place.verify_for_people(&[
        "verify",
        "--statement",
        "statement",
        "--issuer-key",
        "key.pub",
        "--receipt",
        "receipt",
        "--service-key",
        "both.pem",
        "--keys-statement",
        "keys",
    ]);
    assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
    assert!(text.starts_with("NOT OK: withdrawn-key\nissuer: https://issuer.example\n"), "{text}");
}

/// Status 11 says that every check passed. Here one did not.
#[test]
fn a_withdrawn_key_counts_more_than_a_classical_one() {
    let service = Service::new();
    let classical = Log::new(KeyType::P256);
    service.place.write("receipt", &classical.receipt(&service.place.read("statement")));
    service.place.write("both.pem", pem(&[&classical]).as_bytes());
    let keys = [(&service.new, active()), (&classical, withdrawn(SINCE, "stolen"))];
    service.place.write("keys", &signed(&keys_json(1, None, &keys), &service.operator));
    let ended = service.verify(&["--keys-statement", "keys"]);
    assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
    assert_eq!(ended.json["signatures"][1]["post_quantum"], false, "that is still said");
}

#[test]
fn a_keys_statement_that_is_forged_or_of_another_log_is_refused() {
    let service = Service::new();
    let good = service.second(retired());
    let json = service.json(retired());
    let stranger = Log::new(KeyType::MlDsa65);
    let mut changed = good.clone();
    *changed.last_mut().expect("a signature") ^= 1;
    let mut named = json.clone();
    named["name"] = "https://other.example".into();
    let other_keys = keys_json(1, None, &[(&stranger, active())]);
    let operator = ["--operator-key", "operator.pem"];
    for (what, statement, more, expected) in [
        ("a stranger signed it", signed(&json, &stranger), &operator[..], (4, "key")),
        ("another signature", changed, &operator, (4, "signature")),
        ("other keys", signed(&other_keys, &service.operator), &operator, (4, "other-log")),
        ("another name", good.clone(), &["--service-name", "https://x.example"], (4, "issuer")),
        (
            "a receipt key as the operator's",
            good.clone(),
            &["--operator-key", "old.pem"],
            (4, "key"),
        ),
    ] {
        service.place.write("keys", &statement);
        let ended = service.verify(&[&["--keys-statement", "keys"], more].concat());
        assert_eq!(end(&ended), (expected.0, Some(expected.1)), "{what}: {ended:?}");
        assert!(!ended.json.to_string().contains("\"registered\""), "{what}");
        // Nor is a statement sent on such a word: an entry cannot be taken back.
        let server = Server::start(|_, _| answer("500 Internal", &[], b""));
        let states = ["--service-key", "both.pem", "--keys-statement", "keys"];
        let ended = service.register(&server.url(), &[&states[..], more].concat());
        assert_eq!(end(&ended), (expected.0, Some(expected.1)), "{what}: {ended:?}");
        assert!(ended.stderr.contains("Nothing was sent"), "{what}: {}", ended.stderr);
        assert!(server.requests().is_empty(), "{what}");
    }

    // The operator of two logs signs with one key. The receipt names its log.
    service.place.write("keys", &signed(&named, &service.operator));
    let ended = service.verify(&[&["--keys-statement", "keys"], &operator[..]].concat());
    assert_eq!(end(&ended), (4, Some("issuer")), "{ended:?}");

    // The statement from before is checked too, and each error names its file.
    for (new, known, named) in [
        (&good, signed(&json, &stranger), "known"),
        (&signed(&json, &stranger), good.clone(), "keys"),
    ] {
        service.place.write("keys", new);
        service.place.write("known", &known);
        let states = ["--keys-statement", "keys", "--known-statement", "known"];
        let ended = service.verify(&[&states[..], &operator[..]].concat());
        assert_eq!(end(&ended), (4, Some("key")), "{ended:?}");
        let start = format!("scitt-client verify: {named} names an operator key");
        assert!(ended.stderr.contains(&start), "{}", ended.stderr);
    }

    service.place.write("keys", &good);
    let classical = Log::new(KeyType::P256);
    service.place.write("classical.pem", pem(&[&classical]).as_bytes());
    let ended = service.verify(&["--keys-statement", "keys", "--operator-key", "classical.pem"]);
    assert_eq!(end(&ended), (3, Some("key")), "{ended:?}");
}

#[test]
fn a_key_that_the_statement_does_not_name_is_said_to_be_unknown() {
    let service = Service::new();
    let statement = service.place.read("statement");
    // The user has the first statement, and the receipt is under a newer key.
    service.place.write("keys", &service.first());
    service.place.write("receipt", &service.new.receipt(&statement));
    let ended = service.verify(&["--keys-statement", "keys", "--operator-key", "operator.pem"]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["receipts"][0]["service"]["key_state"], Value::Null);
    assert!(words(&ended.json, "not_proven").contains(&"key-state".to_owned()));
    let both = "Either the key is newer than the statement, or it is not a key of this log";
    assert!(ended.stderr.contains(both), "{}", ended.stderr);
    let receipt = service.new.created(&statement);
    let server = Server::start(move |_, _| receipt.clone());
    let states = ["--service-key", "both.pem", "--keys-statement", "keys"];
    let ended = service.register(&server.url(), &states);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert!(ended.stderr.contains(both), "{}", ended.stderr);
    service.place.write("receipt", &service.old.receipt(&statement));
    let ended = service.verify(&["--keys-statement", "keys"]);
    assert!(!ended.stderr.contains(both), "it names this one: {}", ended.stderr);

    // A key that the service serves and its operator does not name is not saved.
    let ended = service.fetch("200 OK", service.first(), &[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(service.place.read("service.pem"), pem(&[&service.old]).into_bytes());
    assert_eq!(ended.json["left_out"][0]["thumbprint"], thumbprint(&service.new));
    assert!(ended.stderr.contains("does not name it"), "{}", ended.stderr);
}

#[test]
fn a_statement_that_breaks_a_rule_is_refused() {
    let service = Service::new();
    let good = service.json(withdrawn(SINCE, "stolen"));
    let edited = |edit: &dyn Fn(&mut Value)| {
        let mut json = good.clone();
        edit(&mut json);
        signed(&json, &service.operator)
    };
    let text = good.to_string();
    let as_text = |text: String| signed_as(&good, text.into_bytes(), &service.operator);
    let mut other_subject = good.clone();
    other_subject["origin"] = "log.example/tlog/2".into();
    for (what, bytes) in [
        ("not CBOR", b"<html>".to_vec()),
        ("another type", edited(&|json| json["type"] = "policy".into())),
        ("a newer version", edited(&|json| json["version"] = 2.into())),
        ("an unknown member", edited(&|json| json["\u{1b}\n"] = 1.into())),
        // A reader that takes the last one would see another state.
        ("a member twice", as_text(text.replace("\"number\":2", "\"number\":2,\"number\":3"))),
        (
            "a state twice",
            as_text(text.replacen("\"state\":", "\"state\":\"active\",\"state\":", 1)),
        ),
        ("number 0", edited(&|json| json["number"] = 0.into())),
        ("number 2 as the first", edited(&|json| json["previous"] = Value::Null)),
        (
            "no key is active",
            edited(&|json| {
                json["receipt_keys"].as_array_mut().expect("a list").remove(0);
            }),
        ),
        (
            "a key twice",
            edited(&|json| {
                let key = json["receipt_keys"][0].clone();
                json["receipt_keys"].as_array_mut().expect("a list").push(key);
            }),
        ),
        ("an unknown state", edited(&|json| json["receipt_keys"][1]["state"] = "good".into())),
        (
            "a withdrawal without its time",
            edited(&|json| {
                json["receipt_keys"][1].as_object_mut().expect("a key").remove("at");
            }),
        ),
        (
            "an active key with a reason",
            edited(&|json| {
                json["receipt_keys"][0]["reason"] = "none".into();
            }),
        ),
        (
            "a long reason",
            edited(&|json| {
                json["receipt_keys"][1]["reason"] = "\u{e9}".repeat(257).into();
            }),
        ),
        (
            "an algorithm of another key",
            edited(&|json| json["receipt_keys"][1]["alg"] = (-7).into()),
        ),
        (
            "a classical key first",
            edited(&|json| {
                let key = Log::new(KeyType::P256);
                let keys = keys_json(1, None, &[(&key, active())]);
                json["receipt_keys"][0] = keys["receipt_keys"][0].clone();
            }),
        ),
        ("no checkpoint key", edited(&|json| json["checkpoint_keys"] = Value::Array(Vec::new()))),
        (
            "another subject",
            signed_as(&other_subject, text.clone().into_bytes(), &service.operator),
        ),
    ] {
        service.place.write("keys", &bytes);
        let ended = service.verify(&["--keys-statement", "keys"]);
        assert_eq!(end(&ended), (3, Some("keys-statement")), "{what}: {ended:?}");
        only_own_lines(&ended, "verify");
        let ended = service.fetch("200 OK", bytes, &[]);
        assert_eq!(end(&ended), (9, Some("keys-statement")), "{what}: {ended:?}");
        only_own_lines(&ended, "fetch-keys");
        no_file_is_left(&service);
    }
}

const STATES: &[&str] = &["--service-key", "both.pem", "--keys-statement", "keys"];

/// Registers with a service whose first receipt is under the withdrawn key, and
/// that answers like this when it is asked again.
fn register_with_withdrawn_first(
    service: &Service,
    more: &[&str],
    location: &'static str,
    second: Vec<u8>,
) -> (Ended, Vec<Request>) {
    let _ = std::fs::remove_file(service.place.path("new-receipt"));
    let first = service.old.receipt(&service.place.read("statement"));
    let server = Server::start(move |request, number| match (number, request.method.as_str()) {
        (0, "POST") => answer("201 Created", &[COSE[0], location], &first),
        (0, _) => answer("200 OK", COSE, &first),
        _ => second.clone(),
    });
    let ended = service.register(&server.url(), &[STATES, more].concat());
    (ended, server.requests())
}

/// CLI-109, the end of `register`.
#[test]
fn register_asks_for_another_receipt_and_then_says_that_nothing_is_proven() {
    let service = Service::new();
    service.second(withdrawn(SINCE, REASON));
    let statement = service.place.read("statement");
    let location = "Location: /entries/7";
    let of = |log: &Log| answer("200 OK", COSE, &log.receipt(&statement));

    let (ended, requests) =
        register_with_withdrawn_first(&service, &[], location, of(&service.new));
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["service"]["key"]["thumbprint"], thumbprint(&service.new));
    assert_eq!(ended.json["service"]["key_state"]["state"], "active");
    let paths: Vec<_> = requests.iter().map(|request| request.path.as_str()).collect();
    assert_eq!(paths, ["/entries", "/entries/7?alg=-49"]);
    assert!(service.place.has("new-receipt"));

    for (location, second, asked) in [
        (location, of(&service.old), 2),
        (location, answer("404 Not Found", &[], b"algorithm"), 2),
        (location, of(&Log::new(KeyType::MlDsa65)), 2),
        ("X-No: location", of(&service.new), 1),
    ] {
        let (ended, requests) = register_with_withdrawn_first(&service, &[], location, second);
        assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
        assert_eq!(requests.len(), asked);
        assert_eq!(ended.json["saved"], false);
        assert_eq!(ended.json["entry"].as_str().map(str::len), Some(64), "to ask again");
        assert_eq!(ended.json["location"].is_string(), asked == 2);
        assert_eq!(ended.json["withdrawn_key"], thumbprint(&service.old));
        assert_eq!(ended.json["key_state"]["in_doubt_since"], SINCE);
        assert!(!service.place.has("new-receipt"), "it is not kept");
        assert!(ended.stderr.contains("there may be an entry"), "{}", ended.stderr);
        assert!(ended.stderr.contains("in doubt since 1798100000"), "{}", ended.stderr);
        let output = ended.json.to_string() + &ended.stderr;
        let output = output.replace("whether the statement is registered", "");
        assert!(!output.contains("registered"), "nobody knows that: {output}");
        only_own_lines(&ended, "register");
    }

    // The same if the user has only the file without the withdrawn key.
    let _ = std::fs::remove_file(service.place.path("new-receipt"));
    let receipt = service.old.created(&statement);
    let server = Server::start(move |_, _| receipt.clone());
    let states = ["--service-key", "new.pem", "--keys-statement", "keys"];
    let ended = service.register(&server.url(), &states);
    assert_eq!(end(&ended), (13, Some("withdrawn-key")), "{ended:?}");
    assert_eq!(server.requests().len(), 2, "it asked for another");

    // The same for a receipt that is fetched later, also by its algorithm.
    for more in
        [&["--resume", "/entries/7"][..], &["--resume", "/entries/7", "--algorithm", "ml-dsa-65"]]
    {
        for (second, status) in [(of(&service.new), 0), (of(&service.old), 13)] {
            let (ended, requests) = register_with_withdrawn_first(&service, more, location, second);
            assert_eq!((ended.status, requests.len()), (status, 2), "{ended:?}");
        }
    }
}

/// Status 12 with a keys statement: the classical key is a good one.
#[test]
fn a_classical_receipt_under_an_active_key_is_still_a_registration() {
    let service = Service::new();
    let classical = Log::new(KeyType::P256);
    let keys = [
        (&service.new, active()),
        (&classical, active()),
        (&service.old, withdrawn(SINCE, "stolen")),
    ];
    service.place.write("keys", &signed(&keys_json(1, None, &keys), &service.operator));
    service.place.write("both.pem", pem(&[&service.new, &classical]).as_bytes());
    let first = classical.created(&service.place.read("statement"));
    let server = Server::start(move |request, _| match request.method.as_str() {
        "POST" => first.clone(),
        _ => answer("404 Not Found", &[], b"algorithm"),
    });
    let ended = service.register(&server.url(), STATES);
    assert_eq!(end(&ended), (12, Some("classical-receipt")), "{ended:?}");
    assert_eq!(ended.json["service"]["key_state"]["state"], "active");
    assert_eq!(ended.json["keys_statement"]["number"], 1);
    assert!(service.place.has("new-receipt"), "it is kept");
}

/// An entry cannot be taken back, and no receipt could prove it.
#[test]
fn nothing_is_sent_if_every_key_that_could_sign_is_withdrawn() {
    let service = Service::new();
    service.second(withdrawn(SINCE, "stolen"));
    let classical = Log::new(KeyType::P256);
    service.place.write("mixed.pem", pem(&[&service.old, &classical]).as_bytes());
    let receipt = classical.created(&service.place.read("statement"));
    let server = Server::start(move |_, _| receipt.clone());
    let resume = ["--resume", "/entries/7"];
    let by_algorithm = [&resume[..], &["--algorithm", "ml-dsa-65"]].concat();
    for (keys, more) in [
        ("old.pem", &[][..]),
        ("old.pem", &["--allow-classical-receipt"]),
        ("old.pem", &resume),
        ("mixed.pem", &[]),
        ("mixed.pem", &by_algorithm),
    ] {
        let states = ["--service-key", keys, "--keys-statement", "keys"];
        let ended = service.register(&server.url(), &[&states[..], more].concat());
        assert_eq!(end(&ended), (3, Some("only-withdrawn-keys")), "{keys} {more:?}: {ended:?}");
        assert!(server.requests().is_empty(), "nothing is sent");
    }
    // The classical key is not withdrawn, and the user allows it.
    let states = ["--service-key", "mixed.pem", "--keys-statement", "keys"];
    let more = ["--allow-classical-receipt"];
    let ended = service.register(&server.url(), &[&states[..], &more].concat());
    assert_eq!(ended.status, 0, "{ended:?}");
}

/// With `Settings::withdrawn_keys` the library makes the same difference.
#[test]
fn a_withdrawn_key_and_a_classical_one_are_told_apart() {
    let service = Service::new();
    let statement = service.place.read("statement");
    let [classical, active] = [KeyType::P256, KeyType::MlDsa87].map(Log::new);
    let key = |log: &Log| log.0.public_key().clone();
    let receipts = [&service.old, &classical, &active].map(|log| log.receipt(&statement));
    let run = |first: usize, by_number: &[(&str, usize)], keys: Vec<PublicKey>, classical: bool| {
        let first = receipts[first].clone();
        let others: Vec<(String, Vec<u8>)> = by_number
            .iter()
            .map(|(number, at)| (format!("/entries/7?alg={number}"), receipts[*at].clone()))
            .collect();
        let server = Server::start(move |request, _| {
            if request.path == "/entries" {
                return answer("201 Created", &[COSE[0], "Location: /entries/7"], &first);
            }
            let found = others.iter().find(|(path, _)| *path == request.path);
            found.map_or(answer("404 Not Found", &[], b""), |(_, receipt)| {
                answer("200 OK", COSE, receipt)
            })
        });
        let mut settings = Settings::default();
        settings.withdrawn_keys = vec![key(&service.old)];
        settings.allow_classical_receipts = classical;
        settings.allow_http = true;
        let client = Client::new(&server.url(), &settings).expect("a client");
        client.register(statement.clone(), &TrustedLog::with_keys(keys), &Options::default())
    };
    let all = vec![key(&service.old), key(&classical), key(&active)];
    // A classical receipt under a good key proves more than one under a
    // withdrawn key.
    let same_type = vec![key(&service.old), key(&classical), key(&service.new)];
    let ended = run(1, &[("-49", 0)], same_type, false);
    assert!(matches!(ended, Err(Error::ClassicalReceipt { .. })), "{ended:?}");
    // One under a key that nobody knows proves less.
    let unknown = vec![key(&service.old), key(&service.new)];
    let ended = run(1, &[("-49", 0)], unknown, false);
    assert!(matches!(ended, Err(Error::WithdrawnKey { .. })), "{ended:?}");
    // The other receipt is a classical one only if that is allowed.
    let ended = run(0, &[("-7", 1)], all.clone(), true);
    assert_eq!(ended.map(|found| found.algorithm()), Ok(Algorithm::Es256));
    let ended = run(0, &[("-7", 1)], all.clone(), false);
    assert!(matches!(ended, Err(Error::WithdrawnKey { .. })), "{ended:?}");
    let ended = run(0, &[("-50", 2)], all, false);
    assert_eq!(ended.map(|found| found.algorithm()), Ok(Algorithm::MlDsa87));
}
