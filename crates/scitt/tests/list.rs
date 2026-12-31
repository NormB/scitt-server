// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Lists of files against docs/vectors/list.json, and the rules of
//! docs/spec.md, section 24, that no vector covers.
#![cfg(feature = "list")]

mod common;

use std::io::{self, BufReader, Read, repeat};

use common::{bytes, cases, key_pair, text, vector_key, vectors};
use proptest::prelude::*;
use scitt::key::Algorithm;
use scitt::list::{
    self, Entry, Line, Lines, List, ListError, MAX_LINES, Proof, Series, file_digest,
};
use scitt::receipt::{Receipt, TrustedLog};
use scitt::statement::{HashOnlyProfile, Statement};
use scitt::tree::{Frontier, Hash};
use scitt::{Category, Error};
use serde_json::Value;

const ISSUER: &str = "https://issuer.example";

fn texts(case: &Value, member: &str) -> Vec<String> {
    let texts = case[member].as_array().expect("a list of texts");
    texts.iter().map(|text| text.as_str().expect("a text").to_owned()).collect()
}

/// The bytes of a list with these lines.
fn file(lines: &[String]) -> String {
    lines.iter().flat_map(|line| [line, "\n"]).collect()
}

fn read(text: &str) -> List {
    List::read(text.as_bytes()).expect("a list")
}

fn number(case: &Value, member: &str) -> u64 {
    case[member].as_u64().expect("a number")
}

/// A line for file `n`, with a random number that is only right in a test.
fn line(n: u32, name: &str) -> Line {
    let random = file_digest(format!("random {n}").as_bytes());
    Line::new(&random, &file_digest(&n.to_be_bytes()), name).expect("a line")
}

fn list_of(size: u32) -> (List, Vec<Line>) {
    let lines: Vec<_> = (0..size).map(|n| line(n, &format!("file {n}"))).collect();
    let mut list = List::new();
    for line in &lines {
        list.push(&line.clone().into()).expect("another line");
    }
    (list, lines)
}

#[test]
fn lists_have_their_leaves_head_and_paths() {
    let vectors = vectors("list.json");
    assert_eq!(text(&vectors, "content_type"), list::CONTENT_TYPE);
    for case in cases(&vectors, "lists") {
        let lines = texts(case, "lines");
        let size = lines.len();
        let list = read(&file(&lines));
        assert_eq!(list.len(), number(case, "size"), "its size");
        assert_eq!(list.is_empty(), size == 0, "{size}: whether it is empty");
        assert_eq!(hex::encode(list.root()), text(case, "root"), "{size}: its root");
        assert_eq!(list.head(), text(case, "head"), "{size}: its head");
        let payload = hex::encode(file_digest(list.head().as_bytes()));
        assert_eq!(payload, text(case, "payload"), "{size}: what is signed");
        let leaves = texts(case, "leaves");
        for (place, line) in lines.iter().enumerate() {
            let line = Line::read(line).expect("a line");
            assert_eq!(line.as_str(), lines[place], "written as it was read");
            assert_eq!(hex::encode(line.leaf_hash()), leaves[place], "{place}: its leaf");
            let proof = list.proof(place as u64, line, b"signed".to_vec()).expect("a proof");
            let written: Value = serde_json::from_str(&proof.to_string()).expect("JSON");
            assert_eq!(written["path"], case["paths"][place], "{place} of {size}: its path");
            assert_eq!(Proof::read(proof.to_string().as_bytes()), Ok(proof), "{place} of {size}");
        }
    }
}

#[test]
fn a_removal_changes_its_own_lines_only() {
    let vectors = vectors("list.json");
    let full = cases(&vectors, "lists").iter().find(|case| case["size"] == 7).expect("seven");
    let before = texts(full, "lines");
    for case in cases(&vectors, "removed_from_7") {
        let after = file(&texts(case, "lines"));
        let places = case["places"].as_array().expect("places");
        let lines = (0..).zip(&before).filter(|(place, _)| places.contains(&Value::from(*place)));
        let lines = lines.map(|(_, line)| Line::read(line).expect("a line"));
        let names: Vec<_> = lines.map(|line| line.name().to_owned()).collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();

        let mut written = Vec::new();
        let list = list::remove(file(&before).as_bytes(), &mut written, &names).expect("a removal");
        assert_eq!(String::from_utf8(written).expect("UTF-8"), after, "{places:?}");
        assert_eq!(list.head(), text(full, "head"), "{places:?}: the head stays");
        let left = read(&after);
        assert_eq!(left.head(), text(full, "head"), "{places:?}: also when it is read again");
        for (place, line) in before.iter().enumerate() {
            let line = Line::read(line).expect("a line");
            let proof = left.proof(place as u64, line.clone(), Vec::new());
            // Whoever still has a line can still show it.
            assert_eq!(proof, list.proof(place as u64, line, Vec::new()), "{place}");
        }

        let again = list::remove(after.as_bytes(), io::sink(), &names);
        assert!(matches!(again, Err(ListError::NoSuchName(0))), "{places:?}: it is gone");
    }
}

/// Its name can come again: nothing of the removed line is left in the list.
#[test]
fn a_removal_keeps_nothing_of_the_line() {
    let (_, lines) = list_of(3);
    let text = file(&lines.iter().map(|line| line.as_str().to_owned()).collect::<Vec<_>>());
    let list = list::remove(text.as_bytes(), io::sink(), &["file 1"]).expect("a removal");
    list.clone().push(&lines[1].clone().into()).expect("the name is not known any more");
    let kept = list.clone().push(&lines[0].clone().into());
    assert_eq!(kept.expect_err("still there").category(), Category::Note);

    let twice = format!("{text}{}\n", lines[1].as_str());
    let error = list::remove(twice.as_bytes(), io::sink(), &["file 1"]).expect_err("twice");
    assert!(matches!(error, ListError::Line(4, _)), "{error:?}");
}

#[test]
fn a_name_that_is_not_there_is_named() {
    let (_, lines) = list_of(3);
    let text = file(&lines.iter().map(|line| line.as_str().to_owned()).collect::<Vec<_>>());
    let removed = list::remove(text.as_bytes(), io::sink(), &["file 1", "file 7", "file 2"]);
    let error = removed.expect_err("a missing name");
    assert!(matches!(error, ListError::NoSuchName(1)), "{error:?}");
    assert_eq!(error.to_string(), "no line has name number 2");
}

#[test]
fn wrong_lists_are_refused_with_the_line() {
    let vectors = vectors("list.json");
    for case in cases(&vectors, "reject_lists") {
        let name = text(case, "name");
        let data = bytes(case, "list");
        for error in [
            List::read(&data[..]).expect_err(name),
            list::remove(&data[..], io::sink(), &[]).expect_err(name),
        ] {
            let ListError::Line(line, error) = error else { panic!("{name}: {error:?}") };
            assert_eq!(line, number(case, "line"), "{name}: the line");
            assert_eq!(error.category().as_str(), text(case, "error"), "{name}: {error}");
        }
    }
}

/// Gives the same lines for ever, each with another random number and name.
struct Endless(u64, Vec<u8>);

impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.1.is_empty() {
            self.0 += 1;
            self.1 = format!("removed {:064x}\n", self.0).into_bytes();
        }
        let size = buffer.len().min(self.1.len());
        buffer[..size].copy_from_slice(&self.1[..size]);
        self.1.drain(..size);
        Ok(size)
    }
}

#[test]
fn input_without_an_end_is_refused() {
    let error = List::read(BufReader::new(repeat(b'a'))).expect_err("one line without an end");
    assert!(matches!(error, ListError::Line(1, _)), "{error:?}");
    let mut lines = Lines::new(BufReader::new(repeat(b'a')));
    assert!(lines.next().is_some_and(|line| line.is_err()));
    assert!(lines.next().is_none(), "nothing after an error");

    let error = List::read(BufReader::new(Endless(0, Vec::new()))).expect_err("too many lines");
    let ListError::Line(line, error) = error else { panic!("{error:?}") };
    assert_eq!((line, error.category()), (MAX_LINES + 1, Category::Limit));
}

#[test]
fn the_largest_list_is_read_and_takes_no_more() {
    let lines = Endless(0, Vec::new()).take(MAX_LINES * 73);
    let mut list = List::read(BufReader::new(lines)).expect("the largest list");
    assert_eq!(list.len(), MAX_LINES);
    let more = list.push(&Entry::Removed([1; 32])).expect_err("one more line");
    assert_eq!(more.category(), Category::Limit);
    assert_eq!(list.len(), MAX_LINES, "and it is as before");
}

#[test]
fn an_input_that_fails_is_no_short_list() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("no disk"))
        }
    }
    let (_, lines) = list_of(1);
    let text = format!("{}\n", lines[0].as_str());
    let input = BufReader::new(text.as_bytes().chain(Broken));
    assert!(matches!(List::read(input), Err(ListError::Io(_))));
}

#[test]
fn a_refused_line_leaves_the_list_as_it_was() {
    let (mut list, lines) = list_of(3);
    let head = list.head();
    let random = file_digest(b"random 1");
    let other = file_digest(b"other");
    let same_name = Line::new(&other, &other, "file 1").expect("a line");
    let same_random = Line::new(&random, &other, "other").expect("a line");
    for line in [&same_name, &same_random, &lines[0]] {
        assert_eq!(list.push(&line.clone().into()).expect_err("twice").category(), Category::Note);
        assert_eq!(list.head(), head);
    }
    // Neither the name nor the random number of a refused line is taken.
    list.push(&Line::new(&other, &other, "other").expect("a line").into()).expect("a new line");
}

#[test]
fn a_random_number_is_not_shown_by_debug() {
    let line = line(1, "a call");
    let shown = format!("{:?} {:?}", line, Entry::from(line.clone()));
    assert!(shown.contains("a call"), "{shown}");
    assert!(!shown.contains(&line.as_str()[..64]) && !shown.contains("random"), "{shown}");
    let (list, _) = list_of(3);
    let root = hex::encode(list.root());
    assert_eq!(format!("{list:?}"), format!("List {{ len: 3, root: \"{root}\", .. }}"));
}

/// The proof of a case, checked against `file` with the key of the issuer.
fn check(case: &Value, key: &str, file: &[u8]) -> Result<(String, u64, u64, u64), Error> {
    let name = text(case, "name");
    let proof = Proof::read(&bytes(case, "proof")).expect(name);
    let statement = Statement::read(proof.statement()).expect(name);
    let verified = statement.verify(&vector_key(key)).expect(name);
    let listed = proof.check(&file_digest(file), &verified)?;
    Ok((listed.list.series.to_owned(), listed.list.number, listed.place, listed.size))
}

#[test]
fn proofs_show_their_file() {
    let vectors = vectors("list.json");
    for case in cases(&vectors, "accept") {
        let name = text(case, "name");
        let found = check(case, text(case, "key"), &bytes(case, "file")).expect(name);
        let expected = (
            text(case, "series").to_owned(),
            number(case, "number"),
            number(case, "place"),
            number(case, "size"),
        );
        assert_eq!(found, expected, "{name}");
        let given = bytes(case, "proof");
        let proof = Proof::read(&given).expect(name);
        let written = proof.to_string();
        assert_eq!(written.trim_end().as_bytes(), given.trim_ascii_end(), "{name}: written again");
        assert!(written.ends_with("}\n"), "{name}: one line end");

        let statement = Statement::read(proof.statement()).expect(name);
        HashOnlyProfile::default().check(&statement).expect("a service takes it as it is");
        if let Some(key) = case["service_key"].as_str() {
            assert_eq!(statement.cose().entry().as_slice(), bytes(case, "entry"), "{name}");
            let receipts = statement.cose().receipts().expect(name);
            let receipt = Receipt::read(receipts[0]).expect(name);
            let log = TrustedLog::with_key(vector_key(key));
            let _ = receipt.verify(&statement.cose().entry(), &log).expect(name);
        }
    }
}

#[test]
fn wrong_proofs_are_not_read() {
    let vectors = vectors("list.json");
    for case in cases(&vectors, "reject_proofs") {
        let error = Proof::read(&bytes(case, "proof")).expect_err(text(case, "name"));
        assert_eq!(error.category().as_str(), text(case, "error"), "{}: {error}", case["name"]);
    }
    let good = bytes(&cases(&vectors, "accept")[0], "proof");
    for before in [" ", "\n", "\u{feff}"] {
        let error = Proof::read(&[before.as_bytes(), &good].concat()).expect_err("not first");
        assert_eq!(error.category(), Category::Note, "{before:?}");
    }
    let mut full = good.trim_ascii_end().to_vec();
    let spaces = vec![b' '; list::MAX_PROOF_LEN - full.len()];
    full.splice(1..1, spaces);
    Proof::read(&full).expect("as long as a proof can be");
    let long = vec![b' '; list::MAX_PROOF_LEN + 1];
    assert_eq!(Proof::read(&long).expect_err("too long").category(), Category::Limit);
    let deep = format!("{{\"format\":{}", "[".repeat(100_000));
    assert_eq!(Proof::read(deep.as_bytes()).expect_err("no end").category(), Category::Note);
    let deep = format!("{{\"format\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(Proof::read(deep.as_bytes()).expect_err("too deep").category(), Category::Note);
}

#[test]
fn proofs_that_show_something_else_are_refused() {
    let vectors = vectors("list.json");
    for case in cases(&vectors, "reject_with_statement") {
        let error = check(case, "issuer-ed25519", &bytes(case, "file"));
        let error = error.expect_err(text(case, "name"));
        assert_eq!(error.category().as_str(), text(case, "error"), "{}: {error}", case["name"]);
    }
}

/// One bit of the file, of the line, of the path or of the statement.
#[test]
fn no_changed_bit_of_a_proof_passes() {
    let vectors = vectors("list.json");
    let case = &cases(&vectors, "accept")[1];
    let (given, content) = (bytes(case, "proof"), bytes(case, "file"));
    let key = vector_key(text(case, "key"));
    let accepted = |proof: &[u8], file: &[u8]| {
        let Ok(proof) = Proof::read(proof) else { return false };
        let Ok(statement) = Statement::read(proof.statement()) else { return false };
        let Ok(verified) = statement.verify(&key) else { return false };
        proof.check(&file_digest(file), &verified).is_ok()
    };
    assert!(accepted(&given, &content));
    let end = given.len() - 1;
    for bit in 0..end * 8 {
        let mut changed = given.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(!accepted(&changed, &content), "bit {} of byte {}", bit % 8, bit / 8);
    }
    for bit in 0..content.len() * 8 {
        let mut changed = content.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(!accepted(&given, &changed), "bit {bit} of the file");
    }
}

#[test]
fn a_list_is_signed_and_checked() {
    let (list, lines) = list_of(5);
    let (signer, key) = key_pair(Algorithm::Ed25519);
    let draft = list.draft(ISSUER, "urn:example:calls", 3, 1_798_000_000).expect("a draft");
    let unsigned = draft.key(&key).prepare(Algorithm::Ed25519).expect("a statement");
    let bytes = unsigned.finish(&signer.sign(&unsigned.to_be_signed())).expect("a statement");
    let statement = Statement::read(&bytes).expect("a statement");
    let verified = statement.verify(&key).expect("signed");
    for (place, line) in (0..).zip(&lines) {
        let proof = list.proof(place, line.clone(), bytes.clone()).expect("a proof");
        let listed = proof.check(line.digest(), &verified).expect("listed");
        assert_eq!((listed.place, listed.size), (place, 5));
        assert_eq!((listed.list.series, listed.list.number), ("urn:example:calls", 3));
        assert_eq!(listed.list.closed_at, 1_798_000_000);
        let elsewhere = list.proof((place + 1) % 5, line.clone(), bytes.clone());
        assert_eq!(elsewhere.expect_err("another place").category(), Category::Proof);
    }
    assert!(list.proof(5, lines[0].clone(), bytes).is_err(), "there is no line 5");
    for (series, number) in [("urn:example:calls", 0), ("", 1), ("urn:example:calls", u64::MAX)] {
        let draft = list.draft(ISSUER, series, number, 0);
        assert_eq!(draft.expect_err("no such number").category(), Category::Claims);
    }
}

/// LIB-940, LIB-941.
#[test]
fn a_series_says_what_is_missing_and_what_is_there_twice() {
    let (signer, key) = key_pair(Algorithm::Ed25519);
    let sign = |issuer: &str, series: &str, number: u64, size: u32| {
        let draft = list_of(size).0.draft(issuer, series, number, 1_798_000_000);
        let unsigned = draft.expect("a draft").key(&key).prepare(Algorithm::Ed25519);
        let unsigned = unsigned.expect("a statement");
        let bytes = unsigned.finish(&signer.sign(&unsigned.to_be_signed()));
        Statement::read(&bytes.expect("a statement")).expect("a statement")
    };
    let mut series = Series::new();
    assert_eq!((series.numbers(), series.missing().count()), (None, 0));
    let mut add = |statement: &Statement| {
        series.add(&statement.verify(&key).expect("signed")).map(|list| list.number)
    };
    // In any order, and the third one twice.
    for (number, size) in [(3, 3), (9, 1), (2, 2), (3, 3), (5, 5), (9, 2), (i64::MAX as u64, 0)] {
        assert_eq!(add(&sign(ISSUER, "urn:example:calls", number, size)), Ok(number));
    }
    for (issuer, name) in
        [(ISSUER, "urn:example:other"), ("https://b.example", "urn:example:calls")]
    {
        let error = add(&sign(issuer, name, 4, 1)).expect_err("another series");
        assert_eq!(error.category(), Category::Claims);
    }
    assert_eq!(series.numbers(), Some(2..=i64::MAX as u64));
    let missing: Vec<_> = series.missing().collect();
    assert_eq!(missing, [4..=4, 6..=8, 10..=i64::MAX as u64 - 1]);
    assert_eq!(series.twice().collect::<Vec<_>>(), [9]);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

    /// A second computation of the root, and every proof, with removed lines.
    #[test]
    fn any_list_has_the_root_of_its_leaves(size in 1_u32..300, removed: u64) {
        let (full, lines) = list_of(size);
        let mut leaves = Frontier::new();
        let mut list = List::new();
        for (n, line) in lines.iter().enumerate() {
            let hash: Hash = line.leaf_hash();
            leaves.push(&hash).expect("a leaf");
            let gone = removed >> (n % 64) & 1 == 1;
            let entry = if gone { Entry::Removed(hash) } else { line.clone().into() };
            prop_assert_eq!(Entry::read(&entry.to_string()), Ok(entry.clone()));
            list.push(&entry).expect("another line");
        }
        prop_assert_eq!(list.root(), leaves.root());
        prop_assert_eq!(list.head(), full.head());
        for (place, line) in (0..).zip(lines) {
            let proof = list.proof(place, line, Vec::new()).expect("a proof");
            prop_assert_eq!(Proof::read(proof.to_string().as_bytes()), Ok(proof));
        }
    }

    #[test]
    fn any_text_is_read_or_refused(text: String) {
        if let Ok(entry) = Entry::read(&text) {
            prop_assert_eq!(entry.to_string(), text.as_str());
        }
        let random = [1; 32];
        if let Ok(line) = Line::new(&random, &random, &text) {
            prop_assert_eq!(line.name(), text);
            prop_assert_eq!(Line::read(line.as_str()), Ok(line));
        }
    }
}
