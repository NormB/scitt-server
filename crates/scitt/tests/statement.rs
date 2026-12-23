// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Statements against docs/vectors/statement.json, and the rules of
//! docs/spec.md, section 3, that no vector covers.

mod common;

use common::{STATEMENT_ALGORITHMS, bytes, cases, key_pair, passes, text, vector_key, vectors};
use proptest::prelude::*;
use scitt::cbor::Value;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::statement::{
    CertificateBinding, CoseStatement, Draft, HashAlgorithm, HashOnlyProfile, ProfileError,
    Statement,
};
use scitt::{Category, tree};

const ISSUER: &str = "https://issuer.example";
const SUBJECT: &str = "urn:example:1";
const SHA256: HashAlgorithm = HashAlgorithm::Sha256;

fn envelope() -> Draft {
    Draft::hash_envelope(ISSUER, SUBJECT, SHA256, &[7; 32]).expect("a digest of 32 bytes")
}

/// `draft` with a signature that verifies under no key.
fn unsigned(draft: Draft) -> Result<Vec<u8>, Category> {
    draft
        .prepare(Algorithm::Ed25519)
        .and_then(|unsigned| unsigned.finish(&[0; 64]))
        .map_err(|error| error.category())
}

fn read(bytes: &[u8]) -> Statement {
    Statement::read(bytes).expect("a statement")
}

fn category<T>(result: Result<T, scitt::Error>) -> Option<Category> {
    result.err().map(|error| error.category())
}

#[test]
fn accepted_vectors_have_their_bytes_entry_and_verdict() {
    let (file, rsa) = (vectors("statement.json"), vectors("rsa.json"));
    for case in cases(&file, "accept").iter().chain(cases(&rsa, "accept")) {
        let name = text(case, "name");
        let statement = Statement::read(&bytes(case, "statement")).expect(name);
        let cose = statement.cose();
        let key = vector_key(text(case, "key"));
        let verified = statement.verify(&key).expect(name);
        assert_eq!(verified.entry().as_slice(), bytes(case, "entry"), "{name}: its entry");
        assert_eq!(verified.payload(), bytes(case, "payload"), "{name}: its payload");
        assert_eq!(*verified.key(), key, "{name}: its key");
        assert_eq!(verified.issuer(), statement.issuer(), "{name}: its issuer");
        assert_eq!(verified.subject(), statement.subject(), "{name}: its subject");
        assert_eq!(verified.issued_at(), statement.issued_at(), "{name}: its time");
        assert_eq!(verified.hash_envelope(), statement.hash_envelope(), "{name}: its digest");
        assert_eq!(cose.payload(), Some(bytes(case, "payload").as_slice()), "{name}: payload");
        assert_eq!(cose.registered_form(), bytes(case, "registered_form"), "{name}: form");
        assert_eq!(cose.entry().as_slice(), bytes(case, "entry"), "{name}: entry");
        let leaf = tree::leaf_hash(&cose.entry());
        assert_eq!(leaf.as_slice(), bytes(case, "leaf"), "{name}: leaf");
        let verdict = HashOnlyProfile::default().check(&statement);
        let verdict = verdict.map_or_else(ProfileError::as_str, |()| "pass");
        assert_eq!(verdict, text(case, "hash_only_profile"), "{name}: hash-only profile");
        let envelope = statement.hash_envelope();
        match name {
            "embedded-payload" => assert_eq!(envelope, Ok(None), "{name}: no envelope"),
            "digest-length" => {
                assert_eq!(category(envelope), Some(Category::Header), "{name}: no digest");
            }
            _ => assert!(matches!(envelope, Ok(Some(_))), "{name}: a digest"),
        }
        let first_level = verified.statement().cose().verify(&key).expect(name);
        assert_eq!(first_level.hash_envelope(), envelope, "{name}: at the first level");
    }
}

/// LIB-238: an `iat` in a tag is read and checked at the first level, and no
/// way leads from there to a statement that is registered.
#[test]
fn a_tagged_time_is_read_at_the_first_level_only() {
    let file = vectors("statement.json");
    let key = vector_key(text(&file, "reject_key"));
    for case in cases(&file, "accept_cose_level") {
        let name = text(case, "name");
        let bytes_of_it = bytes(case, "statement");
        let cose = CoseStatement::read(&bytes_of_it).expect(name);
        assert!(cose.has_tagged_time(), "{name}: it says so");
        let time = cose.claims().and_then(|claims| claims.get(6));
        assert_eq!(time, Some(&Value::Int(1_798_000_000)), "{name}: the time");
        assert_eq!(cose.entry().as_slice(), bytes(case, "entry"), "{name}: entry");
        assert_eq!(cose.registered_form(), bytes_of_it, "{name}: the tag stays");
        let verified = cose.verify(&key).expect(name);
        assert!(matches!(verified.hash_envelope(), Ok(Some((SHA256, _)))), "{name}: the digest");
        assert_eq!(category(Statement::try_from(cose)), Some(Category::Claims), "{name}");
        assert_eq!(category(Statement::read(&bytes_of_it)), Some(Category::Claims), "{name}");
    }
    let usual = bytes(&cases(&file, "accept")[0], "statement");
    assert!(!CoseStatement::read(&usual).expect("a statement").has_tagged_time(), "no tag");
}

/// The first level shows the claims as they are, and applies the rules of a
/// hash envelope only when the digest is asked for.
#[test]
fn the_first_level_shows_claims_and_digest() {
    let file = vectors("statement.json");
    let key = vector_key(text(&file, "reject_key"));
    let find = |list, name| {
        let mut cases = cases(&file, list).iter();
        let case = cases.find(|case| text(case, "name") == name).expect(name);
        CoseStatement::read(&bytes(case, "statement")).expect(name)
    };
    assert_eq!(find("reject", "no-claims").claims(), None, "no claims");
    let no_subject = find("reject", "no-sub");
    let claims = no_subject.claims().expect("claims");
    assert_eq!((claims.get(1), claims.get(2)), (Some(&Value::Text(ISSUER.to_owned())), None));
    let digest = |statement: &CoseStatement| {
        let verified = statement.verify(&key).expect("the signature");
        verified.hash_envelope().map(|found| found.is_some()).map_err(|error| error.category())
    };
    assert_eq!(digest(&no_subject), Ok(true), "a hash envelope");
    assert_eq!(digest(&find("accept", "embedded-payload")), Ok(false), "content");
    let both = find("reject", "hash-envelope-content-type");
    assert_eq!(digest(&both), Err(Category::Header), "two content types");
}

#[test]
fn rejected_vectors_have_their_category() {
    let (file, rsa) = (vectors("statement.json"), vectors("rsa.json"));
    let refusals = vectors("refusals.json");
    for (file, list) in [(&file, "reject"), (&rsa, "reject"), (&refusals, "statements")] {
        for case in cases(file, list) {
            let key = case["key"].as_str().unwrap_or_else(|| text(file, "reject_key"));
            let result = Statement::read(&bytes(case, "statement"))
                .and_then(|statement| passes(statement.verify(&vector_key(key))));
            let got = result.map_err(|error| error.category().as_str());
            assert_eq!(got, Err(text(case, "error")), "{}", text(case, "name"));
        }
    }
}

/// Statements that need a second look: they are accepted, some of them by one
/// level only.
#[test]
fn accepted_edge_cases_have_their_verdicts() {
    let file = vectors("refusals.json");
    for case in cases(&file, "statements_accept") {
        let name = text(case, "name");
        let statement = bytes(case, "statement");
        let key = vector_key(text(case, "key"));
        let read = Statement::read(&statement).expect(name);
        assert_eq!(passes(read.verify(&key)), Ok(()), "{name}: signature");
        let verdict = HashOnlyProfile::default().check(&read);
        let verdict = verdict.map_or_else(ProfileError::as_str, |()| "pass");
        assert_eq!(verdict, text(case, "hash_only_profile"), "{name}: hash-only profile");
        let first_level = CoseStatement::read(&statement);
        let got = first_level.map_or_else(|error| error.category().as_str(), |_| "accept");
        assert_eq!(got, case["cose_level"].as_str().unwrap_or("accept"), "{name}: first level");
    }
    let case = cases(&file, "statements").iter().find(|case| text(case, "name") == "detached");
    let case = case.expect("the case");
    let detached = read(&bytes(case, "statement"));
    assert_eq!(detached.cose().entry().as_slice(), bytes(case, "entry"), "another entry");
}

#[test]
fn hash_algorithms_have_their_registered_numbers() {
    let hashes = [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];
    assert_eq!(hashes.map(HashAlgorithm::number), [-16, -43, -44], "the IANA registry");
    for hash in hashes {
        assert_eq!(HashAlgorithm::from_number(hash.number()), Some(hash), "{hash:?}");
        assert_eq!(hash.digest(b"").len(), hash.digest_len(), "{hash:?}: length");
        let mut state = hash.hasher();
        for part in [&b"in "[..], b"", b"parts"] {
            state.update(part);
        }
        assert_eq!(state.finish(), hash.digest(b"in parts"), "{hash:?}: in parts");
        assert_eq!(format!("{:?}", hash.hasher()), format!("Hasher({hash:?})"), "shown");
    }
}

/// The bytes to sign, and the statement with the vector's signature, are the
/// vector's.
#[test]
fn written_statements_are_those_of_the_vectors() {
    let file = vectors("statement.json");
    let find = |name| cases(&file, "accept").iter().find(|case| text(case, "name") == name);
    let digest = SHA256.digest(&bytes(&file, "preimage"));
    let base = || {
        Draft::hash_envelope(ISSUER, "urn:example:artifact:1", SHA256, &digest)
            .expect("a digest of 32 bytes")
            .issued_at(1_798_000_000)
            .preimage_content_type("text/plain")
    };
    let (ed25519, p256) = (vector_key("issuer-ed25519"), vector_key("issuer-p256"));
    let two = read(&bytes(find("es256-x5chain-2").expect("the case"), "statement"));
    let chain: Vec<Vec<u8>> = two.certificates().iter().map(|cert| cert.to_vec()).collect();
    assert_eq!(chain.len(), 2, "the case has two certificates");
    let sha512 = HashAlgorithm::Sha512;
    let long = sha512.digest(&bytes(&file, "preimage"));
    let long = Draft::hash_envelope(ISSUER, "urn:example:artifact:1", sha512, &long);
    for (name, draft, algorithm) in [
        ("ed25519-kid", base().key(&ed25519), Algorithm::Ed25519),
        ("es256-kid", base().key(&p256), Algorithm::Es256),
        ("es256-x5chain-1", base().certificates(chain[..1].to_vec()), Algorithm::Es256),
        ("es256-x5chain-2", base().certificates(chain).certificate_hash(), Algorithm::Es256),
        (
            "sha512-digest",
            long.expect("64 bytes")
                .issued_at(1_798_000_000)
                .preimage_content_type("text/plain")
                .key(&ed25519),
            Algorithm::Ed25519,
        ),
        (
            "embedded-payload",
            Draft::with_content(
                ISSUER,
                "urn:example:artifact:1",
                "application/json",
                b"{\"a\":1}".to_vec(),
            )
            .expect("an issuer and a subject")
            .issued_at(1_798_000_000)
            .key(&ed25519),
            Algorithm::Ed25519,
        ),
    ] {
        let case = find(name).expect(name);
        let unsigned = draft.prepare(algorithm).expect(name);
        assert_eq!(
            hex::encode(unsigned.to_be_signed()),
            text(case, "to_be_signed"),
            "{name}: bytes to sign"
        );
        let statement = bytes(case, "statement");
        let signature = &statement[statement.len() - 64..];
        assert_eq!(unsigned.finish(signature), Ok(statement.clone()), "{name}: statement");
    }
}

#[test]
fn every_algorithm_signs_and_verifies_with_its_own_keys_only() {
    let pairs = STATEMENT_ALGORITHMS.map(|algorithm| (algorithm, key_pair(algorithm)));
    for (algorithm, (signer, key)) in &pairs {
        let unsigned = envelope().key(key).prepare(*algorithm).expect("a statement");
        let signature = signer.sign(&unsigned.to_be_signed());
        let statement = read(&unsigned.finish(&signature).expect("the length of the algorithm"));
        assert_eq!(statement.cose().algorithm_number(), algorithm.number(), "{algorithm:?}");
        assert_eq!(passes(statement.verify(key)), Ok(()), "{algorithm:?}");
        assert_eq!(statement.key_id(), Some(key.thumbprint().as_slice()), "{algorithm:?}: kid");
        for (other, (_, other_key)) in &pairs {
            if other == algorithm {
                continue;
            }
            let expected = if other.key_type() == algorithm.key_type() {
                Category::Signature
            } else {
                Category::Key
            };
            assert_eq!(
                category(statement.cose().verify(other_key)),
                Some(expected),
                "{algorithm:?} statement, {other:?} key"
            );
        }
        let short = if algorithm.key_type() == KeyType::Rsa { 255 } else { signature.len() - 1 };
        let short = &signature[..short];
        assert_eq!(category(unsigned.finish(short)), Some(Category::Signature), "a cut one");
        // The DER form of an ECDSA signature is longer. RSA keys differ in length, up to 1024.
        let more = if algorithm.key_type() == KeyType::Rsa { 1025 - signature.len() } else { 6 };
        let long = [&signature[..], &vec![0; more]].concat();
        assert_eq!(category(unsigned.finish(&long)), Some(Category::Signature), "a longer one");
    }
}

#[test]
fn what_is_written_is_read_back() {
    let bytes = unsigned(
        envelope()
            .key_id(b"a key")
            .certificates(vec![vec![1], vec![2]])
            .certificate_hash()
            .issued_at(-77)
            .statement_type("application/example+cose")
            .preimage_content_type(scitt::statement::ContentType::Format(50))
            .payload_location("https://issuer.example/1"),
    );
    let statement = read(&bytes.expect("a statement"));
    assert_eq!(statement.issuer(), ISSUER, "issuer");
    assert_eq!(statement.subject(), SUBJECT, "subject");
    assert_eq!(statement.issued_at(), Some(-77), "time");
    assert_eq!(statement.key_id(), Some(&b"a key"[..]), "kid");
    assert_eq!(statement.certificates(), [&[1][..], &[2]], "certificates");
    assert_eq!(statement.hash_envelope(), Ok(Some((SHA256, &[7; 32][..]))), "digest");
    assert_eq!(statement.claims().len(), 3, "claims");
    let header = |label| statement.cose().protected().get(label);
    assert_eq!(header(16), Some(&Value::Text("application/example+cose".to_owned())), "typ");
    assert_eq!(header(259), Some(&Value::Int(50)), "preimage content type");
    assert_eq!(header(260), Some(&Value::Text("https://issuer.example/1".into())), "location");
    assert!(header(34).is_some(), "certificate hash");
    assert!(statement.cose().unprotected().is_empty(), "nothing is unprotected");
}

#[test]
fn a_draft_that_breaks_a_rule_is_refused() {
    let hash = |hash, len| category(Draft::hash_envelope(ISSUER, SUBJECT, hash, &vec![0; len]));
    for (algorithm, len) in [(SHA256, 32), (HashAlgorithm::Sha384, 48), (HashAlgorithm::Sha512, 64)]
    {
        assert_eq!(hash(algorithm, len), None, "{algorithm:?} with {len} bytes");
        assert_eq!(hash(algorithm, len - 1), Some(Category::Header), "{algorithm:?}, one less");
        assert_eq!(hash(algorithm, len + 1), Some(Category::Header), "{algorithm:?}, one more");
    }
    let named = |issuer: &str, subject: &str| {
        Draft::hash_envelope(issuer, subject, SHA256, &[0; 32])
            .map_err(|error| error.category())
            .and_then(|draft| unsigned(draft.certificates(vec![vec![1]])))
            .map(|_| ())
    };
    assert_eq!(named("", SUBJECT), Err(Category::Claims), "no issuer");
    assert_eq!(named(ISSUER, ""), Err(Category::Claims), "no subject");
    for uri in ["https://a.example/%C3%BC?q=1#f", "a+b.c-d:x", "urn:x:y"] {
        assert_eq!(named(uri, SUBJECT), Ok(()), "{uri} is a URI");
    }
    for other in [
        "issuer",
        ":x",
        "1http://x",
        "https:",
        "https://a b",
        "ht_tp://x",
        "x:%",
        "x:%4",
        "x:%zz",
        "x:\u{fc}",
        "x:<y>",
    ] {
        assert_eq!(named(other, SUBJECT), Err(Category::Claims), "{other} is not a URI");
        let draft = Draft::hash_envelope(other, SUBJECT, SHA256, &[0; 32]).expect("not empty");
        assert!(unsigned(draft.key_id(b"1")).is_ok(), "{other} is an issuer without certificate");
    }
    let uri = |chars: usize| format!("x:{}", "y".repeat(chars - 2));
    assert_eq!(named(&uri(8192), SUBJECT), Ok(()), "a URI of 8192 characters");
    assert_eq!(named(&uri(8193), SUBJECT), Err(Category::Claims), "a URI of 8193 characters");

    for only_read in [Algorithm::Ps384, Algorithm::Ps512] {
        let refused = envelope().key_id(b"1").prepare(only_read);
        assert_eq!(category(refused), Some(Category::Unsupported), "{only_read:?}");
    }
    let deprecated = envelope().key_id(b"1").prepare(Algorithm::EdDsa);
    assert_eq!(category(deprecated), Some(Category::Unsupported), "EdDSA, -8");
    assert_eq!(unsigned(envelope()), Err(Category::Header), "no way to find the key");
    let no_chain = envelope().key_id(b"1").certificate_hash();
    assert_eq!(unsigned(no_chain), Err(Category::Header), "the hash of no certificate");
    let content = || Draft::with_content(ISSUER, SUBJECT, "text/plain", vec![]).expect("names");
    let content = || content().key_id(b"1");
    assert!(unsigned(content()).is_ok(), "content");
    let located = content().payload_location("https://issuer.example/1");
    assert_eq!(unsigned(located), Err(Category::Header), "content has no payload location");
    let typed = content().preimage_content_type("text/plain");
    assert_eq!(unsigned(typed), Err(Category::Header), "content has no preimage");
}

/// A statement from its parts, as bytes in hexadecimal.
fn from_parts(protected: &str, unprotected: &str, payload: &str) -> Vec<u8> {
    let protected = hex::decode(protected).expect("hexadecimal");
    assert!((24..256).contains(&protected.len()), "the length has one byte");
    let head = [0xd2, 0x84, 0x58, u8::try_from(protected.len()).expect("one byte")];
    let rest = hex::decode(format!("{unprotected}{payload}4100")).expect("hexadecimal");
    [&head[..], &protected, &rest].concat()
}

/// `alg` -19, `kid`, and claims with an issuer and a subject; more labels can
/// follow. The first byte says how many there are.
fn protected(count: u8, more: &str) -> String {
    format!("{:02x}0132044131 0fa20163613a62026162{more}", 0xa0 + count).replace(' ', "")
}

#[test]
fn wrong_headers_are_refused() {
    let read = |protected: &str, unprotected: &str| {
        category(Statement::read(&from_parts(protected, unprotected, "f6")))
    };
    // Label 99 with a text of 64 characters.
    let pad = &format!("18637840{}", "61".repeat(64));
    assert_eq!(read(&protected(4, pad), "a0"), None, "the parts make a statement");
    for (what, more, expected) in [
        ("content type as bytes", "0340", Category::Header),
        ("a negative content type", "0320", Category::Header),
        ("typ as bytes", "1040", Category::Header),
        ("x5t as bytes", "182240", Category::Header),
        ("x5t with one part", "1822812f", Category::Header),
        ("x5t with a short SHA-256", "1822822f4100", Category::Header),
        ("x5t with a short SHA-384", "182282382a4100", Category::Header),
        ("x5t with a short SHA-512", "182282382b4100", Category::Header),
        ("the tree of a receipt", "19018b01", Category::Header),
        ("the proofs of a receipt", "19018ca0", Category::Header),
        ("x5chain as text", "18216161", Category::Header),
        ("x5chain as an empty array", "182180", Category::Header),
        ("x5chain with a text", "182182410161 61", Category::Header),
        ("payload-hash-alg as text", "1901026161", Category::Header),
        ("payload-location alone", "1901046161", Category::Header),
        ("crit as an integer", "0201", Category::Critical),
        ("crit without labels", "0280", Category::Critical),
        ("crit with a text", "02816161", Category::Critical),
        ("crit with itself", "028102", Category::Critical),
        ("crit with a label twelve times", "028c010101010101010101010101", Category::Critical),
    ] {
        let more = format!("{pad}{more}").replace(' ', "");
        assert_eq!(read(&protected(5, &more), "a0"), Some(expected), "{what}");
    }
    let crit = protected(5, &format!("{pad}0282010f"));
    assert_eq!(read(&crit, "a0"), None, "crit with alg and claims");
    // The first level checks no claims, so it cannot satisfy that crit.
    let first = |more: &str| {
        let bytes = from_parts(&protected(5, &format!("{pad}{more}")), "a0", "f6");
        category(CoseStatement::read(&bytes))
    };
    assert_eq!(first("0282010f"), Some(Category::Critical), "first level: crit with claims");
    assert_eq!(first("028101"), None, "first level: crit with alg");
    assert_eq!(first("0281190102"), Some(Category::Critical), "first level: crit with 258");
    for (what, unprotected, expected) in [
        ("crit", "a1028101", Category::Critical),
        ("kid", "a1044131", Category::Header),
        ("preimage content type", "a119010301", Category::Header),
        ("payload location", "a11901046161", Category::Header),
        ("the tree of a receipt", "a119018b01", Category::Header),
        ("the proofs of a receipt", "a119018ca0", Category::Header),
        ("x5chain of one in an array", "a1182181 4101", Category::Header),
    ] {
        let unprotected = unprotected.replace(' ', "");
        assert_eq!(read(&protected(4, pad), &unprotected), Some(expected), "unprotected {what}");
    }
    for (what, claims) in [
        ("an array", "0f80"),
        ("an empty issuer", "0fa2016002 6162"),
        ("an issuer in bytes", "0fa20141610 26162"),
        ("a time as text", "0fa3016161026162066161"),
    ] {
        let protected = format!("a4013204 4131{claims}{pad}").replace(' ', "");
        assert_eq!(read(&protected, "a0"), Some(Category::Claims), "claims: {what}");
    }
}

/// What is only in the unprotected header is not signed, and does not stand
/// in for what is missing in the protected one.
#[test]
fn a_header_that_is_only_unprotected_does_not_count() {
    let read = |protected: &str, unprotected: &str| {
        let pad = format!("18637840{}", "61".repeat(64));
        category(Statement::read(&from_parts(&format!("{protected}{pad}"), unprotected, "f6")))
    };
    let claims = "0fa20163613a62026162";
    assert_eq!(read(&format!("a401320441 31{claims}").replace(' ', ""), "a0"), None, "whole");
    let got = read(&format!("a3044131{claims}"), "a10132");
    assert_eq!(got, Some(Category::Header), "alg");
    let got = read("a30132044131", &format!("a1{claims}"));
    assert_eq!(got, Some(Category::Claims), "claims");
    let got = read(&format!("a30132{claims}"), "a1044131");
    assert_eq!(got, Some(Category::Header), "kid");
    let got = read(&format!("a30132{claims}"), "a118214131");
    assert_eq!(got, Some(Category::Header), "x5chain");
}

/// The certificates and `x5t` belong together for each hash the crate has.
#[test]
fn a_certificate_hash_is_compared_for_every_hash() {
    let certificate = [0x30; 5];
    let with = |number: &str, hash: &[u8], in_protected: bool| {
        let len = u8::try_from(hash.len()).expect("short");
        let head = if len < 24 { format!("{:02x}", 0x40 + len) } else { format!("58{len:02x}") };
        let x5t = format!("182282{number}{head}{}", hex::encode(hash));
        let chain = format!("182145{}", hex::encode(certificate));
        let (more, unprotected) = if in_protected {
            (format!("{chain}{x5t}"), "a0".to_owned())
        } else {
            (format!("044131{x5t}"), format!("a1{chain}"))
        };
        let claims = "0fa20163613a62026162";
        let protected = format!("a40132{claims}{more}");
        let read = Statement::read(&from_parts(&protected, &unprotected, "f6"));
        read.map(|statement| statement.certificate_binding()).map_err(|error| error.category())
    };
    let hashes = [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];
    for (hash, number) in hashes.into_iter().zip(["2f", "382a", "382b"]) {
        let good = hash.digest(&certificate);
        let mut wrong = good.clone();
        wrong[0] ^= 1;
        let signed = Ok(Some(CertificateBinding::Signed));
        assert_eq!(with(number, &good, true), signed, "{hash:?}: signed chain");
        let bound = Ok(Some(CertificateBinding::Hash));
        assert_eq!(with(number, &good, false), bound, "{hash:?}: chain bound by its hash");
        for in_protected in [true, false] {
            let got = with(number, &wrong, in_protected);
            assert_eq!(got, Err(Category::Header), "{hash:?}: another certificate");
        }
    }
    // SHA-256 cut to 64 bits, -15: nothing here compares it.
    let cut = HashAlgorithm::Sha256.digest(&certificate)[..8].to_vec();
    assert_eq!(with("2e", &cut, true), Err(Category::Unsupported), "an unknown hash");
    let pad = format!("18637840{}", "61".repeat(64));
    let unbound = from_parts(&protected(4, &pad), &format!("a1182145{}", "30".repeat(5)), "f6");
    let unbound = read(&unbound).certificate_binding();
    assert_eq!(unbound, Some(CertificateBinding::None), "an unprotected chain alone");
    let none = read(&from_parts(&protected(4, &pad), "a0", "f6")).certificate_binding();
    assert_eq!(none, None, "no certificates");
}

/// A receipt with its root attached has the bytes of a statement that the log
/// signed about a subject that somebody else chose.
#[test]
fn a_receipt_is_no_statement() {
    let receipts = vectors("receipt.json");
    let case = cases(&receipts, "accept").iter().find(|case| text(case, "name") == "es256");
    let case = case.expect("the case");
    let receipt = bytes(case, "receipt");
    // The payload is the null before the signature of 64 bytes.
    let at = receipt.len() - 67;
    assert_eq!(receipt[at], 0xf6, "the detached payload");
    let root = [&[0x58, 32][..], &bytes(case, "root")].concat();
    let attached = [&receipt[..at], &root, &receipt[at + 1..]].concat();
    let sign1 = CoseStatement::read(&attached).expect("a COSE_Sign1");
    let key = vector_key(text(case, "key"));
    assert_eq!(passes(sign1.verify(&key)), Ok(()), "the log's signature holds for it");
    assert_eq!(category(Statement::read(&attached)), Some(Category::Header), "no statement");
}

#[test]
fn parts_of_the_wrong_kind_are_refused() {
    for (what, bytes) in [
        ("not an array", "d2a0"),
        ("three parts", "d28343a10126a040"),
        ("five parts", "d28543a10126a0404040"),
        ("a map as the protected header", "d284a10126a04040"),
        ("an unprotected header in bytes", "d28443a1012640 4040"),
        ("a text as the payload", "d28443a10126a06040"),
        ("null as the signature", "d28443a10126a040f6"),
        ("an array in the protected header", "d2844180a04040"),
        ("an empty protected header", "d28440a04040"),
        ("alg as text", "d28444a1016161a04040"),
    ] {
        let bytes = hex::decode(bytes.replace(' ', "")).expect("hexadecimal");
        assert_eq!(category(CoseStatement::read(&bytes)), Some(Category::Header), "{what}");
    }
    let least = hex::decode("d28443a10126a04040").expect("hexadecimal");
    assert_eq!(category(CoseStatement::read(&least)), None, "enough for the first level");
    assert_eq!(category(Statement::read(&least)), Some(Category::Claims), "not for the second");
    let unknown = hex::decode("d28445a1013903e6a04040").expect("hexadecimal");
    let unknown = CoseStatement::read(&unknown).expect("an unknown algorithm can be read");
    assert_eq!(unknown.algorithm_number(), -999, "its number is shown");
    let key = vector_key("issuer-p256");
    assert_eq!(category(unknown.verify(&key)), Some(Category::Unsupported), "but not checked");
}

#[test]
fn a_payload_kept_apart_is_given_for_the_check() {
    let (signer, key) = key_pair(Algorithm::Es256);
    let unsigned = envelope().key(&key).prepare(Algorithm::Es256).expect("a statement");
    let with = unsigned.finish(&signer.sign(&unsigned.to_be_signed())).expect("a signature");
    // The same statement with null for the payload.
    let payload = with.windows(34).position(|part| part == [&[0x58, 32][..], &[7; 32]].concat());
    let payload = payload.expect("the payload is there");
    let apart = [&with[..payload], &[0xf6], &with[payload + 34..]].concat();
    let (with, apart) = (read(&with), read(&apart));
    assert_eq!(apart.cose().payload(), None, "the payload is not in it");
    assert_eq!(passes(apart.verify_detached(&key, &[7; 32])), Ok(()), "with the payload");
    let payload = [7; 32];
    let verified = apart.verify_detached(&key, &payload).expect("the payload");
    assert_eq!(verified.algorithm(), Algorithm::Es256, "its algorithm");
    assert_eq!(verified.hash_envelope(), Ok(Some((SHA256, &payload[..]))), "its digest");
    assert_eq!(category(apart.hash_envelope()), Some(Category::Header), "without the payload");
    let wrong = apart.cose().verify_detached(&key, &[8; 32]);
    assert_eq!(category(wrong), Some(Category::Signature), "with another payload");
    assert_eq!(category(apart.cose().verify(&key)), Some(Category::Header), "without it");
    let twice = with.cose().verify_detached(&key, &[7; 32]);
    assert_eq!(category(twice), Some(Category::Header), "a payload for one that has it");
    assert_eq!(read(&apart.cose().registered_form()), apart, "null stays null in the log");
    assert_ne!(with.cose().entry(), apart.cose().entry(), "they are two entries");
    let missing = HashOnlyProfile::default().check(&apart);
    assert_eq!(missing, Err(ProfileError::PayloadMissing), "the profile needs the payload");
}

/// (r, n - s) verifies where (r, s) does, and is another entry.
#[test]
fn the_second_form_of_an_ecdsa_signature_is_another_entry() {
    const N: [u8; 32] =
        hex_literal::hex!("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let file = vectors("statement.json");
    let case = cases(&file, "accept").iter().find(|case| text(case, "name") == "es256-kid");
    let mut bytes = bytes(case.expect("the case"), "statement");
    let first = read(&bytes);
    let at = bytes.len() - 32;
    let mut borrow = 0;
    for (byte, n) in bytes[at..].iter_mut().zip(N).rev() {
        let difference = i16::from(n) - i16::from(*byte) - borrow;
        borrow = i16::from(difference < 0);
        *byte = u8::try_from(difference.rem_euclid(256)).expect("one byte");
    }
    let second = read(&bytes);
    let key = vector_key("issuer-p256");
    assert_eq!(passes(first.verify(&key)), Ok(()), "(r, s)");
    assert_eq!(passes(second.verify(&key)), Ok(()), "(r, n - s)");
    assert_ne!(first.cose().entry(), second.cose().entry(), "two entries");
}

#[test]
fn a_statement_over_the_limit_is_refused() {
    let content = |len| {
        let draft = Draft::with_content(ISSUER, SUBJECT, "text/plain", vec![0; len]);
        unsigned(draft.expect("names").key_id(b"1")).expect("a statement")
    };
    let rest = content(60_000).len() - 60_000;
    let longest = content(scitt::statement::MAX_LEN - rest);
    assert_eq!(longest.len(), 65_536, "a statement of the longest length");
    assert_eq!(category(Statement::read(&longest)), None, "65,536 bytes");
    let longer = content(65_537 - rest);
    assert_eq!(category(Statement::read(&longer)), Some(Category::Limit), "65,537 bytes");
    assert!(CoseStatement::read_within(&longer, 65_537).is_ok(), "with another limit");
}

#[test]
fn the_limits_of_the_hash_only_profile() {
    let profile = HashOnlyProfile::default();
    let check = |draft: Draft| profile.check(&read(&unsigned(draft).expect("a statement")));
    let named = |issuer: &str, subject: &str| {
        let draft = Draft::hash_envelope(issuer, subject, SHA256, &[0; 32]);
        check(draft.expect("names").key_id(b"1"))
    };
    // Characters, not bytes, count.
    let long = |chars| "\u{fc}".repeat(chars);
    assert_eq!(named(&long(512), &long(256)), Ok(()), "the longest names");
    assert_eq!(named(&long(513), "s"), Err(ProfileError::ClaimLength), "a longer issuer");
    assert_eq!(named("i", &long(257)), Err(ProfileError::ClaimLength), "a longer subject");
    for control in ["\0", "\n", "\u{7f}", "\u{9f}"] {
        assert_eq!(named(control, "s"), Err(ProfileError::ClaimCharacter), "{control:?} issuer");
        assert_eq!(named("i", control), Err(ProfileError::ClaimCharacter), "{control:?} subject");
    }
    let base = || envelope().key_id(b"1");
    let long = |chars| "x".repeat(chars);
    let too_long = Err(ProfileError::HeaderLength);
    assert_eq!(check(base().statement_type(long(127).as_str())), Ok(()), "typ of 127");
    assert_eq!(check(base().statement_type(long(128).as_str())), too_long, "typ of 128");
    let typed = |chars| base().preimage_content_type(long(chars).as_str());
    assert_eq!(check(typed(127)), Ok(()), "content type of 127");
    assert_eq!(check(typed(128)), too_long, "content type of 128");
    assert_eq!(check(envelope().key_id(&[0; 64])), Ok(()), "kid of 64");
    assert_eq!(check(envelope().key_id(&[0; 65])), too_long, "kid of 65");
    let chain = |count| envelope().certificates(vec![vec![0; 2000]; count]);
    assert_eq!(check(chain(4)), Ok(()), "4 certificates");
    assert_eq!(check(chain(5)), Err(ProfileError::Certificates), "5 certificates");
    let length = |size: usize| {
        let bytes = unsigned(envelope().certificates(vec![vec![0; size]])).expect("a statement");
        (bytes.len(), profile.check(&read(&bytes)))
    };
    let (rest, _) = length(40_000);
    let largest = 49_152 - (rest - 40_000);
    assert_eq!(length(largest), (49_152, Ok(())), "the longest statement");
    let longer = (49_153, Err(ProfileError::StatementLength));
    assert_eq!(length(largest + 1), longer, "a longer statement");

    let header = |label, value| {
        let bytes = unsigned(base()).expect("a statement");
        // The empty unprotected header is the byte before the payload.
        let at = bytes.windows(3).position(|part| part == [0xa0, 0x58, 32]).expect("a0");
        let map = [&[0xa1][..], label, value].concat();
        profile.check(&read(&[&bytes[..at], &map, &bytes[at + 1..]].concat()))
    };
    assert_eq!(header(b"\x19\x01\x8a", b"\x81\x40"), Ok(()), "receipts");
    let refused = Err(ProfileError::UnprotectedNotAllowed);
    assert_eq!(header(b"\x18\x63", b"\x00"), refused, "another unprotected header");
    assert_eq!(header(b"\x61a", b"\x00"), refused, "an unprotected header with a name");

    // A certificate hash that nobody compares has room for anything.
    let hidden = |hash: &str| {
        let claims = "0fa20163613a62026162";
        let more = format!("044131{claims}18228{hash}1901022f");
        let protected = hex::decode(format!("a50132{more}")).expect("hexadecimal");
        let len = u8::try_from(protected.len()).expect("short");
        let head = [&[0xd2, 0x84, 0x58, len][..], &protected, &[0xa0, 0x58, 32]].concat();
        profile.check(&read(&[&head[..], &[7; 32], &[0x41, 0]].concat()))
    };
    let sha256 = format!("22f5820{}", "00".repeat(32));
    assert_eq!(hidden(&sha256), Ok(()), "x5t with SHA-256");
    let named = format!("261785820{}", "20".repeat(32));
    assert_eq!(hidden(&named), Err(ProfileError::HashAlgorithm), "x5t with a hash named x");

    // SHA-1 in place of SHA-256.
    let mut other = unsigned(base()).expect("a statement");
    let at = other.windows(4).position(|part| part == [0x19, 0x01, 0x02, 0x2f]).expect("258");
    other[at + 3] = 0x2d;
    assert_eq!(profile.check(&read(&other)), Err(ProfileError::HashAlgorithm), "SHA-1");
    assert_eq!(category(read(&other).hash_envelope()), Some(Category::Unsupported), "SHA-1");
}

#[test]
fn an_error_says_the_rule_and_nothing_of_the_input() {
    let error = Statement::read(b"\xa1\x66secret\x00").expect_err("not a statement");
    assert_eq!(error.to_string(), "encoding: the tag around the item is missing", "the text");
    let key = PublicKey::from_pem("secret").expect_err("not a key");
    assert_eq!(key.to_string(), "key: the text is not one PEM block of a public key", "the text");
    assert_eq!(ProfileError::PayloadMissing.to_string(), "payload-missing", "the reason word");
    let raw = PublicKey::from_raw(KeyType::Ed25519, b"secret").expect_err("not a key");
    assert_eq!(raw.category(), Category::Key, "the category");
}

proptest! {
    /// Any one changed bit makes a signed statement fail.
    #[test]
    fn a_changed_statement_does_not_verify(at in any::<prop::sample::Index>(), bit in 0_u8..8) {
        let file = vectors("statement.json");
        let case = &cases(&file, "accept")[0];
        let key = vector_key(text(case, "key"));
        let mut bytes = bytes(case, "statement");
        let at = at.index(bytes.len());
        bytes[at] ^= 1_u8 << bit;
        let result = CoseStatement::read(&bytes).and_then(|statement| passes(statement.verify(&key)));
        prop_assert!(result.is_err(), "bit {} of byte {}", bit, at);
    }

    #[test]
    fn no_input_panics(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Statement::read(&bytes);
        let _ = PublicKey::from_cose_key(&bytes);
        let _ = PublicKey::from_spki(&bytes);
    }
}
