// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Statements with certificates, against docs/vectors/certificates.json, which
//! OpenSSL made.

use scitt::certificate::{self, CertificatePath, KeyPurpose, PathRules, TrustAnchor};
use scitt::post_quantum::{Part, SignatureCheck};
use scitt::statement::Statement;
use scitt::{Category, Error};
use serde_json::Value;

struct Vectors(Value);

impl Vectors {
    #[allow(clippy::disallowed_methods, reason = "a test reads its vectors")]
    fn load() -> Self {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/certificates.json");
        let text = std::fs::read_to_string(path).expect("the vectors");
        Self(serde_json::from_str(&text).expect("JSON"))
    }

    fn list(&self, name: &str) -> &[Value] {
        self.0[name].as_array().expect("a list")
    }

    fn certificate(&self, name: &str) -> Vec<u8> {
        let found = self.0["certificates"][name].as_str().expect("a certificate");
        hex::decode(found).expect("hexadecimal")
    }

    fn anchor(&self, name: &str) -> TrustAnchor {
        TrustAnchor::from_der(&self.certificate(name)).expect(name)
    }

    /// The statement of a case, with its certificates put in.
    fn statement(&self, case: &Value) -> Statement {
        let mut text = String::new();
        for part in case["statement"].as_str().expect("a statement").split('<') {
            match part.split_once('>') {
                Some((name, rest)) => {
                    text.push_str(self.0["certificates"][name].as_str().expect("a certificate"));
                    text.push_str(rest);
                }
                None => text.push_str(part),
            }
        }
        Statement::read(&hex::decode(text).expect("hexadecimal")).expect("a statement")
    }

    fn case(&self, name: &str) -> &Value {
        self.list("cases").iter().find(|case| case["name"] == name).expect("the case")
    }
}

fn rules(case: &Value) -> PathRules {
    let mut rules = PathRules::default();
    rules.allow_classical = case["allow_classical"] == true;
    rules.issuer_in_certificate = case["issuer_in_certificate"] == true;
    rules.purposes = case["purposes"].as_array().map(|purposes| {
        let read = |purpose: &Value| purpose.as_str().expect("a text").parse::<KeyPurpose>();
        purposes.iter().map(|purpose| read(purpose).expect("a purpose")).collect()
    });
    rules
}

#[test]
fn each_case_has_its_verdict() {
    let vectors = Vectors::load();
    let cases = vectors.list("cases");
    assert!(cases.len() >= 98, "{} cases", cases.len());
    let mut wrong = Vec::new();
    for case in cases {
        let statement = vectors.statement(case);
        let anchors: Vec<TrustAnchor> = case["roots"]
            .as_array()
            .expect("the roots")
            .iter()
            .map(|name| vectors.anchor(name.as_str().expect("a name")))
            .collect();
        let time = case["time"].as_u64().expect("a time");
        let found = statement.verify_with_certificates(&anchors, &rules(case), time);
        let word = found.as_ref().err().map(|error| error.category().as_str());
        if word != case["error"].as_str() {
            wrong.push(format!("{} ({}): {:?}", case["name"], case["note"], found.err()));
            continue;
        }
        let Ok(verified) = found else { continue };
        let path = verified.certificate_path().expect("a path");
        assert_eq!(path.is_post_quantum(), case["post_quantum"] == true, "{}", case["name"]);
        let classical = SignatureCheck::of_statement(&verified);
        let named = classical.classical().contains(&Part::Certificates);
        assert_eq!(named, case["post_quantum"] == false, "{}", case["name"]);
        let last = path.certificates().next_back();
        assert!(anchors.iter().any(|anchor| Some(anchor.as_der()) == last), "{}", case["name"]);
        assert!(path.is_valid_at(time), "{}", case["name"]);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The rules that a category does not tell apart.
#[test]
fn a_refusal_names_the_rule() {
    let vectors = Vectors::load();
    for (name, rule) in [
        ("expired", "expired"),
        ("not-yet-valid", "not valid yet"),
        ("issuing-expired", "expired"),
        ("root-expired", "expired"),
        ("other-root", "do not lead to a trusted one"),
        ("root-of-same-name", "not signed by its issuer"),
        ("no-root", "do not lead to a trusted one"),
        ("no-ca-flag", "may not issue others"),
        ("no-basic-constraints", "may not issue others"),
        ("no-cert-sign", "key usage"),
        ("leaf-is-ca", "one that issues others"),
        ("path-length", "longer than an issuing certificate allows"),
        ("root-path-length", "longer than an issuing certificate allows"),
        ("key-usage", "key usage"),
        ("server-purpose", "other purposes"),
        ("any-purpose", "other purposes"),
        ("issuing-purpose", "other purposes"),
        ("other-purpose", "other purposes"),
        ("purpose-missing", "names no purpose"),
        ("critical", "critical extension"),
        ("issuing-critical", "critical extension"),
        ("root-not-yet-valid", "not valid yet"),
        ("dns-constraint", "has name constraints"),
        ("dns-constraint-below", "has name constraints"),
        ("uri-constraint", "has name constraints"),
        ("uri-excluded", "has name constraints"),
        ("directory-constraint", "has name constraints"),
        ("uri-excluded-name-off", "does not allow a name"),
        ("directory-constraint-name-off", "does not allow a name"),
        ("dns-constraint-broken", "does not allow a name"),
        ("usage-before-signature", "key usage"),
        ("root-purpose", "other purposes"),
        ("wrong-order", "not followed by that of its issuer"),
        ("wrong-order-3", "not followed by that of its issuer"),
        ("missing-link", "do not lead to a trusted one"),
        ("foreign", "not followed by that of its issuer"),
        ("too-many", "too many"),
        ("too-deep", "too long"),
        ("changed", "not signed by its issuer"),
        ("classical", "an algorithm that is not taken"),
        ("classical-root-alone", "an algorithm that is not taken"),
        ("ml-dsa-44", "an algorithm that is not taken"),
        ("rsa-sha1", "an algorithm that is not taken"),
        ("p256-sha512", "an algorithm that is not taken"),
        ("unbound", "nobody signed"),
    ] {
        let case = vectors.case(name);
        let roots = case["roots"].as_array().expect("the roots").iter();
        let anchors: Vec<_> =
            roots.map(|name| vectors.anchor(name.as_str().expect("a name"))).collect();
        let time = case["time"].as_u64().expect("a time");
        let error = vectors
            .statement(case)
            .verify_with_certificates(&anchors, &rules(case), time)
            .expect_err(name)
            .to_string();
        assert!(error.contains(rule), "{name}: {error}");
    }
}

#[test]
fn only_a_certificate_that_may_issue_others_is_trusted() {
    let vectors = Vectors::load();
    let category = |der: &[u8]| TrustAnchor::from_der(der).map_err(|error| error.category()).err();
    for case in vectors.list("not_roots") {
        let name = case["name"].as_str().expect("a name");
        let found = category(&vectors.certificate(name)).map(Category::as_str);
        assert_eq!(found, case["error"].as_str(), "{name}: {}", case["note"]);
    }
    let root = vectors.certificate("root");
    assert_eq!(category(&root), None, "the good one");
    assert_eq!(category(&[]), Some(Category::Chain), "nothing");
    assert_eq!(category(&root[..root.len() - 1]), Some(Category::Chain), "cut");
    assert_eq!(category(&[&root[..], &[0]].concat()), Some(Category::Chain), "one byte more");
    assert_eq!(category(&vec![0x30; 70_000]), Some(Category::Chain), "too long");
}

/// The time of registration can be later than that of the first check.
#[test]
fn a_path_tells_when_all_its_certificates_are_valid() {
    let vectors = Vectors::load();
    let chain = [vectors.certificate("leaf"), vectors.certificate("issuing")];
    let chain: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let (first, last) = (1_767_225_600, 1_798_761_600);
    let anchors = [vectors.anchor("root")];
    let path = CertificatePath::check(&chain, &anchors, &PathRules::default(), first);
    let path = path.expect("a path");
    for (time, valid) in [
        (0, false),
        (first - 1, false),
        (first, true),
        (last, true),
        (last + 1, false),
        (u64::MAX, false),
    ] {
        assert_eq!(path.is_valid_at(time), valid, "{time}");
    }
    assert_eq!(path.certificates().count(), 3, "with the root");
    assert!(path.names("https://issuer.example") && !path.names("https://issuer.example/"));
    let empty = CertificatePath::check(&[], &anchors, &PathRules::default(), first);
    assert_eq!(empty.map_err(|error| error.category()), Err(Category::Chain), "no certificate");
}

#[test]
fn a_statement_without_certificates_is_refused() {
    let vectors = Vectors::load();
    let statement = vectors.statement(vectors.case("one"));
    let key = vectors.anchor("root").key().clone();
    let error = statement.verify(&key).expect_err("the key of the root signed nothing");
    assert_eq!(error.category(), Category::Signature);

    let digest = scitt::statement::HashAlgorithm::Sha256.digest(b"content");
    let hash = scitt::statement::HashAlgorithm::Sha256;
    let draft =
        scitt::statement::Draft::hash_envelope("https://issuer.example", "s", hash, &digest);
    let unsigned = draft.and_then(|draft| draft.key(&key).prepare(scitt::key::Algorithm::MlDsa65));
    let bytes = unsigned.and_then(|unsigned| unsigned.finish(&[0; 3309])).expect("a statement");
    let error = Statement::read(&bytes)
        .expect("a statement")
        .verify_with_certificates(&[vectors.anchor("root")], &PathRules::default(), 0)
        .map(|_| ());
    assert_eq!(error.map_err(|error| error.category()), Err(Category::Chain));
}

#[test]
fn a_purpose_has_one_form() {
    for good in ["1.3.6.1.5.5.7.3.3", "2.5.29.37.0", "0.0", "2.999.1", "1.3.6.1.4.1.311.10.3.13"] {
        assert!(good.parse::<KeyPurpose>().is_ok(), "{good}");
    }
    for bad in [
        "",
        "1",
        "3.1",
        "1.40",
        "1.3.",
        ".1.3",
        "1..3",
        "1.03",
        "1.+3",
        "1.3.4294967296",
        "codeSigning",
    ] {
        assert!(bad.parse::<KeyPurpose>().is_err(), "{bad}");
    }
}

#[test]
fn certificates_are_read_from_pem() {
    use base64::Engine as _;
    let vectors = Vectors::load();
    let ders = [vectors.certificate("leaf"), vectors.certificate("issuing")];
    let block = |der: &Vec<u8>| {
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> =
            (0..text.len()).step_by(64).map(|at| &text[at..text.len().min(at + 64)]).collect();
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
    };
    let both = ders.iter().map(block).collect::<String>();
    assert_eq!(certificate::read_pem(&both), Ok(ders.to_vec()));
    let refused = |text: &str| certificate::read_pem(text).map_err(|error: Error| error.category());
    let (more, before) = (format!("{both}more"), format!("subject=x\n{both}"));
    let other = both.replace('M', "%");
    for bad in ["", &more, &before, &other, &both[..both.len() - 10]] {
        assert_eq!(refused(bad), Err(Category::Chain), "{bad}");
    }
    assert_eq!(refused(&block(&ders[0]).repeat(9)), Err(Category::Chain), "nine");
}
