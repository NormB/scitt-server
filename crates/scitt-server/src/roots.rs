// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The certificates that a row of the policy trusts, and what they let in.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use scitt::Category;
use scitt::certificate::{self, CertificatePath, KeyPurpose, PathRules, TrustAnchor};
use scitt::key::PublicKey;
use scitt::statement::{HashAlgorithm, Statement};

use crate::policy::{hex, is_ml_dsa};
use crate::{Error, Refusal};

/// The most certificates that one issuer can have.
const MAX_ROOTS: usize = 16;

/// The certificate as the table of the policy has it.
pub(crate) fn write(root: &TrustAnchor) -> String {
    STANDARD.encode(root.as_der())
}

/// Whether `text`, from the table of a policy, has the SHA-256 `id`.
pub(crate) fn is(text: &str, id: &str) -> bool {
    STANDARD.decode(text).is_ok_and(|der| hex(&HashAlgorithm::Sha256.digest(&der)) == id)
}

/// The certificates that a policy trusts, once each. The rows name them by their
/// SHA-256, so that a thousand issuers under one root cost its size once.
#[derive(Debug, Default)]
pub(crate) struct Table(HashMap<String, TrustAnchor>);

impl Table {
    /// Reads the member `trusted_certificates`.
    pub(crate) fn read(texts: &[String]) -> Result<Self, Error> {
        let mut table = HashMap::with_capacity(texts.len());
        for text in texts {
            let der = STANDARD.decode(text);
            let der = der.map_err(|_| refused("a trusted certificate is not in base64"))?;
            let anchor = TrustAnchor::from_der(&der)
                .map_err(|error| Error::from(error).within("policy: a trusted certificate"))?;
            if table.insert(hex(&anchor.fingerprint()), anchor).is_some() {
                return Err(refused("a trusted certificate is there twice"));
            }
        }
        Ok(Self(table))
    }
}

fn refused(text: &str) -> Error {
    Error::new(format!("policy: {text}"))
}

/// Those of one issuer, with the rules for the paths to them.
#[derive(Debug)]
pub(crate) struct Roots {
    anchors: Vec<TrustAnchor>,
    rules: PathRules,
    /// As the policy has them.
    purposes: Option<Vec<String>>,
}

impl Roots {
    /// Reads the members `roots`, `name_in_certificate` and `purposes` of a row.
    /// `classical`: the row lets the issuer sign without ML-DSA.
    pub(crate) fn read(
        table: &Table,
        roots: &[String],
        name_in_certificate: bool,
        purposes: Option<&[String]>,
        classical: bool,
    ) -> Result<Self, Error> {
        if roots.len() > MAX_ROOTS {
            return Err(refused("an issuer has more than 16 roots"));
        }
        let mut rules = PathRules::default();
        rules.allow_classical = classical;
        rules.issuer_in_certificate = name_in_certificate;
        if let Some(texts) = purposes {
            if roots.is_empty() {
                return Err(refused("an issuer has purposes and no roots"));
            }
            if texts.is_empty() || (1..texts.len()).any(|at| texts[..at].contains(&texts[at])) {
                return Err(refused("the purposes of an issuer are empty, or one is there twice"));
            }
            let read = texts.iter().map(|text| text.parse::<KeyPurpose>());
            rules.purposes = Some(read.collect::<Result<_, _>>()?);
        }
        let mut anchors: Vec<TrustAnchor> = Vec::with_capacity(roots.len());
        for (at, root) in roots.iter().enumerate() {
            let anchor = table.0.get(root).ok_or_else(|| {
                refused("a root is not the SHA-256 of one of the trusted certificates")
            })?;
            if roots[..at].contains(root) {
                return Err(refused("an issuer has a root twice"));
            }
            if !classical && !is_ml_dsa(anchor.key()) {
                return Err(refused(
                    "a root has a classical key, and the issuer has no classical algorithm",
                ));
            }
            // It could never let anybody in.
            rules
                .check_anchor(anchor)
                .map_err(|error| Error::from(error).within("policy: a root of an issuer"))?;
            anchors.push(anchor.clone());
        }
        Ok(Self { anchors, rules, purposes: purposes.map(<[String]>::to_vec) })
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// The path of the certificates in `statement`, if it leads here and its
    /// first key signed the statement. That key is `named`, if the `kid` names one
    /// of the issuer.
    pub(crate) fn check(
        &self,
        statement: &Statement,
        named: Option<&PublicKey>,
        time: u64,
    ) -> Result<CertificatePath, Refusal> {
        let first = statement.certificates().first().map(|first| certificate::key(first));
        if named.is_some_and(|named| !matches!(&first, Some(Ok(key)) if key == named)) {
            let detail = "key: the kid names another key than that of the certificate";
            return Err(Refusal::rejected(detail));
        }
        let verified = statement.verify_with_certificates(&self.anchors, &self.rules, time);
        let verified = verified.map_err(|error| refusal(&error))?;
        verified
            .certificate_path()
            .cloned()
            .ok_or_else(|| Refusal::rejected("chain: the statement has no certificates"))
    }

    /// Lines for the operator who is about to sign the policy.
    pub(crate) fn summary(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for root in &self.anchors {
            lines.push(format!(
                "    certificates under the one with SHA-256 {}",
                hex(&root.fingerprint())
            ));
            if !is_ml_dsa(root.key()) {
                lines.push("      CLASSICAL: it signs without ML-DSA".to_owned());
            }
        }
        if !self.is_empty() && !self.rules.issuer_in_certificate {
            lines.push(
                "    ANY CERTIFICATE under these may sign as this issuer: its name is not compared"
                    .to_owned(),
            );
        }
        if let Some(purposes) = &self.purposes {
            lines.push(format!("    only certificates for the purposes {}", purposes.join(", ")));
        }
        lines
    }
}

/// What a statement is told whose signature or certificates are not good.
pub(crate) fn refusal(error: &scitt::Error) -> Refusal {
    match error.category() {
        Category::Chain | Category::CertificateTime | Category::CertificateName => {
            Refusal::new(400, "Rejected", error.to_string())
        }
        Category::Signature => Refusal::rejected("signature: the signature does not verify"),
        _ => Refusal::rejected("key: the key is not one for the algorithm"),
    }
}

/// The certificates were good when the request came, and are not at the time of
/// registration, which is later.
pub(crate) fn expired() -> Refusal {
    Refusal::rejected("certificate-time: a certificate expired before the statement was written")
}

#[cfg(test)]
#[path = "../tests/common/certificates.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use scitt::key::KeyType;
    use scitt::signer::SigningKey;
    use serde_json::{Value, json};

    use super::vectors::Vectors;
    use super::*;
    use crate::checkpoint::{Role, Signer};
    use crate::policy::{self, Policy};
    use crate::store::{Entry, New, Store};

    const ISSUER: &str = "https://issuer.example";

    /// A policy as JSON whose one row has what `row` has.
    /// A policy with this row. Its `roots` are certificates in base64, which go to
    /// the table.
    fn policy(row: &Value) -> Vec<u8> {
        let mut row = row.clone();
        let mut table = Vec::new();
        for root in row["roots"].as_array_mut().into_iter().flatten() {
            if !table.contains(root) {
                table.push(root.clone());
            }
            let der = STANDARD.decode(root.as_str().expect("a text")).unwrap_or_default();
            *root = json!(hex(&HashAlgorithm::Sha256.digest(&der)));
        }
        policy_with(&json!(table), &[row])
    }

    fn policy_with(table: &Value, rows: &[Value]) -> Vec<u8> {
        let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let operators = std::slice::from_ref(key.public_key());
        let json = Policy::first(
            "https://log.example",
            "log.example/tlog/1",
            operators,
            &[],
            &[],
            false,
            (None, false),
        );
        let mut json: Value = serde_json::from_slice(&json.expect("a policy")).expect("JSON");
        json["trusted_certificates"] = table.clone();
        let whole = |row: &Value| {
            let mut whole = json!({ "iss": ISSUER, "keys": [] });
            for (name, value) in row.as_object().expect("a row") {
                whole[name] = value.clone();
            }
            whole
        };
        json["issuers"] = rows.iter().map(whole).collect();
        serde_json::to_vec(&json).expect("JSON")
    }

    /// SRV-211, SRV-212, SRV-213, SRV-217, SRV-229: each case of the vectors, judged
    /// by a policy.
    #[test]
    fn the_policy_decides_as_the_vectors_say() {
        const NEVER: [&str; 7] = [
            "classical",
            "classical-root-alone",
            "dns-constraint",
            "uri-constraint",
            "uri-excluded",
            "directory-constraint",
            "root-purpose",
        ];
        let vectors = Vectors::load();
        let mut taken = 0;
        for case in vectors.cases() {
            let name = case["name"].as_str().expect("a name");
            let roots = case["roots"].as_array().expect("the roots").iter();
            let roots: Vec<String> = roots
                .map(|root| STANDARD.encode(vectors.certificate(root.as_str().expect("a name"))))
                .collect();
            // Without a root there has to be a key.
            let keys = if roots.is_empty() {
                let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
                vec![policy::write_key(key.public_key())]
            } else {
                Vec::new()
            };
            let mut row = json!({
                "roots": roots,
                "keys": keys,
                "name_in_certificate": case["issuer_in_certificate"],
            });
            if !case["purposes"].is_null() {
                row["purposes"] = case["purposes"].clone();
            }
            if case["allow_classical"] == true {
                row["algorithms"] = json!([-49, -50, -7, -35, -19]);
            }
            let policy = match Policy::read(&policy(&row)) {
                Ok(policy) => policy,
                // SRV-229: here the policy itself is not good.
                Err(_) if NEVER.contains(&name) => {
                    assert_eq!(case["error"], "chain", "{name}");
                    continue;
                }
                Err(error) => panic!("{name}: {error}"),
            };
            assert!(!NEVER.contains(&name), "{name}: this root lets nobody in");
            let statement = Statement::read(&vectors.statement(name)).expect(name);
            let expected = if statement.certificates().len() > 4 {
                Some("certificates")
            } else if statement.cose().unprotected().get(33).is_some() {
                Some("unprotected-not-allowed")
            } else {
                case["error"].as_str()
            };
            let time = case["time"].as_u64().expect("a time");
            let found = policy.check(&statement, time);
            let word = found.as_ref().err().map(Refusal::word);
            assert_eq!(word, expected, "{name}: {found:?}");
            if let Ok(path) = found {
                assert!(path.is_some(), "{name}");
                taken += 1;
                // SRV-226: the mark says whether anything was classical.
                let post_quantum = case["post_quantum"] == true && name != "classical-leaf";
                let classical = policy::is_classical(&statement, path.as_ref());
                assert_eq!(classical, !post_quantum, "{name}");
            }
        }
        assert!(taken >= 36, "{taken}");
    }

    /// SRV-211, SRV-225, SRV-229.
    #[test]
    fn a_row_with_wrong_roots_is_refused() {
        let vectors = Vectors::load();
        let root = |name: &str| STANDARD.encode(vectors.certificate(name));
        let (good, classical) = (root("root"), root("root-p256"));
        let (mail, dns) = (root("root-mail"), root("root-dns-only"));
        let many: Vec<String> = vec![good.clone(); 17];
        for (what, row, is_good) in [
            ("one root", json!({ "roots": [good] }), true),
            ("an issuing certificate", json!({ "roots": [root("issuing")] }), true),
            ("a purpose", json!({ "roots": [good], "purposes": ["1.3.6.1"] }), true),
            ("a classical one", json!({ "roots": [classical], "algorithms": [-49, -7] }), true),
            ("one for mail", json!({ "roots": [mail], "purposes": ["1.3.6.1.5.5.7.3.4"] }), true),
            ("one for mail, and code signing", json!({ "roots": [mail] }), false),
            ("one for mail, and other", json!({ "roots": [mail], "purposes": ["1.3"] }), false),
            ("DNS names", json!({ "roots": [dns], "name_in_certificate": false }), true),
            ("DNS names and the rule", json!({ "roots": [dns] }), false),
            ("no key and no root", json!({}), false),
            ("one twice", json!({ "roots": [good, good] }), false),
            ("too many", json!({ "roots": many }), false),
            ("a certificate that issues none", json!({ "roots": [root("leaf")] }), false),
            ("not a certificate", json!({ "roots": ["AA=="] }), false),
            ("not base64", json!({ "roots": ["?"] }), false),
            ("a classical one without its algorithm", json!({ "roots": [classical] }), false),
            ("no purpose", json!({ "roots": [good], "purposes": [] }), false),
            ("null", json!({ "roots": [good], "purposes": null }), false),
            ("a purpose by name", json!({ "roots": [good], "purposes": ["codeSigning"] }), false),
            ("a purpose twice", json!({ "roots": [good], "purposes": ["1.3", "1.3"] }), false),
        ] {
            let read = Policy::read(&policy(&row));
            assert_eq!(read.is_ok(), is_good, "{what}: {read:?}");
        }
        let json = policy(&json!({ "roots": [], "purposes": ["1.3"], "keys": [] }));
        assert!(Policy::read(&json).is_err(), "purposes without a root");

        let row = json!({ "roots": [good], "name_in_certificate": false, "purposes": ["1.3.6.1"] });
        let summary = Policy::read(&policy(&row)).expect("a policy").summary();
        let id = hex(&vectors.root("root").fingerprint());
        for part in [id.as_str(), "ANY CERTIFICATE", "purposes 1.3.6.1", "certificates alone"] {
            assert!(summary.contains(part), "{part}: {summary}");
        }
        assert!(!summary.contains("CLASSICAL"), "{summary}");
    }

    /// SRV-229: the table of certificates and the names for them.
    #[test]
    fn the_rows_name_the_certificates_of_the_table() {
        let vectors = Vectors::load();
        let root = |name: &str| STANDARD.encode(vectors.certificate(name));
        let id = |name: &str| hex(&vectors.root(name).fingerprint());
        let (one, other) = (root("root"), root("other-root"));
        let row = |roots: &[String]| json!({ "roots": roots });
        for (what, table, row, is_good) in [
            ("a name", json!([one]), row(&[id("root")]), true),
            ("one that nobody names yet", json!([one, other]), row(&[id("root")]), true),
            ("a name that is not there", json!([one]), row(&[id("other-root")]), false),
            ("no table", json!([]), row(&[id("root")]), false),
            ("capital letters", json!([one]), row(&[id("root").to_uppercase()]), false),
            ("the certificate itself", json!([one]), row(std::slice::from_ref(&one)), false),
            ("one twice", json!([one, one]), row(&[id("root")]), false),
            ("one that issues none", json!([one, root("leaf")]), row(&[id("root")]), false),
        ] {
            let read = Policy::read(&policy_with(&table, &[row]));
            assert_eq!(read.is_ok(), is_good, "{what}: {read:?}");
        }
    }

    /// SRV-229: a root costs its size once, however many issuers are under it.
    #[test]
    fn many_issuers_share_a_root() {
        let vectors = Vectors::load();
        let (table, id) = (
            json!([STANDARD.encode(vectors.certificate("root"))]),
            hex(&vectors.root("root").fingerprint()),
        );
        let row = |index: usize| {
            let iss = if index == 0 { ISSUER.to_owned() } else { format!("{ISSUER}/{index:06}") };
            json!({ "iss": iss, "roots": [id] })
        };
        let rows: Vec<Value> = (0..1000).map(row).collect();
        let json = policy_with(&table, &rows);
        let alone = policy_with(&table, &rows[..1]).len();
        assert!((json.len() - alone) / 999 < 150, "{} bytes for a row", (json.len() - alone) / 999);
        let policy = Policy::read(&json).expect("a policy");
        let statement = Statement::read(&vectors.statement("two")).expect("a statement");
        assert!(policy.check(&statement, 1_798_000_000).is_ok_and(|path| path.is_some()));
    }

    /// SRV-212: a `kid` beside the certificates that names a key of the row.
    #[test]
    fn a_kid_that_names_another_key_is_refused() {
        let vectors = Vectors::load();
        let statement = Statement::read(&vectors.statement("kid-named")).expect("a statement");
        let time = 1_798_000_000;
        let roots = [STANDARD.encode(vectors.certificate("root"))];
        let key = |name: &str| policy::write_key(vectors.root(name).key());
        for (keys, word) in [(vec![], None), (vec![key("root")], Some("key"))] {
            let policy = Policy::read(&policy(&json!({ "roots": roots, "keys": keys })));
            let found = policy.expect("a policy").check(&statement, time);
            assert_eq!(found.as_ref().err().map(Refusal::word), word, "{found:?}");
        }
    }

    /// SRV-211: the time that counts is that of the registration.
    #[test]
    fn a_certificate_can_expire_while_its_statement_waits() {
        let vectors = Vectors::load();
        let statement = Statement::read(&vectors.statement("two")).expect("a statement");
        let row = json!({ "roots": [STANDARD.encode(vectors.certificate("root"))] });
        let policy = Policy::read(&policy(&row)).expect("a policy");
        // The last second of the issuer's certificate.
        let last = 1_798_761_600;
        let (id, form) = policy::registered(&statement);
        let new = || New {
            id,
            statement: form.clone(),
            classical: false,
            certificates: policy.check(&statement, last).expect("good so far"),
        };

        let name = format!("scitt-server-roots-{}.sqlite", std::process::id());
        let path = std::env::temp_dir().join(name);
        let anchor = path.with_extension("anchor");
        let signer = Signer::generate(Role::Log, "log.example/tlog/1", true).expect("keys");
        let first = [0, 1].map(|index| Entry {
            index,
            id: [u8::try_from(index).expect("a byte"); 32],
            time: 1,
            statement: vec![0],
            classical: false,
        });
        Store::create(&path, "https://log.example", &anchor, &first, &signer).expect("a log");
        let mut store = Store::open(&path).expect("the log");
        store.confirm(&anchor, false, true).expect("a log that is confirmed");
        let late = store.register(vec![new()], last + 1, &signer).expect("no error");
        assert_eq!((late, store.size()), (vec![None], 2), "too late, and not written");
        let good = store.register(vec![new()], last, &signer).expect("no error");
        assert_eq!(good[0].as_ref().map(|place| place.time), Some(last));
        // The same again gives the entry that is there.
        let again = store.register(vec![new()], last + 1, &signer).expect("no error");
        assert_eq!(again[0].as_ref().map(|place| place.time), Some(last));
        assert_eq!(store.size(), 3);
        drop(store);
        std::fs::remove_file(&path).expect("the file");
        std::fs::remove_file(&anchor).expect("the anchor file");
    }
}
