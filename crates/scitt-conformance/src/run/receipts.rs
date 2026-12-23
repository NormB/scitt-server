// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The form of a receipt, and whether it verifies.

use ciborium::Value;
use scitt::receipt::TrustedLog;
use scitt::statement::HashAlgorithm;
use scitt::{Category, ccf, receipt};

use super::{CBOR, EntryRule, KEYS, Run, Stop};
use crate::cbor::{self, Sign1, hex};
use crate::checks;
use crate::http::Target;
use crate::keys::{self, ServiceKey};
use crate::report::ReceiptFacts;
use crate::statement::Statement;

impl Run {
    pub(super) fn receipt(
        &mut self,
        place: &str,
        bytes: &[u8],
        statement: &Statement,
    ) -> Result<(), Stop> {
        let place = place.to_owned();
        let wrong = |why: String| format!("{place}: {why}");
        let read = Sign1::read(bytes);
        let receipt = match read {
            Ok(receipt) => receipt,
            Err(why) => {
                self.report.fail(&checks::RECEIPT_TAGGED, wrong(why));
                return Ok(());
            }
        };
        self.report.pass(&checks::RECEIPT_TAGGED);
        let header = match receipt.header() {
            Ok(header) => header,
            Err(why) => {
                self.report.fail(&checks::RECEIPT_HEADERS, wrong(why));
                return Ok(());
            }
        };
        let number = |label| cbor::get(&header, label).and_then(cbor::int);
        let (algorithm, tree) = (number(1), number(395));
        let result = match (algorithm, tree) {
            (Some(_), Some(_)) => Ok(()),
            (None, _) => Err(wrong("it has no integer 1 (alg)".to_owned())),
            _ => Err(wrong("it has no integer 395 (kind of tree)".to_owned())),
        };
        let mut good = self.report.judge(&checks::RECEIPT_HEADERS, result);
        good &= self.proof(&place, &receipt, tree);
        let claims = match cbor::get(&header, 15) {
            Some(Value::Map(claims)) => claims.as_slice(),
            _ => &[],
        };
        let claim = |label| cbor::get(claims, label).and_then(Value::as_text).map(str::to_owned);
        let (issuer, subject) = (claim(1), claim(2));
        let result = match (&issuer, &subject) {
            (Some(_), Some(_)) => Ok(()),
            (None, _) => Err(wrong("it has no text as iss (1) in its CWT claims (15)".to_owned())),
            _ => Err(wrong("it has no text as sub (2) in its CWT claims (15)".to_owned())),
        };
        self.report.judge(&checks::RECEIPT_CLAIMS, result);
        let known = self.receipt_key(&place, &header)?;
        let entry_rule = if good && known {
            self.verify(&place, receipt, tree.unwrap_or_default(), statement)
        } else {
            self.report.skip(&checks::RECEIPT_VERIFIES, wrong("its form is wrong".to_owned()));
            None
        };
        let registered_at = cbor::get(claims, 6).and_then(cbor::int);
        self.report.receipts.push(ReceiptFacts {
            from: place,
            issuer,
            subject,
            registered_at,
            algorithm,
            tree,
            entry_rule,
        });
        Ok(())
    }

    fn proof(&mut self, place: &str, receipt: &Sign1, tree: Option<i64>) -> bool {
        let Some(1 | 2) = tree else {
            // Each kind of tree has its own form of proof (RFC 9942 section 4.3).
            let why = format!("{place}: this program does not know its kind of tree");
            self.report.skip(&checks::RECEIPT_PROOF, why);
            return true;
        };
        let proofs = match cbor::get(&receipt.unprotected, 396) {
            Some(Value::Map(proofs)) => cbor::get(proofs, -1),
            _ => None,
        };
        let is_good =
            |proofs: &Vec<Value>| !proofs.is_empty() && proofs.iter().all(Value::is_bytes);
        let result = match proofs {
            Some(Value::Array(proofs)) if is_good(proofs) => Ok(()),
            _ => Err(format!("{place}: it has no array of byte strings under 396 and then -1")),
        };
        self.report.judge(&checks::RECEIPT_PROOF, result)
    }

    /// Whether there can be a key for the receipt. One that the key set does not
    /// have is asked for: it can be an older one.
    fn receipt_key(&mut self, place: &str, header: &cbor::Map) -> Result<bool, Stop> {
        let check = &checks::RECEIPT_KID;
        let kid = match cbor::get(header, 4) {
            Some(Value::Bytes(kid)) => kid.clone(),
            None if cbor::get(header, 33).or(cbor::get(header, 34)).is_some() => {
                self.report.skip(check, format!("{place}: it has a certificate instead"));
                return Ok(true);
            }
            _ => {
                self.report.fail(check, format!("{place}: it has no byte string as kid (4)"));
                return Ok(false);
            }
        };
        if !self.keys.iter().any(|key| key.kid() == Some(&kid)) {
            let path = format!("{KEYS}/{}", keys::encoded(&kid));
            let found =
                self.get(Target::Root(&path), CBOR)?.and_then(|answer| match answer.status {
                    200 => cbor::read(&answer.body).and_then(|value| ServiceKey::read(&value)),
                    status => Err(status.to_string()),
                });
            match found {
                Ok(key) => self.keys.push(key),
                Err(error) => {
                    let why = format!(
                        "{place}: its kid {} is not in the key set, and GET {path}: {error}",
                        hex(&kid)
                    );
                    self.report.fail(check, why);
                    return Ok(false);
                }
            }
        }
        self.report.pass(check);
        Ok(true)
    }

    /// Returns the rule for the entry that fits.
    fn verify(
        &mut self,
        place: &str,
        mut receipt: Sign1,
        tree: i64,
        statement: &Statement,
    ) -> Option<&'static str> {
        let check = &checks::RECEIPT_VERIFIES;
        // The library wants the root left out, as RFC 9942 section 4.4 advises. The
        // signature is the same.
        let stated_root = receipt.payload.take();
        let bytes = receipt.write();
        let form = statement.registered_form();
        let digest = HashAlgorithm::Sha256.digest(&form);
        let header = receipt.header().unwrap_or_default();
        let kid = cbor::get(&header, 4).and_then(Value::as_bytes);
        let fits = |key: &&ServiceKey| kid.is_none_or(|kid| key.kid() == Some(kid));
        let keys = self.keys.iter().filter(fits).filter_map(|key| key.public().cloned());
        let logs: Vec<_> = keys.map(TrustedLog::with_key).collect();
        let rules: &[(&'static str, &[u8])] = match (tree, self.options.entry_rule) {
            (2, _) | (_, EntryRule::Sha256) => &[("sha256", &digest)],
            (_, EntryRule::Bytes) => &[("bytes", &form)],
            _ => &[("sha256", &digest), ("bytes", &form)],
        };
        let root_of = |log: &TrustedLog, entry: &[u8]| {
            if tree == 1 {
                let receipt = receipt::Receipt::read(&bytes)?;
                receipt.verify(entry, log).map(|verified| *verified.root())
            } else {
                let receipt = ccf::Receipt::read(&bytes)?;
                let entry = entry.try_into().unwrap_or_default();
                receipt.verify(&entry, log).map(|verified| *verified.root())
            }
        };
        if !matches!(tree, 1 | 2) {
            let why = format!("{place}: this program does not know the kind of tree {tree}");
            self.report.skip(check, why);
            return None;
        }
        if tree == 1 && self.options.entry_rule == EntryRule::Other {
            self.report.skip(check, "--entry-rule other: no rule for the entry is known here");
            return None;
        }
        let mut errors = Vec::new();
        for (name, entry) in rules {
            for log in &logs {
                match root_of(log, entry) {
                    Ok(root) => {
                        let same = stated_root.as_ref().is_none_or(|stated| stated[..] == root);
                        let result = if same {
                            Ok(())
                        } else {
                            Err(format!("{place}: its payload is not the root of its proof"))
                        };
                        self.report.judge(check, result);
                        return Some(name);
                    }
                    Err(error) => errors.push(error),
                }
            }
        }
        let cannot = |category| matches!(category, Category::Unsupported | Category::Encoding);
        match errors.last() {
            Some(error) if cannot(error.category()) => {
                self.report.skip(check, format!("{place}: this program cannot check it: {error}"));
            }
            Some(error) => {
                let mut why = format!("{place}: {error}");
                if tree == 1 && error.category() == Category::Signature {
                    why.push_str(
                        ". Either the signature is wrong, or the entry of the log is made in a way \
                         that this program does not know, which no document forbids: then use \
                         --entry-rule other",
                    );
                }
                self.report.fail(check, why);
            }
            None => self.report.skip(check, "the service has no key that this program can use"),
        }
        None
    }
}

/// Whether two receipts say themselves that they are for one entry of the log.
pub(super) fn is_same_entry(one: &[u8], other: &[u8]) -> bool {
    entry(one).is_some_and(|one| Some(one) == entry(other))
}

/// The kind of tree, and what names an entry in it: the index in a tree of RFC
/// 9162, the leaf with the transaction in one of CCF.
fn entry(receipt: &[u8]) -> Option<(i64, Value)> {
    let receipt = Sign1::read(receipt).ok()?;
    let tree = cbor::get(&receipt.header().ok()?, 395).and_then(cbor::int)?;
    let proofs = cbor::get(&receipt.unprotected, 396)?.as_map()?;
    let proof = cbor::read(cbor::get(proofs, -1)?.as_array()?.first()?.as_bytes()?).ok()?;
    let entry = match tree {
        1 => proof.as_array()?.get(1)?,
        2 => cbor::get(proof.as_map()?, 1)?,
        _ => return None,
    };
    Some((tree, entry.clone()))
}
