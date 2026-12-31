// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! How `verify` knows who signed a statement: by a key, or by certificates.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use scitt::Category;
use scitt::certificate::{CertificatePath, KeyPurpose, PathRules, TrustAnchor};
use scitt::key::{Algorithm, PublicKey};
use scitt::statement::{CoseStatement, HashAlgorithm, Statement, VerifiedStatement};
use serde_json::{Value, json};

use crate::commands::{Claims, key_to_json};
use crate::files;
use crate::report::{Exit, Failure, Members, hex};

/// How the user knows the issuer.
pub(crate) enum Issuer {
    Key(PublicKey),
    /// By a certificate under one of these.
    Roots(Vec<TrustAnchor>, PathRules),
}

impl Issuer {
    /// Reads the file with the key or that with the certificates. One of the two
    /// is there.
    pub(crate) fn read(
        key: Option<&Path>,
        roots: Option<&Path>,
        purposes: &[KeyPurpose],
    ) -> Result<Self, Failure> {
        if let Some(path) = roots {
            let wrong = |error| Failure::input(&path.display().to_string(), error);
            let certificates = files::read_certificates(path)?;
            let roots = certificates.iter().map(|der| TrustAnchor::from_der(der).map_err(wrong));
            let mut rules = PathRules::default();
            // What is classical is found, and then it does not count.
            rules.allow_classical = true;
            rules.purposes = (!purposes.is_empty()).then(|| purposes.to_vec());
            return Ok(Self::Roots(roots.collect::<Result<_, _>>()?, rules));
        }
        let path = key.unwrap_or(Path::new(""));
        let mut keys = files::read_public_keys(path)?;
        let (Some(key), true) = (keys.pop(), keys.is_empty()) else {
            let message = "the file with the issuer's key has several keys";
            return Err(Failure::new(Exit::Input, "key", message));
        };
        Ok(Self::Key(key))
    }

    /// Checks who signed `statement`, and says in `claims` what that shows and
    /// what not. Certificates have to be valid when it was `registered`, if a
    /// receipt that counts says when, and now if not.
    pub(crate) fn check<'a>(
        &self,
        statement: &'a Statement,
        registered: Option<u64>,
        allow_classical: bool,
        claims: &mut Claims,
        out: &mut Members,
    ) -> Result<Signed<'a>, Failure> {
        let (roots, rules) = match self {
            Self::Roots(roots, rules) => (roots, rules),
            Self::Key(key) => {
                let verified = statement.verify(key).map_err(wrong_signature)?;
                signed_by_key(key, verified.algorithm(), allow_classical, claims, out);
                return Ok(Signed::of(verified));
            }
        };
        let of_receipt = registered.is_some();
        let time = registered.unwrap_or_else(|| {
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
        });
        let verified = statement.verify_with_certificates(roots, rules, time).map_err(|error| {
            let failure = Failure::check("the certificates or the signature", error);
            match (error.category(), of_receipt) {
                (Category::CertificateTime, true) => {
                    failure.and("The time is that of the registration, from the receipt")
                }
                (Category::CertificateTime, false) => failure.and(
                    "The time is now: there is no receipt that shows when the statement was \
                     registered",
                ),
                _ => failure,
            }
        })?;
        let path = verified.certificate_path();
        claims.classical_path = !path.is_none_or(CertificatePath::is_post_quantum);
        let counts = verified.algorithm().is_post_quantum() && !claims.classical_path;
        if counts || allow_classical {
            certified(claims, time, of_receipt);
        } else {
            claims.not_proven(
                "issuer-signature",
                "That the holder of the key in the issuer's certificate signed this statement. All \
                 signatures verify, and one is classical: it counts only with \
                 --allow-classical-signatures.",
            );
        }
        if let Some(path) = path {
            out.insert("issuer_key".to_owned(), key_to_json(path.key()));
            out.insert("certificates".to_owned(), path_to_json(path, time, of_receipt));
        }
        if claims.classical_path {
            claims.not_proven(
                "post-quantum",
                "That the certificates hold once there are large quantum computers: one is signed \
                 with a classical algorithm, not ML-DSA (FIPS 204).",
            );
        }
        claims.not_proven(
            "issuer-identity",
            "That whoever issued the certificate made sure who has the name. You say so by giving \
             theirs.",
        );
        claims
            .not_proven("revocation", "That no certificate was revoked. No list of those is read.");
        Ok(Signed::of(verified))
    }

    /// The same for a statement that need not follow the rules of RFC 9943. That
    /// takes a key.
    pub(crate) fn check_cose<'a>(
        &self,
        statement: &'a CoseStatement,
        allow_classical: bool,
        claims: &mut Claims,
        out: &mut Members,
    ) -> Result<Signed<'a>, Failure> {
        let Self::Key(key) = self else {
            let message = "certificates are only checked in a statement that follows RFC 9943";
            return Err(Failure::new(Exit::Input, "chain", message));
        };
        let verified = statement.verify(key).map_err(wrong_signature)?;
        let (algorithm, envelope) = (verified.algorithm(), verified.hash_envelope());
        signed_by_key(key, algorithm, allow_classical, claims, out);
        Ok(Signed { algorithm, envelope, verified: None })
    }
}

fn wrong_signature(error: scitt::Error) -> Failure {
    Failure::check("the signature of the issuer", error)
}

/// What a signature that verifies under `key` shows.
fn signed_by_key(
    key: &PublicKey,
    algorithm: Algorithm,
    allow_classical: bool,
    claims: &mut Claims,
    out: &mut Members,
) {
    out.insert("issuer_key".to_owned(), key_to_json(key));
    if allow_classical || algorithm.is_post_quantum() {
        claims.proven(
            "issuer-signature",
            "The holder of the issuer key that you gave signed this statement.",
        );
    } else {
        claims.not_proven(
            "issuer-signature",
            "That the holder of the issuer key signed this statement. The signature verifies, and \
             it is classical: it counts only with --allow-classical-signatures.",
        );
    }
    claims.not_proven(
        "issuer-identity",
        "That this key belongs to the issuer that the statement names. You say so by giving it.",
    );
}

/// What a statement says whose signature verifies.
pub(crate) struct Signed<'a> {
    pub(crate) algorithm: Algorithm,
    /// The digest that it is about, if it is about one.
    pub(crate) envelope: Result<Option<(HashAlgorithm, &'a [u8])>, scitt::Error>,
    /// The whole of it, if it follows the rules of RFC 9943.
    pub(crate) verified: Option<VerifiedStatement<'a>>,
}

impl<'a> Signed<'a> {
    fn of(verified: VerifiedStatement<'a>) -> Self {
        Self {
            algorithm: verified.algorithm(),
            envelope: verified.hash_envelope(),
            verified: Some(verified),
        }
    }
}

/// What good certificates show.
fn certified(claims: &mut Claims, time: u64, of_receipt: bool) {
    claims.proven(
        "issuer-signature",
        "The holder of the key in the issuer's certificate signed this statement.",
    );
    let when = if of_receipt { "when it was registered" } else { "now" };
    claims.proven(
        "issuer-certificate",
        &format!(
            "The certificate names the issuer of the statement, leads to one that you gave, \
                 and was valid {when} (time {time})."
        ),
    );
}

fn path_to_json(path: &CertificatePath, time: u64, of_receipt: bool) -> Value {
    json!({
        "path": path.certificates().map(|der| hex(&HashAlgorithm::Sha256.digest(der))).collect::<Value>(),
        "checked_at": time,
        "time_from": if of_receipt { "receipt" } else { "clock" },
        "post_quantum": path.is_post_quantum(),
        "key": key_to_json(path.key()),
    })
}
