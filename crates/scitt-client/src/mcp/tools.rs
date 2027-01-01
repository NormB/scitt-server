// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What the tools do. Each result has a verdict, and what somebody else wrote is
//! always under `untrusted_text`.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scitt::cbor::Value as Cbor;
use scitt::certificate;
use scitt::checkpoint::SignedCheckpoint;
use scitt::client::Options as Limits;
use scitt::key::{Algorithm, PublicKey};
use scitt::receipt;
use scitt::signer::Signer as _;
use scitt::statement::{self, Draft, HashAlgorithm, Statement};
use scitt_client::{Client, Error, Resource};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use super::definitions::{ABOUT, ENTRY, FIND, INSPECT, REGISTER, VERIFY};
use super::foreign::{CONTENT, NAME, foreign, foreign_or_null};
use super::places::Places;
use super::{ToolError, log};
use crate::commands::{
    Compared, Findings, Question, algorithm_name, check_draft, draft_about, key_to_json,
    signed_statement,
};
use crate::digest::{GivenDigest, hash_name};
use crate::entry::is_another;
use crate::files::{self, NewFile};
use crate::find::{self, Filter, NoSearch, Question as Wanted, Reach};
use crate::issuer::Issuer;
use crate::json_error;
use crate::keys::KeysStatement;
use crate::proof;
use crate::receipts::{Checked, Outcome, Service, Source, check_count};
use crate::report::{Exit, Failure, ascii, hex, members};
use crate::signer_command::Key;
use crate::subject;

/// The most files of 256 statements that one search reads.
const MAX_FILES: u64 = 8;

/// The longest type of content, in bytes.
const CONTENT_TYPE: usize = 127;

const WRONG_RECEIPT: &str = "A receipt is wrong: it does not prove what it says.";

const DEFAULT_MATCHES: usize = 20;
const MAX_MATCHES: usize = 50;

const CANCELLED: &str = "The call was cancelled.";

const NOT_CHECKED: &str = "Nothing was checked: this is only what the statement says of itself, and \
    anybody can have written it.";

/// One way to know the issuer with this name.
pub(super) struct Trusted {
    pub(super) name: String,
    pub(super) known_by: Issuer,
}

/// A statement that was sent, and is or may be in the log.
pub(super) struct Sent {
    subject: String,
    digest: GivenDigest,
    entry: String,
    /// `yes` or `unknown`.
    registered: &'static str,
}

/// What it needs to sign and register.
pub(super) struct Writer {
    pub(super) key: Key,
    pub(super) algorithm: Algorithm,
    /// Those for the statements, in place of the `kid`.
    pub(super) certificates: Option<Vec<Vec<u8>>>,
    /// What there is to say about them.
    pub(super) warnings: Vec<&'static str>,
    pub(super) issuer: String,
    /// How a subject has to begin.
    pub(super) subjects: Vec<String>,
    /// Also one that looks like the number or the address of a person.
    pub(super) allow_personal_subject: bool,
    pub(super) directory: PathBuf,
    /// How many statements can still be sent.
    pub(super) left: u64,
    pub(super) sent: Vec<Sent>,
    pub(super) timeout: Duration,
}

impl Writer {
    /// Checks at the start what a service would refuse, or what would be wrong in the
    /// log for ever.
    pub(super) fn check_certificates(&self) -> Result<(), Failure> {
        let Some(found) = &self.certificates else { return Ok(()) };
        let wrong = |word, text: &str| {
            Err(Failure::new(Exit::Input, word, format!("--certificates: {text}")))
        };
        if !found.first().is_some_and(|first| certificate::names(first, &self.issuer)) {
            return wrong("certificate-name", "the first one does not have --issuer as a URI");
        }
        if !self.is_valid_now() {
            return wrong("certificate-time", "one of them is not valid now");
        }
        // The longest that the tool can make.
        let digest = GivenDigest { hash: HashAlgorithm::Sha512, bytes: vec![0; 64] };
        let content_type = format!("a/{}", "a".repeat(CONTENT_TYPE - 2));
        let draft = draft_about(&self.issuer, &"a".repeat(NAME), &digest, Some(&content_type))?;
        check_draft(self.named(draft), self.algorithm)
    }

    /// Whether all certificates for the statements are valid. The server can run for
    /// weeks.
    fn is_valid_now(&self) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut all = self.certificates.iter().flatten();
        all.all(|found| certificate::is_valid_at(found, now))
    }

    /// Refuses a subject that the user did not allow.
    fn check_subject(&self, subject: &str) -> Result<(), ToolError> {
        if !self.subjects.iter().any(|prefix| subject.starts_with(prefix.as_str())) {
            let text = "The user did not allow this subject. scitt_about_service shows how it has \
                        to begin.";
            return Err(ToolError::new("subject", text));
        }
        if !self.allow_personal_subject && subject::find(subject).is_some() {
            let text = "The subject looks like a telephone number, an email address or a SIP \
                        address, and an entry is public for ever. Take one that says nothing about \
                        a person, such as a random UUID.";
            return Err(ToolError::new(subject::PERSONAL, text));
        }
        Ok(())
    }

    /// The draft with what says whose it is.
    fn named(&self, draft: Draft) -> Draft {
        match &self.certificates {
            Some(certificates) => draft.certificates(certificates.clone()),
            None => draft.key(self.key.public_key()),
        }
    }

    fn remember(
        &mut self,
        subject: &str,
        digest: GivenDigest,
        entry: &str,
        registered: &'static str,
    ) {
        let (subject, entry) = (subject.to_owned(), entry.to_owned());
        self.sent.push(Sent { subject, digest, entry, registered });
    }
}

/// All that was named at the start.
pub(super) struct Server {
    pub(super) places: Places,
    pub(super) issuers: Vec<Trusted>,
    /// Those of `--issuer-purpose`, for all certificates.
    pub(super) purposes: Vec<String>,
    pub(super) services: Vec<Service>,
    pub(super) required: usize,
    pub(super) allow_classical: bool,
    /// The service that is asked, which is the first of `services`.
    pub(super) client: Option<(String, Client)>,
    pub(super) writer: Option<Writer>,
}

/// What a statement has to be about, as far as an agent said it.
struct About<'a> {
    file: Option<&'a str>,
    digest: Option<&'a str>,
    subject: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyArguments {
    statement: String,
    #[serde(default)]
    receipts: Vec<String>,
    file: Option<String>,
    digest: Option<String>,
    subject: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArguments {
    statement: String,
    #[serde(default)]
    include_content: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryArguments {
    entry: String,
    file: Option<String>,
    digest: Option<String>,
    #[serde(default)]
    include_content: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindArguments {
    issuer: Option<String>,
    subject: Option<String>,
    subject_prefix: Option<String>,
    file: Option<String>,
    digest: Option<String>,
    before: Option<u64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArguments {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterArguments {
    subject: String,
    file: Option<String>,
    digest: Option<String>,
    content_type: Option<String>,
}

fn read<A: DeserializeOwned>(arguments: Map<String, Value>) -> Result<A, ToolError> {
    serde_json::from_value(Value::Object(arguments)).map_err(|error| {
        let text = "The arguments do not fit the schema of this tool.";
        ToolError { said: Some(json_error::problem(&error)), ..ToolError::new("arguments", text) }
    })
}

/// What a check came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Verified,
    NotVerified,
    CouldNotCheck,
}

impl Verdict {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NotVerified => "not-verified",
            Self::CouldNotCheck => "could-not-check",
        }
    }
}

/// What it means that a check of the statement itself failed with this word.
fn wrong_statement(word: &str) -> (Verdict, &'static str) {
    use Verdict::{CouldNotCheck, NotVerified};
    match word {
        "file-digest" => (NotVerified, "The file is NOT the one that this statement is about."),
        "digest" => (NotVerified, "The digest is NOT the one that this statement is about."),
        "subject" => (
            NotVerified,
            "The subject is NOT the one that you gave: this is a statement about something else, \
                         such as another version.",
        ),
        "digest-algorithm" => (
            CouldNotCheck,
            "The statement has a digest of another hash algorithm, so the two cannot be \
                         compared.",
        ),
        "content-payload" => (
            CouldNotCheck,
            "The statement has content of its own and no digest, so it cannot be \
                         compared.",
        ),
        "chain" => (
            NotVerified,
            "The statement has no certificates that lead to one that the user trusts \
                         for this issuer (--issuer-root) and that keep to the rules.",
        ),
        "certificate-name" => (
            NotVerified,
            "The certificate does not name the issuer that the statement names. \
                         Somebody else may have made it.",
        ),
        "signature" | "key" => (
            NotVerified,
            "The statement is NOT signed with the key in its certificate. Somebody else \
                         may have made it.",
        ),
        _ => (NotVerified, "A check of the statement failed."),
    }
}

/// What a good statement says of the file, by what was given: `compared_with`.
fn what_was_compared(kind: &str) -> &'static str {
    match kind {
        "file" => " The file is the one that the statement is about.",
        "digest" => {
            " The digest that you gave is the one that the statement is about; no file was read. \
             That says something only if the digest comes from the thing itself, and not from \
             whoever gave you the statement."
        }
        _ => " NO file and no digest was compared, so this says nothing about any file.",
    }
}

/// A result, with the members that every one has.
fn result(verdict: Verdict, reason: &str, explanation: &str, more: Value) -> Value {
    let mut out = members(more);
    let used_keys = out.remove("used_keys").is_some();
    let by_keys = used_keys || verdict == Verdict::Verified;
    out.insert("verdict".to_owned(), verdict.as_str().into());
    out.insert("reason".to_owned(), reason.into());
    out.insert("explanation".to_owned(), explanation.into());
    out.insert("keys".to_owned(), if by_keys { "given-at-start" } else { "none" }.into());
    Value::Object(out)
}

impl Server {
    /// The result of a call, and whether it is an error. `is_cancelled` is asked
    /// before something that lasts.
    pub(super) fn call(
        &mut self,
        name: &str,
        arguments: Map<String, Value>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> (Value, bool) {
        let found = match name {
            VERIFY => read(arguments).and_then(|arguments| self.verify(&arguments, is_cancelled)),
            INSPECT => read(arguments).and_then(|arguments| self.inspect(&arguments)),
            ENTRY => read(arguments).and_then(|arguments| self.entry(&arguments, is_cancelled)),
            FIND => read(arguments).and_then(|arguments| self.find(&arguments, is_cancelled)),
            ABOUT => read(arguments).and_then(|NoArguments {}| self.about()),
            REGISTER => {
                read(arguments).and_then(|arguments| self.register(&arguments, is_cancelled))
            }
            _ => Err(ToolError::new("tool", "There is no such tool.")),
        };
        match found {
            Ok(found) => (found, false),
            Err(error) => {
                let said = error.said.as_deref().map(|said| foreign(said, NAME));
                let detail = error.detail.as_deref().map(ascii);
                let mut more = json!({ "said": said, "detail": detail });
                // Every error of this tool comes before the statement is sent.
                if name == REGISTER {
                    more["registered"] = "no".into();
                }
                (result(Verdict::CouldNotCheck, error.word, &error.text, more), true)
            }
        }
    }

    fn verify(
        &self,
        arguments: &VerifyArguments,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, ToolError> {
        let too_many =
            |failure: Failure| ToolError::from_failure(&failure, "There are too many receipts.");
        check_count(arguments.receipts.len()).map_err(too_many)?;
        let bytes = self.bytes(&arguments.statement, statement::MAX_LEN)?;
        let mut receipts = Vec::with_capacity(arguments.receipts.len());
        for name in &arguments.receipts {
            receipts.push(Source::from_bytes(self.bytes(name, receipt::MAX_LEN)?));
        }
        let about = About {
            file: arguments.file.as_deref(),
            digest: arguments.digest.as_deref(),
            subject: arguments.subject.as_deref(),
        };
        let mut found = self.check(&bytes, receipts, &about, false, is_cancelled)?;
        // Some clients drop an argument with a wrong name, and nobody is told.
        if let (Some("no-receipt"), Some(text)) =
            (found["reason"].as_str(), found["explanation"].as_str())
        {
            let hint = "If the receipt is in a file of its own, name it in \"receipts\".";
            found["explanation"] = format!("{text} {hint}").into();
        }
        Ok(found)
    }

    /// The content of a file, one byte more than `max_len` at most.
    fn bytes(&self, name: &str, max_len: usize) -> Result<Vec<u8>, ToolError> {
        let mut bytes = Vec::new();
        let read = self.places.file(name)?.take(max_len as u64 + 1).read_to_end(&mut bytes);
        read.map_err(|_| ToolError::new("path", "The file could not be read."))?;
        if proof::is_proof_file(&bytes) {
            let text = "This is a proof file (tlog-proof), and these tools check none: nothing is \
                        known about it. The user can check it with scitt-client verify --proof.";
            return Err(ToolError::new("proof-file", text));
        }
        Ok(bytes)
    }

    /// Checks a statement and its receipts with the keys of the start, and what it
    /// is about.
    fn check(
        &self,
        bytes: &[u8],
        receipts: Vec<Source>,
        about: &About<'_>,
        with_content: bool,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, ToolError> {
        let (file, digest) = (about.file, about.digest);
        let given = digest.map(read_digest).transpose()?;
        let opened = file.map(|name| self.places.file(name)).transpose()?;
        if given.is_some() && opened.is_some() {
            return Err(ToolError::new("arguments", "Give a file or a digest, not both."));
        }
        let name = Path::new(file.unwrap_or_default());
        let digest_of_file;
        let compared = match (&opened, &given) {
            (Some(opened), _) => {
                digest_of_file = |hash| files::digest_of(opened, name, hash, is_cancelled);
                Compared::File(&digest_of_file, name)
            }
            (None, Some(given)) => Compared::Digest(given),
            (None, None) => Compared::Nothing,
        };
        let kind = match &compared {
            Compared::File(..) => "file",
            Compared::Digest(_) => "digest",
            Compared::Nothing => "nothing",
        };
        let statement = match Statement::read(bytes) {
            Ok(statement) => statement,
            Err(error) => {
                let more = json!({ "detail": error.to_string(), "compared_with": kind });
                let text = "This is not a signed statement as RFC 9943 defines it.";
                return Ok(result(Verdict::NotVerified, "malformed", text, more));
            }
        };
        let shown = statement_to_json(&statement, with_content);
        let mut more = json!({ "statement": shown, "compared_with": kind });
        let Some(issuer) = self.issuer_of(&statement) else {
            let is_known = self.issuers.iter().any(|issuer| issuer.name == statement.issuer());
            return Ok(if is_known {
                more["used_keys"] = true.into();
                let text = "The statement names an issuer that the user trusts, and it is NOT signed \
                            with a key of that issuer. Somebody else may have made it.";
                result(Verdict::NotVerified, "issuer-signature", text, more)
            } else {
                let text = "The user has given neither a key (--trust-issuer) nor a certificate \
                            (--issuer-root) for this issuer, so nobody knows who made this \
                            statement.";
                result(Verdict::CouldNotCheck, "unknown-issuer", text, more)
            });
        };
        let wrong = |failure: &Failure| {
            ToolError::from_failure(failure, "The receipts in the statement cannot be read.")
        };
        let mut sources = Source::inside(statement.cose()).map_err(|failure| wrong(&failure))?;
        sources.extend(receipts);
        check_count(sources.len()).map_err(|failure| wrong(&failure))?;
        let question = Question {
            statement: statement.cose(),
            conforming: Ok(&statement),
            issuer,
            subject: about.subject,
            compared,
            services: &self.services,
            sources: &sources,
            proof: None,
            listed: None,
            required: self.required,
            allow_classical: self.allow_classical,
        };
        let findings = question.answer();
        let ended = findings.ended.as_ref().map_err(|failure| failure.kind().1);
        let (verdict, reason, mut text) = if ended == Err("certificate-time") {
            let (verdict, reason, text) = self.judge_time(&statement, &sources);
            (verdict, reason, text.to_owned())
        } else {
            self.judge(&findings, sources.len())?
        };
        if verdict == Verdict::Verified {
            text.push_str(what_was_compared(kind));
            text.push_str(if about.subject.is_some() {
                " Its subject is the one that you gave."
            } else {
                " NO subject was given to compare: look at the one that it names, because a \
                 statement about an older version passes too."
            });
            if matches!(issuer, Issuer::Roots(..)) {
                text.push_str(" Whether a certificate of the issuer was revoked was not checked.");
            }
            text.push_str(" Whether the issuer tells the truth is not known.");
        }
        more["used_keys"] = true.into();
        if let Some(path) = findings.certificates.get("certificates") {
            more["certificates"] = path.clone();
        }
        more["proven"] = json!(findings.claims.words(true));
        more["not_proven"] = json!(findings.claims.words(false));
        let checked = findings.checked.unwrap_or_default();
        let receipts = sources.iter().zip(&checked).enumerate();
        more["receipts"] =
            receipts.map(|(at, (source, checked))| of_receipt(at, source, checked)).collect();
        Ok(result(verdict, reason, &text, more))
    }

    /// How the user knows the issuer that the statement names: by a key that signed
    /// it, or else by the certificates that the statement has to have.
    fn issuer_of(&self, statement: &Statement) -> Option<&Issuer> {
        let named = || {
            let named = self.issuers.iter().filter(|issuer| issuer.name == statement.issuer());
            named.map(|issuer| &issuer.known_by)
        };
        let signed = |known: &&Issuer| match known {
            Issuer::Key(key) => statement.verify(key).is_ok(),
            Issuer::Roots(..) => false,
        };
        let is_key = |known: &Issuer| matches!(known, Issuer::Key(_));
        // Without any the reason is the signature, if there is a key that it could be
        // of.
        let by_roots = !statement.certificates().is_empty() || !named().any(is_key);
        named().find(signed).or_else(|| named().find(|known| by_roots && !is_key(known)))
    }

    /// What it means that a certificate was not valid at the time that counts: of the
    /// registration, or now if no receipt that counts says when that was.
    fn judge_time(
        &self,
        statement: &Statement,
        sources: &[Source],
    ) -> (Verdict, &'static str, &'static str) {
        const WORD: &str = "certificate-time";
        let entry = statement.cose().entry();
        let check = |source: &Source| source.check(&entry, &self.services, self.allow_classical);
        let checked: Vec<Checked<'_>> = sources.iter().map(check).collect();
        if checked.iter().any(|receipt| matches!(receipt.outcome, Outcome::Invalid(_))) {
            return (Verdict::NotVerified, "invalid-receipt", WRONG_RECEIPT);
        }
        if checked.iter().any(|receipt| receipt.registered_at().is_some()) {
            let text = "A certificate of the issuer was not valid when the statement was \
                        registered.";
            return (Verdict::NotVerified, WORD, text);
        }
        let text = "A certificate of the issuer is not valid now, and no receipt that counts says \
                    when the statement was registered. The certificate can have been valid then, \
                    so it is not known who made the statement.";
        (Verdict::CouldNotCheck, WORD, text)
    }

    fn judge(
        &self,
        findings: &Findings<'_>,
        receipts: usize,
    ) -> Result<(Verdict, &'static str, String), ToolError> {
        use Verdict::{CouldNotCheck, NotVerified, Verified};
        let Err(failure) = &findings.ended else {
            let text = "The signature of the issuer verifies, and a service that the user trusts \
                        registered the statement.";
            return Ok((Verified, "all-checks-passed", text.to_owned()));
        };
        let (exit, word) = failure.kind();
        let checked = match &findings.checked {
            Some(checked) => checked.as_slice(),
            None if word == "cancelled" => return Err(ToolError::new(word, CANCELLED)),
            None if exit == Exit::File => {
                return Err(ToolError::new("path", "The file could not be read."));
            }
            None => {
                let (verdict, text) = wrong_statement(word);
                return Ok((verdict, word, text.to_owned()));
            }
        };
        let any = |is: fn(&Outcome) -> bool| checked.iter().any(|receipt| is(&receipt.outcome));
        let (verdict, word, text) = if any(|outcome| matches!(outcome, Outcome::Invalid(_))) {
            (NotVerified, "invalid-receipt", WRONG_RECEIPT)
        } else if !findings.claims.words(true).contains(&"issuer-signature") {
            (
                NotVerified,
                "classical-signature",
                "The signature of the issuer verifies, and it or one of the certificates is \
                 classical, not post-quantum (ML-DSA, FIPS 204). The user has not allowed that (--allow-classical-signatures).",
            )
        } else if word == "classical-signature" {
            (
                NotVerified,
                word,
                "Every signature verifies, and one that is needed is classical, not post-quantum \
                 (ML-DSA, FIPS 204). The user has not allowed that (--allow-classical-signatures).",
            )
        } else if word == "withdrawn-key" {
            (
                NotVerified,
                word,
                "The receipt rests on a key that the service has withdrawn. Somebody else can have \
                 that key.",
            )
        } else if self.services.is_empty() {
            (
                CouldNotCheck,
                "no-service-key",
                "The user has given no key of a service (--service-key), so the registration cannot \
                 be checked. The signature of the issuer verifies.",
            )
        } else if receipts == 0 {
            (
                CouldNotCheck,
                "no-receipt",
                "There is no receipt, so it is not known whether the statement is registered. The \
                 signature of the issuer verifies.",
            )
        } else {
            (
                CouldNotCheck,
                "too-few-receipts",
                "Too few receipts are of services that the user trusts, so the registration is not \
                 proven. The signature of the issuer verifies.",
            )
        };
        Ok((verdict, word, text.to_owned()))
    }

    fn inspect(&self, arguments: &InspectArguments) -> Result<Value, ToolError> {
        let bytes = self.bytes(&arguments.statement, statement::MAX_LEN)?;
        let statement = Statement::read(&bytes).map_err(|error| {
            ToolError::new("malformed", "This is not a signed statement.").detail(&error)
        })?;
        let receipts = Source::inside(statement.cose()).map_or(0, |receipts| receipts.len());
        let shown = statement_to_json(&statement, arguments.include_content);
        let more = json!({ "statement": shown, "receipts_inside": receipts });
        Ok(result(Verdict::CouldNotCheck, "not-checked", NOT_CHECKED, more))
    }

    fn service(&self) -> Result<&(String, Client), ToolError> {
        let text = "This server was started without --url, so it asks no service.";
        self.client.as_ref().ok_or_else(|| ToolError::new("no-service", text))
    }

    fn entry(
        &self,
        arguments: &EntryArguments,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, ToolError> {
        let (_, client) = self.service()?;
        let id = arguments.entry.as_str();
        let Some(bytes) = client.get(Resource::Statement(id)).map_err(no_answer)? else {
            let text = "The service gives no statement for this entry. Perhaps there is none, or \
                        the service does not give out statements.";
            let more = json!({ "entry": id });
            return Ok(result(Verdict::CouldNotCheck, "no-statement", text, more));
        };
        let receipt = match client.get(Resource::Receipt(id)) {
            Ok(receipt) => receipt,
            // Still in progress: there is no receipt yet.
            Err(Error::Status(204)) => None,
            Err(error) => return Err(no_answer(error)),
        };
        let receipts = receipt.map(Source::from_bytes).into_iter().collect();
        let about = About {
            file: arguments.file.as_deref(),
            digest: arguments.digest.as_deref(),
            subject: None,
        };
        let with_content = arguments.include_content;
        let mut found = self.check(&bytes, receipts, &about, with_content, is_cancelled)?;
        // A scitt-server names an entry by its hash. Another statement than the one
        // that was asked for can be a good one, too.
        if found["statement"]["entry"].as_str().is_some_and(|entry| is_another(id, entry)) {
            found["verdict"] = Verdict::NotVerified.as_str().into();
            found["reason"] = "other-entry".into();
            found["explanation"] =
                "The service sent another statement than the one that was asked for.".into();
            found["proven"] = json!([]);
        }
        found["entry"] = id.into();
        Ok(found)
    }

    fn find(
        &self,
        arguments: &FindArguments,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, ToolError> {
        let (_, client) = self.service()?;
        let digests = match (&arguments.file, &arguments.digest) {
            (Some(_), Some(_)) => {
                return Err(ToolError::new("arguments", "Give a file or a digest, not both."));
            }
            (Some(name), None) => {
                let file = self.places.file(name)?;
                let digests = files::digests_of(&file, Path::new(name), is_cancelled);
                Some(digests.map_err(|failure| not_read(&failure))?)
            }
            (None, digest) => {
                digest.as_deref().map(read_digest).transpose()?.map(|digest| vec![digest])
            }
        };
        let filter = Filter {
            issuer: arguments.issuer.as_deref(),
            subject: arguments.subject.as_deref(),
            subject_prefix: arguments.subject_prefix.as_deref(),
            digests,
        };
        if filter.is_empty() {
            let text = "Give an issuer, a subject, the beginning of a subject, a file or a digest.";
            return Err(ToolError::new("arguments", text));
        }
        let limit = arguments.limit.unwrap_or(DEFAULT_MATCHES);
        if !(1..=MAX_MATCHES).contains(&limit) {
            return Err(ToolError::new("arguments", "The limit is a number from 1 to 50."));
        }
        let reach = Reach::Files(MAX_FILES);
        let question = Wanted { filter, before: arguments.before, reach, limit };
        let mut found = find::search(client, &question, is_cancelled, &|_| {})?;
        if let Some(error) = found.broken.take() {
            return Err(error.into());
        }
        let matches = found.matches.iter().map(|found| {
            json!({
                "index": found.index,
                "registered_at": found.registered_at,
                "statement": statement_to_json(&found.statement, false),
            })
        });
        let text = match (found.matches.is_empty(), found.is_whole()) {
            (false, _) => {
                "Nothing was checked: get an entry with scitt_get_entry to check it. There can be \
                 more entries than these."
            }
            (true, true) => {
                "No match in all entries that the service shows. That does not prove that there is \
                 none: a service can leave entries out."
            }
            (true, false) => {
                "No match in the part of the log that was read. That says NOTHING about the rest: \
                 go on with \"before\"."
            }
        };
        let more = json!({
            "matches": matches.collect::<Value>(),
            "searched": found.to_json(),
            // The statements were not hashed into the root of the checkpoint.
            "checked_against_checkpoint": false,
            "next_before": found.next_before(),
        });
        Ok(result(Verdict::CouldNotCheck, "not-checked", text, more))
    }

    fn about(&self) -> Result<Value, ToolError> {
        let paths: Vec<String> =
            self.places.names().map(|path| path.display().to_string()).collect();
        // Each way to know an issuer, once.
        let mut issuers: Vec<Value> = Vec::new();
        for Trusted { name, known_by } in &self.issuers {
            let (by, purpose) = match known_by {
                Issuer::Key(_) => ("key", None),
                Issuer::Roots(..) => ("certificate", Some(&self.purposes)),
            };
            // Without a purpose of the user the rule is another one, not that all are
            // good.
            let purpose = purpose.filter(|purposes| !purposes.is_empty());
            let issuer = json!({ "name": name, "by": by, "purpose": purpose });
            if !issuers.contains(&issuer) {
                issuers.push(issuer);
            }
        }
        let started = json!({
            "service": self.client.as_ref().map(|(url, _)| url),
            "directories": paths,
            "trusted_issuers": issuers,
            "trusted_services": self.services.len(),
            "services_required": self.required,
            "classical_signatures_count": self.allow_classical,
            "registration": self.writer.as_ref().map(|writer| json!({
                "issuer": writer.issuer,
                "subjects_begin_with": writer.subjects,
                "left_in_this_run": writer.left,
                "statements_directory": writer.directory.display().to_string(),
            })),
        });
        let Some((_, client)) = &self.client else {
            let text = "This server was started without --url, so no service was asked.";
            let more = json!({ "started_with": started, "service": null });
            return Ok(result(Verdict::CouldNotCheck, "no-service", text, more));
        };
        let keys = client.fetch_keys().map_err(no_answer)?;
        let of_key = |key: &PublicKey| {
            let mut out = key_to_json(key);
            let given = self.services.first().is_some_and(|service| service.has_key(key));
            out["given_at_start"] = given.into();
            out
        };
        let statement = client.fetch_keys_statement().map_err(no_answer)?;
        let statement = statement.map(|bytes| match KeysStatement::read(bytes) {
            Ok(statement) => of_keys_statement(&statement),
            Err(_) => json!({ "readable": false }),
        });
        let checkpoint = client.get(Resource::Checkpoint).map_err(no_answer)?;
        let checkpoint = checkpoint.map(|text| of_checkpoint(&text));
        let text = "What is under \"service\" is only the word of the service about itself. Nothing \
                    of it was checked. A key counts only if it was given at the start.";
        let more = json!({
            "started_with": started,
            "service": {
                "keys": keys.untrusted().iter().map(of_key).collect::<Vec<_>>(),
                "keys_not_known_here": keys.skipped(),
                "keys_statement": statement,
                "checkpoint": checkpoint,
            },
        });
        Ok(result(Verdict::CouldNotCheck, "word-of-the-service", text, more))
    }

    fn register(
        &mut self,
        arguments: &RegisterArguments,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, ToolError> {
        let digest = match (&arguments.file, &arguments.digest) {
            (Some(name), None) => {
                let file = self.places.file(name)?;
                let hash = HashAlgorithm::Sha256;
                let bytes = files::digest_of(&file, Path::new(name), hash, is_cancelled);
                let bytes = bytes.map_err(|failure| not_read(&failure))?;
                GivenDigest { hash, bytes }
            }
            (None, Some(digest)) => read_digest(digest)?,
            _ => return Err(ToolError::new("arguments", "Give a file or a digest.")),
        };
        let not_allowed = || ToolError::new("not-allowed", "This server registers nothing.");
        let (Some(writer), Some((_, client)), Some(service)) =
            (&mut self.writer, &self.client, self.services.first())
        else {
            return Err(not_allowed());
        };
        let subject = arguments.subject.as_str();
        check_public_text(subject, "subject", NAME)?;
        if let Some(content_type) = &arguments.content_type {
            check_public_text(content_type, "content type", CONTENT_TYPE)?;
        }
        writer.check_subject(subject)?;
        // A client that waited too long calls again, and a second entry would be for
        // ever, too.
        let is_same = |sent: &&Sent| sent.subject == subject && sent.digest == digest;
        if let Some(sent) = writer.sent.iter().find(is_same) {
            return Ok(already_sent(sent, writer.left));
        }
        if writer.left == 0 {
            let text = "This run has sent as many statements as the user allowed (--max-entries).";
            return Err(ToolError::new("limit", text));
        }
        if !writer.is_valid_now() {
            let text = "A certificate of the user (--certificates) is not valid now, so nothing was \
                        signed or sent. The user has to start this server with a new one.";
            return Err(ToolError::new("certificate-time", text));
        }
        let content_type = arguments.content_type.as_deref();
        let signed = draft_about(&writer.issuer, subject, &digest, content_type)
            .and_then(|draft| signed_statement(writer.named(draft), &writer.key, writer.algorithm));
        let (bytes, statement) = signed.map_err(|failure| not_signed(&failure))?;
        let entry = hex(&statement.cose().entry());

        // On the disk before it is sent: if the answer is lost, this is what the user
        // needs to ask for the receipt.
        let path = writer.directory.join(format!("{entry}.statement"));
        save(&path, &bytes)?;
        if is_cancelled() {
            let _ = std::fs::remove_file(&path);
            return Err(ToolError::new("cancelled", "The call was cancelled, nothing was sent."));
        }
        writer.left -= 1;
        let mut limits = Limits::default();
        limits.deadline = writer.timeout;
        let (registered, is_good) = match client.register(bytes, service.log(), &limits) {
            Ok(registered) => (registered, true),
            Err(Error::ClassicalReceipt { registered, .. }) => (registered, false),
            Err(error) => {
                let failure = Failure::from(error);
                if !is_surely_not_registered(&failure) {
                    writer.remember(subject, digest, &entry, "unknown");
                }
                return Ok(not_registered(&failure, &entry, &path, writer.left));
            }
        };
        writer.remember(subject, digest, &entry, "yes");
        log(&format!("registered the entry {entry}"));
        // One file with everything, and then the first one is not needed.
        let whole = statement.cose().with_receipts(&[registered.receipt()]).ok();
        let whole_path = writer.directory.join(format!("{entry}.scitt"));
        let is_saved = whole.is_some_and(|whole| save(&whole_path, &whole).is_ok());
        if is_saved {
            let _ = std::fs::remove_file(&path);
        }
        let more = json!({
            "used_keys": true,
            "registered": "yes",
            "entry": entry,
            "location": foreign_or_null(registered.location()),
            "statement_file": if is_saved { &whole_path } else { &path }.display().to_string(),
            "receipt_saved": is_saved,
            "receipt_algorithm": algorithm_name(registered.algorithm()),
            "left_in_this_run": writer.left,
            "warnings": Vec::from_iter(subject::time_warning(subject)),
        });
        Ok(if is_good {
            let text = "The statement is registered for ever, and the receipt of the service \
                        verifies.";
            result(Verdict::Verified, "registered", text, more)
        } else {
            let text = "The statement IS registered for ever. The receipt verifies, and is \
                        classical, not post-quantum (ML-DSA, FIPS 204), which the user has not \
                        allowed.";
            result(Verdict::NotVerified, "classical-receipt", text, more)
        })
    }
}

/// The answer to a call for a statement that this run has sent.
fn already_sent(sent: &Sent, left: u64) -> Value {
    let text = "This run has sent a statement with this subject and digest before, so nothing was \
                sent now. \"registered\" is about that one, and scitt_get_entry can check it.";
    let more = json!({
        "registered": sent.registered,
        "entry": sent.entry,
        "left_in_this_run": left,
    });
    result(Verdict::CouldNotCheck, "already-sent", text, more)
}

/// Whether the statement was refused, or did not go out.
fn is_surely_not_registered(failure: &Failure) -> bool {
    matches!(failure.kind(), (Exit::Input | Exit::NotRegistered, _) | (Exit::Refused, "refused"))
}

/// The end of a registration without a receipt that can be used.
fn not_registered(failure: &Failure, entry: &str, path: &Path, left: u64) -> Value {
    let (_, word) = failure.kind();
    let is_out = is_surely_not_registered(failure);
    if is_out {
        let _ = std::fs::remove_file(path);
    }
    log(&format!("{entry}: {}", failure.message()));
    let (verdict, registered, text) = if is_out {
        (Verdict::NotVerified, "no", "The statement is NOT registered.")
    } else {
        let text = "It is NOT known whether the statement is registered: there may be an entry for \
                    ever. Do not send it again. scitt_get_entry can ask for it.";
        (Verdict::CouldNotCheck, "unknown", text)
    };
    let more = json!({
        "registered": registered,
        "entry": entry,
        "said": foreign(failure.message(), NAME),
        "statement_file": (!is_out).then(|| path.display().to_string()),
        "left_in_this_run": left,
    });
    result(verdict, word, text, more)
}

/// The signer's own words can have its path in them: they are for the user, and not
/// for the model.
fn not_signed(failure: &Failure) -> ToolError {
    log(failure.message());
    let (_, word) = failure.kind();
    let text = "The statement could not be signed, and nothing was sent. The standard error of this \
                server says why.";
    ToolError::new(word, text)
}

fn no_answer(error: Error) -> ToolError {
    ToolError::from_failure(&Failure::from(error), "The service gave no answer that can be used.")
}

fn save(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    let saved = NewFile::create(path).and_then(|mut file| {
        file.write(bytes)?;
        file.keep()
    });
    saved.map_err(|failure| {
        log(failure.message());
        ToolError::new("file", "A file could not be written below --statements-dir.")
    })
}

/// The error of a file that was not read to its end.
fn not_read(failure: &Failure) -> ToolError {
    match failure.kind() {
        (_, "cancelled") => ToolError::new("cancelled", CANCELLED),
        _ => ToolError::new("path", "The file could not be read."),
    }
}

impl From<NoSearch> for ToolError {
    fn from(error: NoSearch) -> Self {
        let (word, text) = match error {
            NoSearch::NoAnswer(error) => return no_answer(error),
            NoSearch::NotOffered => {
                ("not-offered", "This service has no public log that can be read this way.")
            }
            NoSearch::NoWitnesses => (
                "no-witnessed-checkpoint",
                "The service has a log, but too few of its witnesses have signed a checkpoint of \
                 it yet. Search again later.",
            ),
            NoSearch::WrongForm => {
                ("protocol", "The service sent a part of its log in a wrong form.")
            }
        };
        Self::new(word, text)
    }
}

fn read_digest(text: &str) -> Result<GivenDigest, ToolError> {
    text.parse().map_err(|error: String| ToolError {
        said: Some(error),
        ..ToolError::new("digest", "This is not a digest.")
    })
}

/// A text that everybody will read for ever.
fn check_public_text(text: &str, what: &str, max: usize) -> Result<(), ToolError> {
    if text.is_empty()
        || text.len() > max
        || !text.bytes().all(|byte| (b' '..=b'~').contains(&byte))
    {
        let text = format!("The {what} has 1 to {max} characters of printable ASCII.");
        return Err(ToolError::new("arguments", text));
    }
    Ok(())
}

/// What a statement says of itself.
fn statement_to_json(statement: &Statement, with_content: bool) -> Value {
    let header = |label| match statement.cose().protected().get(label) {
        Some(Cbor::Text(text)) => foreign(text, NAME),
        Some(Cbor::Int(number)) => json!(number),
        _ => Value::Null,
    };
    let digest = match statement.hash_envelope() {
        Ok(Some((hash, digest))) => format!("{}:{}", hash_name(hash), hex(digest)).into(),
        _ => Value::Null,
    };
    let is_digest = digest.is_string();
    let content = statement.cose().payload().filter(|_| !is_digest);
    let shown =
        content.filter(|_| with_content).map(|content| match std::str::from_utf8(content) {
            Ok(text) => foreign(text, CONTENT),
            // One byte more than there is room for, so that it says that it was cut.
            Err(_) => foreign(&hex(&content[..content.len().min(CONTENT / 2 + 1)]), CONTENT),
        });
    json!({
        "issuer": foreign(statement.issuer(), NAME),
        "subject": foreign(statement.subject(), NAME),
        "issued_at": statement.issued_at(),
        // Of the file, if the statement has a hash.
        "content_type": header(if is_digest { 259 } else { 3 }),
        "digest": digest,
        "entry": hex(&statement.cose().entry()),
        "content_bytes": content.map(<[u8]>::len),
        "content": shown,
    })
}

fn of_receipt(at: usize, source: &Source, checked: &Checked<'_>) -> Value {
    let all = source.to_json(at + 1, checked);
    // One that verifies says it under a signature, and it is still foreign.
    let name =
        if checked.found.is_some() { &all["service"]["name"] } else { &all["unproven"]["service"] };
    let is_proven = matches!(checked.outcome, Outcome::Registered);
    let time = is_proven.then(|| all["service"]["registered_at"].clone());
    json!({
        "number": at + 1,
        "result": checked.outcome.as_str(),
        "service": foreign_or_null(name.as_str()),
        "registered_at": time,
    })
}

fn of_keys_statement(statement: &KeysStatement) -> Value {
    let all = statement.to_json(false, crate::keys::Newness::Unknown);
    let keys = all["receipt_keys"].as_array().into_iter().flatten().map(|key| {
        json!({
            "thumbprint": key["thumbprint"],
            "algorithm": key["algorithm"],
            "state": key["state"],
            "in_doubt_since": key["in_doubt_since"],
            "reason": foreign_or_null(key["reason"].as_str()),
        })
    });
    json!({
        "readable": true,
        "name": foreign_or_null(all["name"].as_str()),
        "number": all["number"],
        "operator_signature": "not-checked",
        "keys": keys.collect::<Vec<_>>(),
    })
}

fn of_checkpoint(text: &[u8]) -> Value {
    let Ok(note) = SignedCheckpoint::read(text) else { return json!({ "readable": false }) };
    let checkpoint = note.checkpoint();
    // A signature line is an em dash, a name and the signature.
    let text = String::from_utf8_lossy(text);
    let names = text.lines().filter_map(|line| line.strip_prefix("\u{2014} ")?.split(' ').next());
    let mut witnesses: Vec<&str> = names.filter(|name| *name != checkpoint.origin()).collect();
    witnesses.dedup();
    json!({
        "readable": true,
        "origin": foreign(checkpoint.origin(), NAME),
        "size": checkpoint.size(),
        "root": hex(checkpoint.root()),
        "signatures": "not-checked",
        "witnesses": witnesses.iter().map(|name| foreign(name, NAME)).collect::<Vec<_>>(),
    })
}
