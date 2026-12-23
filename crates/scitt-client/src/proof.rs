// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Proof files: that a statement is in a log which witnesses have seen.
//! CLI-111 to CLI-117 of the specification.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clap::Args;
use scitt::Category;
use scitt::checkpoint::{Cosignature, KeyLine, SignatureType, VerifiedCheckpoint};
use scitt::log_proof::LogProof;
use scitt::policy::{Policy, Witness};
use scitt::post_quantum::Part;
use scitt_client::{FetchedProof, MAX_LOG_PROOF_LEN};
use serde_json::{Value, json};

use crate::attach::read_any;
use crate::commands::{Claims, Service};
use crate::files::{self, NewFile};
use crate::keys::{KeyStates, KeysStatement, check_operator, read_operator_keys};
use crate::log_policy::{self, PolicyStatement};
use crate::report::{Exit, Failure, Members, hex, members};

/// The longest policy file, in bytes. The library reads as much.
const MAX_POLICY_LEN: usize = 262_144;

const NOT_YOUR_CHOICE: &str = "THE LOG CHOSE THESE WITNESSES. A dishonest log would name some that \
    suit it. Take only the lines of witnesses that you know and trust, with keys that came to you \
    from them, and choose the quorum yourself.";

const ONE_NAME: &str = "Some of the witnesses that signed have the same name, so one operator has \
    several of their keys. The quorum counts each key.";

const NO_WITNESSES: &str = "The policy of this log asks for no witness, so nobody but the log \
    vouches for it.";

const NOT_SIGNED: &str = "Nobody checked that the operator signed the policy and the keys. With \
    --operator-key it is checked.";

const NO_QUORUM: &str = "The witness policy asks for no witness, so nobody but the log vouches for \
    this state of the log.";

/// How `verify` gets a proof.
#[derive(Args)]
pub(crate) struct ProofOptions {
    /// The proof of fetch-proof: that the statement is in the log, in a state
    /// that witnesses signed
    #[arg(long, value_name = "FILE", requires = "witness_policy")]
    proof: Option<PathBuf>,
    /// The log and the witnesses that you trust, and how many are enough: a file
    /// in the format of c2sp.org/tlog-policy
    #[arg(long, value_name = "FILE", requires = "proof")]
    witness_policy: Option<PathBuf>,
}

impl ProofOptions {
    pub(crate) fn read(&self) -> Result<Option<ProofFile>, Failure> {
        let (Some(path), Some(policy)) = (&self.proof, &self.witness_policy) else {
            return Ok(None);
        };
        let bytes = files::read(path, MAX_LOG_PROOF_LEN)?;
        let wrong = |error| Failure::input(&path.display().to_string(), error);
        let proof = LogProof::read(&bytes).map_err(wrong)?;
        Ok(Some(ProofFile { path: path.clone(), proof, policy: read_policy(policy)? }))
    }
}

/// Whether this is a proof file of any version, whole or not.
#[cfg(feature = "mcp")]
pub(crate) fn is_proof_file(bytes: &[u8]) -> bool {
    bytes.starts_with(b"c2sp.org/tlog-proof@")
}

/// The policy file of the user. It names at least one log.
fn read_policy(path: &Path) -> Result<Policy, Failure> {
    let bytes = files::read(path, MAX_POLICY_LEN)?;
    let name = path.display().to_string();
    let policy = Policy::read(&bytes).map_err(|error| Failure::input(&name, error))?;
    if policy.logs().is_empty() {
        let message = format!(
            "{name} has no log line, so it does not say by which key the log signs. \
             fetch-witness-policy makes a file with one"
        );
        return Err(Failure::new(Exit::Input, "no-log", message));
    }
    Ok(policy)
}

/// A proof that is read and not checked, and by which policy to check it.
pub(crate) struct ProofFile {
    path: PathBuf,
    proof: LogProof,
    policy: Policy,
}

impl ProofFile {
    pub(crate) fn name(&self) -> String {
        format!("the statement in {}", self.path.display())
    }

    /// The statement in the file. Nobody signed that it belongs there: the check
    /// of the proof says whether it does.
    pub(crate) fn statement(&self) -> Result<&[u8], Failure> {
        self.proof.unverified_extra().ok_or_else(|| {
            let message = format!(
                "{} has no statement in it: give the statement with --statement",
                self.path.display()
            );
            Failure::new(Exit::Input, "no-statement", message)
        })
    }

    /// Checks that the entry is in a state of the log that enough witnesses
    /// signed. Classical signatures count only if that is allowed.
    pub(crate) fn check(&self, entry: &[u8; 32], allow_classical: bool) -> Proven<'_> {
        let checked = self.proof.verify(entry, &self.policy);
        let (signed, index, error) = match checked {
            Ok(proven) => (Some(proven.checkpoint.verified().clone()), proven.leaf_index, None),
            // Who did sign is worth to know.
            Err(error) => (self.policy.verify(self.proof.checkpoint()).ok(), None, Some(error)),
        };
        let mut proven = Proven {
            file: self,
            signed,
            index,
            error,
            allow_classical,
            log_is_post_quantum: false,
            witnesses_are_post_quantum: false,
        };
        let is_post_quantum = |key: &KeyLine| key.signature_type().is_post_quantum();
        let log_keys = proven.signed.as_ref().map_or(&[][..], VerifiedCheckpoint::log_keys);
        proven.log_is_post_quantum = log_keys.iter().any(is_post_quantum);
        proven.witnesses_are_post_quantum =
            proven.is_enough(|signature| is_post_quantum(&signature.witness));
        proven
    }
}

/// What came out of the check of a proof.
pub(crate) struct Proven<'a> {
    file: &'a ProofFile,
    /// The checkpoint, if a log of the policy signed it.
    signed: Option<VerifiedCheckpoint>,
    index: Option<u64>,
    /// Why it proves nothing.
    error: Option<scitt::Error>,
    allow_classical: bool,
    /// Whether an ML-DSA key of the log signed.
    log_is_post_quantum: bool,
    /// Whether the witnesses with ML-DSA keys are enough by themselves.
    witnesses_are_post_quantum: bool,
}

impl Proven<'_> {
    fn cosignatures(&self) -> &[Cosignature] {
        self.signed.as_ref().map_or(&[], VerifiedCheckpoint::cosignatures)
    }

    /// Whether the witnesses whose signature `counts` are enough.
    fn is_enough(&self, counts: impl Fn(&Cosignature) -> bool) -> bool {
        self.file.policy.is_enough(|known: &Witness| {
            let mut signatures = self.cosignatures().iter();
            signatures.any(|one| one.witness.key() == known.key.key() && counts(one))
        })
    }

    fn is_post_quantum(&self) -> bool {
        self.log_is_post_quantum && self.witnesses_are_post_quantum
    }

    /// Whether the proof counts.
    fn counts(&self) -> bool {
        self.error.is_none() && (self.allow_classical || self.is_post_quantum())
    }

    /// Whether the statement was in the log of `states` before its key with this
    /// thumbprint was in doubt. The witnesses say when, and not the log.
    pub(crate) fn settles(&self, states: &KeyStates, key: &[u8; 32]) -> bool {
        let Some(since) = states.in_doubt_since(key) else { return false };
        let log_keys = self.signed.as_ref().map_or(&[][..], VerifiedCheckpoint::log_keys);
        let before = |signature: &Cosignature| {
            let post_quantum = signature.witness.signature_type().is_post_quantum();
            (1..since).contains(&signature.time) && (self.allow_classical || post_quantum)
        };
        self.counts()
            && log_keys.contains(states.statement().checkpoint_key())
            // Without witnesses there is no time but that of the log.
            && !self.file.policy.is_enough(|_| false)
            && self.is_enough(before)
    }

    /// Why the proof fails, if it does.
    pub(crate) fn fault(&self) -> Result<(), Failure> {
        let Some(error) = self.error else { return Ok(()) };
        let origin = self.file.proof.checkpoint().checkpoint().origin();
        Err(match error.category() {
            Category::Quorum => {
                let names = self.cosignatures().iter().map(|one| one.witness.name());
                let names = names.collect::<Vec<_>>().join(", ");
                let who = if names.is_empty() { "nobody of them".to_owned() } else { names };
                let message = format!(
                    "the log signed this checkpoint, and too few witnesses of --witness-policy \
                     did: {who}"
                );
                Failure::new(Exit::Quorum, "quorum", message)
            }
            Category::Issuer => {
                let message =
                    format!("the proof is from the log {origin}, which --witness-policy has not");
                Failure::new(Exit::Check, "issuer", message)
            }
            _ => Failure::check("the proof", error),
        })
    }

    pub(crate) fn warnings(&self) -> impl Iterator<Item = &'static str> {
        let nobody = self.file.policy.is_enough(|_| false).then_some(NO_QUORUM);
        let one_name = (self.names() < self.cosignatures().len()).then_some(ONE_NAME);
        nobody.into_iter().chain(one_name)
    }

    /// How many different names the witnesses that signed have.
    fn names(&self) -> usize {
        let names: HashSet<&str> =
            self.cosignatures().iter().map(|one| one.witness.name()).collect();
        names.len()
    }

    /// Adds what the proof shows and does not show, and its signatures.
    pub(crate) fn claim(&self, claims: &mut Claims) {
        const WHAT: &str = "in-log";
        if let Some(signed) = &self.signed {
            for key in signed.log_keys() {
                claims.signed_checkpoint(Part::Checkpoint, key, self.log_is_post_quantum);
            }
            for signature in signed.cosignatures() {
                let is_spare = self.witnesses_are_post_quantum;
                claims.signed_checkpoint(Part::Witnesses, &signature.witness, is_spare);
            }
        }
        let signed = match (&self.signed, self.error) {
            (Some(signed), None) => signed,
            (_, error) => {
                let why = error.map_or_else(String::new, |error| format!(" It fails: {error}."));
                let text =
                    "That the statement is in a log that witnesses signed, as the proof says.";
                claims.not_proven(WHAT, &format!("{text}{why}"));
                return;
            }
        };
        let checkpoint = signed.checkpoint();
        let place = self.index.map_or_else(
            || "The statement is".to_owned(),
            |index| format!("The statement is the entry with the index {index}, from 0,"),
        );
        // Not all that signed need to count, and with `quorum none` nobody does.
        let witnesses = if self.file.policy.is_enough(|_| false) {
            "Your policy asks for no witness.".to_owned()
        } else {
            let names = match self.names() {
                1 => "1 name".to_owned(),
                names => format!("{names} different names"),
            };
            format!("Enough witnesses of your policy signed that state, too, under {names}.")
        };
        let (origin, size) = (checkpoint.origin(), checkpoint.size());
        let text = format!(
            "{place} in the log {origin} with {size} entries. The log signed that \
                            state. {witnesses}"
        );
        if !self.counts() {
            let text = format!(
                "{text} But the signatures are classical, and count only with \
                 --allow-classical-signatures."
            );
            claims.not_proven(WHAT, &text);
            return;
        }
        claims.proven(WHAT, &text);
        claims.not_proven("one-log", &self.second_log());
        if !signed.cosignatures().is_empty() {
            claims.not_proven(
                "witnesses",
                "Anything about the entries. The signature of a witness says one thing: it saw \
                 this state of the log, and the log only grew since the last state that this \
                 witness saw. A witness does not look at the entries, does not know whether the \
                 log kept to its policy, and does not confirm the times in the log. The time \
                 beside a witness is what its own clock said.",
            );
        }
    }

    /// What it takes that somebody else sees another log.
    fn second_log(&self) -> String {
        let who = "A witness that the operator of the log runs does not count as another one.";
        let takes = match self.file.policy.witnesses_for_a_second_log() {
            Some(0) => "This quorum does not show it: two sets of witnesses can each be enough \
                        and have none in common."
                .to_owned(),
            Some(1) => "One dishonest witness is enough to help a dishonest log hide another \
                        version of itself."
                .to_owned(),
            Some(count) => format!(
                "{count} dishonest witnesses are enough to help a dishonest log hide another \
                 version of itself."
            ),
            None => "How many dishonest witnesses are enough to hide another version is not known \
                     for a quorum like this."
                .to_owned(),
        };
        format!("That the log shows everybody the same entries. {takes} {who}")
    }

    pub(crate) fn to_json(&self) -> Value {
        let result = match self.error.map(|error| error.category()) {
            None if self.counts() => "proven",
            None => "classical",
            Some(Category::Quorum) => "quorum",
            Some(_) => "invalid",
        };
        // Nothing of a checkpoint that no known log signed is worth a line.
        let checkpoint = self.signed.as_ref().map(|signed| {
            let checkpoint = signed.checkpoint();
            json!({
                "origin": checkpoint.origin(),
                "size": checkpoint.size(),
                "root": hex(checkpoint.root()),
                "witness_names": self.names(),
                "witnesses": self.cosignatures().iter().map(cosignature_to_json).collect::<Value>(),
            })
        });
        json!({
            "file": self.file.path.display().to_string(),
            "result": result,
            "index": self.index,
            "checkpoint": checkpoint,
            "witnesses_for_a_second_log": self.file.policy.witnesses_for_a_second_log(),
        })
    }
}

fn cosignature_to_json(signature: &Cosignature) -> Value {
    let key = signature.witness.to_string();
    json!({
        "name": signature.witness.name(),
        // The part between the name and the key.
        "key_id": key.split('+').nth(1),
        "time": signature.time,
        "post_quantum": signature.witness.signature_type().is_post_quantum(),
    })
}

#[derive(Args)]
pub(crate) struct FetchProof {
    #[command(flatten)]
    service: Service,
    /// The statement. It goes into the file with its receipts
    #[arg(long, value_name = "FILE")]
    statement: PathBuf,
    /// The log and the witnesses that you trust, and how many are enough: a file
    /// in the format of c2sp.org/tlog-policy
    #[arg(long, value_name = "FILE")]
    witness_policy: PathBuf,
    /// The file for the proof, for example release.tlog-proof
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

pub(crate) fn fetch(options: &FetchProof) -> Result<Members, Failure> {
    const NOT_CHECKED: &str = "The signature of the issuer was not checked: verify does it.";
    const TOO_LONG: &str = "the proof with the statement in it is too long to be read again";
    let (bytes, cose) = read_any(&options.statement)?;
    let policy = read_policy(&options.witness_policy)?;
    let client = options.service.client(false, Vec::new())?;
    let mut file = NewFile::create(&options.out)?;
    let warned = |failure: Failure| failure.with("warnings", json!(options.service.warnings()));
    let entry = cose.entry();
    let fetched = client.fetch_log_proof(&entry).map_err(|error| warned(error.into()))?;
    let fetched = match fetched {
        FetchedProof::Found(bytes) => bytes,
        FetchedProof::NotYet { retry_after } => {
            let message = "the service says that the entry is there, and that too few witnesses \
                           have signed a state of the log with it yet. Try again later";
            let failure = Failure::new(Exit::Pending, "pending", message);
            let seconds = retry_after.map(|wait| wait.as_secs());
            return Err(warned(failure).with("retry_after", json!(seconds)));
        }
        _ => {
            let message = "the service has no proof for this statement: there is no such entry, \
                           or the service gives no proofs. This does not say that it is not \
                           registered";
            return Err(warned(Failure::new(Exit::NotAvailable, "no-proof", message)));
        }
    };
    let proof = LogProof::read(&fetched).map_err(|error| {
        let message = format!("the service sent a proof that breaks a rule: {error}");
        warned(Failure::new(Exit::Protocol, "proof", message))
    })?;
    // This takes the place of what the service may have put there.
    let proof = ProofFile { path: options.out.clone(), proof: proof.with_extra(bytes), policy };
    // A classical one is kept: whether it counts is for whoever checks the file.
    let proven = proof.check(&entry, false);
    proven.fault().map_err(warned)?;
    let text = proof.proof.to_string();
    if text.len() > MAX_LOG_PROOF_LEN {
        return Err(warned(Failure::new(Exit::Input, "limit", TOO_LONG)));
    }
    file.write(text.as_bytes()).map_err(warned)?;
    file.keep().map_err(warned)?;
    let mut claims = Claims::default();
    claims.not_proven("issuer-signature", "Not checked here: verify does it.");
    proven.claim(&mut claims);
    let mut warnings = options.service.warnings();
    warnings.push(NOT_CHECKED);
    warnings.extend(proven.warnings());
    let mut out = claims.into_members();
    out.insert("entry".to_owned(), hex(&entry).into());
    out.insert("proof".to_owned(), proven.to_json());
    out.insert("warnings".to_owned(), json!(warnings));
    Ok(out)
}

#[derive(Args)]
pub(crate) struct FetchWitnessPolicy {
    #[command(flatten)]
    service: Service,
    /// The public key of the operator, or several in one file. It must have come
    /// to you in a way you trust
    #[arg(long, value_name = "PEM")]
    operator_key: Option<PathBuf>,
    /// A signed policy of this log that you have from before. An older one than
    /// this, or one that contradicts it, is refused
    #[arg(long, value_name = "FILE")]
    known_policy: Option<PathBuf>,
    /// The file for the witness policy. The signed policy that it comes from goes
    /// into FILE.policy-statement
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

pub(crate) fn fetch_policy(options: &FetchWitnessPolicy) -> Result<Members, Failure> {
    let operators = options.operator_key.as_deref().map(read_operator_keys).transpose()?;
    let known = options.known_policy.as_deref().map(PolicyStatement::from_file).transpose()?;
    if let (Some(known), Some(operators)) = (&known, &operators) {
        check_operator(known.statement(), "the policy that you have", operators)?;
    }
    let client = options.service.client(false, Vec::new())?;
    let mut statement_path = options.out.clone().into_os_string();
    statement_path.push(".policy-statement");
    let statement_path = PathBuf::from(statement_path);
    let mut file = NewFile::create(&options.out)?;
    let mut statement_file = NewFile::create(&statement_path)?;
    let mut warnings = options.service.warnings();
    let warned = {
        let warnings = json!(warnings);
        move |failure: Failure| failure.with("warnings", warnings.clone())
    };
    let missing = |what: &str| {
        let message = format!("the service gives no signed statement with its {what}");
        warned(Failure::new(Exit::Protocol, "no-policy", message))
    };
    let broken = |what: &str, rule: &dyn std::fmt::Display| {
        let message = format!("the service sent a {what} statement that breaks a rule: {rule}");
        warned(Failure::new(Exit::Protocol, "policy", message))
    };
    let policy = client.fetch_policy_statement().map_err(|error| warned(error.into()))?;
    let policy = policy.ok_or_else(|| missing("policy"))?;
    let keys = client.fetch_keys_statement().map_err(|error| warned(error.into()))?;
    let keys = KeysStatement::read(keys.ok_or_else(|| missing("keys"))?)
        .map_err(|rule| broken("keys", &rule))?;
    let policy = PolicyStatement::read(policy).map_err(|rule| broken("policy", &rule))?;
    let of_one_log = policy.origin() == keys.origin()
        && policy.statement().issuer() == keys.statement().issuer();
    if !of_one_log {
        return Err(broken("policy", &"it is not one of the log that its keys statement names"));
    }
    match &operators {
        Some(operators) => {
            check_operator(policy.statement(), "the policy of the service", operators)
                .map_err(&warned)?;
            check_operator(keys.statement(), "the keys statement of the service", operators)
                .map_err(&warned)?;
        }
        None => warnings.push(NOT_SIGNED),
    }
    let newness = policy.compare(known.as_ref()).map_err(&warned)?;
    warnings.extend(log_policy::warning(newness));

    let made = format!(
        "# The log chose these witnesses. Keep only those that you trust.\nlog {}\n{}",
        keys.checkpoint_key(),
        policy.witness_lines().map_err(|rule| broken("policy", &rule))?
    );
    let read = Policy::read(made.as_bytes()).map_err(|error| broken("policy", &error))?;
    // Both are on the disk before one of them stays.
    file.write(made.as_bytes()).map_err(&warned)?;
    statement_file.write(policy.as_bytes()).map_err(&warned)?;
    file.keep_both(statement_file).map_err(&warned)?;
    let has_witnesses = !read.is_enough(|_| false);
    warnings.push(if has_witnesses { NOT_YOUR_CHOICE } else { NO_WITNESSES });
    let is_classical =
        |witness: &Witness| witness.key.signature_type() != SignatureType::MlDsa44Cosignature;
    if !read.is_enough(|witness| !is_classical(witness)) {
        warnings.push(
            "The witnesses with ML-DSA keys (FIPS 204) are too few for this quorum, so verify \
             needs --allow-classical-signatures.",
        );
    }
    let witnesses = read.witnesses().iter().map(|witness| {
        json!({
            "name": witness.key.name(),
            "url": witness.url,
            "post_quantum": !is_classical(witness),
        })
    });
    Ok(members(json!({
        "checked": operators.is_some(),
        "witness_policy": options.out.display().to_string(),
        "policy_statement_file": statement_path.display().to_string(),
        "number": policy.number(),
        "newness": newness.as_str(),
        "origin": keys.origin(),
        "witnesses": witnesses.collect::<Value>(),
        "witnesses_for_a_second_log": read.witnesses_for_a_second_log(),
        "warnings": warnings,
    })))
}
