// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! SRV-906: logs and witnesses that released versions made. This version has to
//! open them, or to have a command that converts them.
//!
//! Each directory in tests/logs has the name of a version. **What is in one is
//! never changed**, also if a test fails: then the program is wrong. The private
//! keys in it are for these tests alone.

mod common;
#[path = "common/certificates.rs"]
#[expect(dead_code, reason = "each file of tests uses a part of it")]
mod vectors;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::witness::{TestLog, ask, last, wait_until};
use common::{Directory, ISSUER, LOG, Server, draft, mode, program, sign};
use scitt::checkpoint::KeyLine;
use scitt::key::KeyType;
use scitt::receipt::{Receipt, TrustedLog};
use scitt::signer::SigningKey;
use scitt::statement::Statement;
use scitt::tree;
use scitt_server::{KeyState, Service};
use vectors::Vectors;

const CLASSICAL_ISSUER: &str = "https://old.example";
/// The private keys: the name of a file, a space, PKCS #8 in base64.
const PRIVATE_KEYS: &str = "private-keys.txt";

fn logs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/logs")
}

/// Runs a command that has to end well, and gives back its output.
fn run(command: &mut Command) -> String {
    let output = command.output().expect("it runs");
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{command:?}: {errors}");
    String::from_utf8(output.stdout).expect("a text")
}

/// A directory with a log and a witness that has signed for it.
struct Place(PathBuf);

impl Place {
    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn key(&self, name: &str) -> SigningKey {
        scitt_server::read_private_key(&self.at(name)).expect("a private key")
    }

    /// `scitt-server` with these words, and the log as `--data`.
    fn command(&self, words: &[&str]) -> Command {
        let mut command = program();
        command.args(words).arg("--data").arg(self.at("log"));
        command
    }

    /// Signs what `next` printed, and applies it.
    fn sign_and_apply(&self, kind: &str, json: &str) {
        let (text, signed) = (self.at("next.json"), self.at("next.cose"));
        fs::write(&text, json).expect("a file");
        let mut command = program();
        command.args([kind, "sign", "--key"]).arg(self.at("log/operator-key.pem"));
        run(command.arg("--out").arg(&signed).arg(&text));
        let mut apply = self.command(&[kind, "apply"]);
        run(apply.arg("--anchor").arg(self.at("log.anchor")).arg(&signed));
        fs::remove_file(signed).expect("the statement");
        fs::remove_file(text).expect("the text");
    }

    /// Lets a new key for ML-DSA-65 take the place of the one that signs. `how`
    /// and `more` say what becomes of that.
    fn new_receipt_key(&self, file: &str, how: &str, more: &[&str]) {
        let new = self.at("log").join(file);
        run(program().args(["keys", "make", "--out"]).arg(&new));
        let public = new.with_added_extension("pub");
        let old = self.service().receipt_key().thumbprint();
        let mut next = self.command(&["keys", "next"]);
        next.arg("--add").arg(&public).args([how, &hex::encode(old)]).args(more);
        let json = run(&mut next);
        self.sign_and_apply("keys", &json);
        fs::remove_file(public).expect("the public key");
    }

    fn service(&self) -> Service {
        let anchor = self.at("log.anchor");
        Service::open_with_anchor(&self.at("log"), Some(&anchor)).expect("the log")
    }

    fn register(&self, issuer: &str, key: &SigningKey, subject: &str) -> (Vec<u8>, Vec<u8>) {
        let service = self.service();
        assert_eq!(service.read_only(), None, "it registers");
        let statement = sign(key, draft(issuer, subject).key(key.public_key()));
        let done = service.register(&statement).expect("a registration");
        (statement, done.receipt().expect("a receipt").to_vec())
    }

    /// The log as somebody sees it who asks a witness.
    fn as_log(&self) -> TestLog {
        let lines = fs::read_to_string(self.at("log/checkpoint-public-keys.txt"));
        let line = lines.expect("the keys").lines().next().map(str::parse::<KeyLine>);
        let line = line.expect("a key").expect("a key line");
        let db = rusqlite::Connection::open(self.at("log/log.sqlite")).expect("the database");
        let mut query = db.prepare("SELECT id FROM entry ORDER BY number").expect("a query");
        let ids = query.query_map([], |row| row.get::<_, [u8; 32]>(0)).expect("the entries");
        let leaves = ids.map(|id| tree::leaf_hash(&id.expect("an entry"))).collect();
        TestLog::of(self.key("log/checkpoint-key.pem"), line, leaves)
    }

    fn witness(&self) -> Server {
        self.witness_at("127.0.0.1:0")
    }

    fn witness_at(&self, address: &str) -> Server {
        let logs = self.at("logs");
        fs::write(&logs, format!("log {}\n", self.as_log().line)).expect("a file");
        let mut command = program();
        command.args(["witness", "serve", "--plain-http", "--listen", address, "--data"]);
        command.arg(self.at("witness")).arg("--logs").arg(&logs);
        Server::run(command).expect("the witness starts")
    }
}

/// A copy of what a released version made, with its private keys in place.
fn copy(version: &Path) -> (Directory, Place) {
    let directory = Directory::new();
    let place = Place(directory.path().to_owned());
    for part in ["log", "witness"] {
        fs::create_dir(place.at(part)).expect("a directory");
    }
    let files = fs::read_to_string(version.join("files.txt")).expect("the list");
    for file in files.lines() {
        fs::copy(version.join(file), place.at(file)).expect(file);
    }
    let keys = fs::read_to_string(version.join(PRIVATE_KEYS)).expect("the private keys");
    for line in keys.lines() {
        let (file, key) = line.split_once(' ').expect("a name and a key");
        let label = "PRIVATE KEY";
        let pem = format!("-----BEGIN {label}-----\n{key}\n-----END {label}-----\n");
        fs::write(place.at(file), pem).expect(file);
        mode(&place.at(file), 0o600);
    }
    (directory, place)
}

/// SRV-241: its policy has version 2, and does not name the entry rule.
#[test]
fn a_log_of_0_1_0_alpha_3_opens() {
    let (_directory, place) = copy(&logs().with_file_name("log-0.1.0-alpha.3"));
    let size = || scitt_server::verify(&place.at("log"), &[]).expect("a good log").size();
    assert_eq!(size(), 3, "as it is");
    place.register(ISSUER, &place.key("issuer.pem"), "urn:example:new");
    let json = run(&mut place.command(&["policy", "next"]));
    for member in ["\"version\": 3", "\"entry_rule\": \"sha-256-of", "\"RFC9162_SHA256\""] {
        assert!(json.contains(member), "{member}: {json}");
    }
    place.sign_and_apply("policy", &json);
    place.register(ISSUER, &place.key("issuer.pem"), "urn:example:newer");
    assert_eq!(size(), 6, "with a policy of version 3");
}

/// SRV-314: 0.4.0 wrote no last good time, so nothing says whether a log that it left
/// was quiet or its clock is wrong now. The update must not stop that log. This one
/// has no entry since 1 November 2026.
#[test]
fn a_quiet_log_of_0_4_0_goes_on_after_the_update() {
    let (_directory, place) = copy(&logs().with_file_name("log-0.4.0-quiet"));
    let errors = place.at("errors");
    let start = || {
        let file = fs::File::create(&errors).expect("a file");
        let server = Server::run_with(serving(&place), file.into()).expect("it starts");
        let said = || fs::read_to_string(&errors).expect("the output");
        wait_until("it looks at the clock", || said().contains("CLOCK") || said().contains("READ"));
        (server, said())
    };
    let clock = place.at("log/clock");
    let (server, said) = start();
    assert!(said.contains("CLOCK TAKEN: ") && !said.contains("READ-ONLY: "), "{said}");
    wait_until("the time is written down", || clock.exists());
    drop(server);

    // That was once. Without the file it is a log of this version that lost it.
    fs::remove_file(&clock).expect("the last good time");
    let (server, said) = start();
    assert!(!said.contains("CLOCK TAKEN: ") && said.contains("READ-ONLY: the clock "), "{said}");
    let key = place.key("issuer.pem");
    let new = sign(&key, draft(ISSUER, "urn:example:new").key(key.public_key()));
    assert_eq!(server.post(&new).status, 503, "it does not know whether the clock is right");
    drop(server);

    // A command that changes the log goes on after the update, too.
    let (_directory, place) = copy(&logs().with_file_name("log-0.4.0-quiet"));
    let json = run(&mut place.command(&["policy", "next"]));
    place.sign_and_apply("policy", &json);
    place.register(ISSUER, &place.key("issuer.pem"), "urn:example:new");
}

/// The format of the database, and how many tables it has.
fn format(place: &Place) -> (i32, i32) {
    let db = rusqlite::Connection::open(place.at("log/log.sqlite")).expect("the database");
    let number = |sql: &str| db.query_row(sql, [], |row| row.get(0)).expect("a number");
    (number("PRAGMA user_version"), number("SELECT count(*) FROM sqlite_schema WHERE sql <> ''"))
}

fn serving(place: &Place) -> Command {
    let mut serve = place.command(&["serve", "--plain-http", "--listen", "127.0.0.1:0"]);
    serve.arg("--anchor").arg(place.at("log.anchor"));
    serve
}

/// SRV-905: who only reads a log of 0.1.0 leaves it as it is. The first start of
/// `serve` brings it to the format of today, and says so once.
#[test]
fn a_log_of_0_1_0_is_converted_by_the_first_start() {
    let (_directory, place) = copy(&logs().join("0.1.0"));
    let old = format(&place);
    assert_eq!(old.0, 6, "the format of 0.1.0");
    let verify = || scitt_server::verify(&place.at("log"), &[]).expect("a good log").size();
    assert_eq!(verify(), SIZE);
    run(&mut place.command(&["policy", "next"]));
    run(place.command(&["backup"]).arg("--out").arg(place.at("backup")));
    drop(place.service());
    assert_eq!(format(&place), old, "after commands that read");
    // A log that is not known to be the newest state is not converted either.
    let anchor = place.at("log.anchor");
    fs::rename(&anchor, place.at("away")).expect("the anchor file");
    let output = place.command(&["override", "next"]).arg("--anchor").arg(&anchor).output();
    assert!(output.expect("it runs").status.success(), "an override is possible");
    let server = Server::run(serving(&place)).expect("it starts");
    assert_eq!(server.get("/").status, 200, "it answers");
    drop(server);
    assert_eq!(format(&place), old, "it is read-only");
    fs::rename(place.at("away"), &anchor).expect("the anchor file");

    let errors = place.at("errors");
    for is_first in [true, false] {
        let file = fs::File::create(&errors).expect("a file");
        let server = Server::run_with(serving(&place), file.into()).expect("it starts");
        assert_eq!(server.get("/").status, 200, "it answers");
        assert_eq!(format(&place).0, 7, "without a new entry");
        let statement = sign(
            &place.key("issuer.pem"),
            draft(ISSUER, &format!("urn:example:{is_first}"))
                .key(place.key("issuer.pem").public_key()),
        );
        assert_eq!(server.post(&statement).status, 201, "it goes on");
        drop(server);
        let said = fs::read_to_string(&errors).expect("the output");
        assert_eq!(said.contains("CONVERTED: "), is_first, "{said}");
    }
    assert_eq!(verify(), SIZE + 2);

    // The commands that change the log do it too.
    let (_directory, place) = copy(&logs().join("0.1.0"));
    let json = run(&mut place.command(&["policy", "next"]));
    place.sign_and_apply("policy", &json);
    assert_eq!(format(&place).0, 7);
}

/// SRV-905, SRV-743: `restore` converts the log with the step that brings the
/// entries, and an export of it does not.
#[test]
fn a_log_of_0_1_0_gets_its_lost_entries_back() {
    let version = logs().join("0.1.0");
    let ((_one, place), (_other, longer)) = (copy(&version), copy(&version));
    let old = format(&place);
    longer.register(ISSUER, &longer.key("issuer.pem"), "urn:example:new");
    let files = place.at("files");
    let export = |place: &Place| scitt_server::export(&place.at("log"), &files).expect("a log");
    assert_eq!(export(&place), SIZE);
    assert_eq!(format(&place), old, "an export only reads");
    assert_eq!(export(&longer), SIZE + 1);

    let log = scitt_server::PublicLog::new(files.to_str().expect("a text"));
    let anchor = longer.at("log.anchor");
    let restore =
        || scitt_server::restore(&place.at("log"), &log, None, Some(anchor.as_path()), &[]);
    let checkpoint = files.join("tlog/1/checkpoint");
    let good = fs::read_to_string(&checkpoint).expect("the checkpoint");
    let forged = format!("{good}\u{2014} log.example/tlog/1 AAAAAAAAAAAAAAAA\n");
    fs::write(&checkpoint, forged).expect("the checkpoint");
    restore().expect_err("a checkpoint that no start takes");
    assert_eq!(format(&place), old, "nothing is changed");
    fs::write(&checkpoint, good).expect("the checkpoint");
    let done = restore().expect("the entry is back");
    assert_eq!((done.before(), done.size(), done.is_known_to_anchor()), (SIZE, SIZE + 1, true));
    assert_eq!(format(&place).0, 7);
    let size = scitt_server::verify(&place.at("log"), &[]).expect("a good log").size();
    assert_eq!(size, SIZE + 1);
}

/// SRV-905: the change is whole or not there, whenever the process ends.
#[test]
fn a_kill_leaves_one_format_or_the_other() {
    let (_directory, place) = copy(&logs().join("0.1.0"));
    let old = format(&place);
    let database = place.at("log/log.sqlite");
    let original = fs::read(&database).expect("the database");

    // Somebody else writes, so the change waits in the middle.
    let mut db = rusqlite::Connection::open(&database).expect("the database");
    let kind = rusqlite::TransactionBehavior::Immediate;
    let other = db.transaction_with_behavior(kind).expect("a transaction");
    let mut child =
        serving(&place).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("it runs");
    std::thread::sleep(std::time::Duration::from_millis(500));
    child.kill().expect("killed");
    child.wait().expect("ended");
    drop(other);
    drop(db);
    assert_eq!(format(&place), old, "nothing has changed");

    let mut new = None;
    for round in 0..40 {
        for file in ["log/log.sqlite-wal", "log/log.sqlite-shm"] {
            let _ = fs::remove_file(place.at(file));
        }
        fs::write(&database, &original).expect("the old database");
        let mut child =
            serving(&place).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("it runs");
        std::thread::sleep(std::time::Duration::from_millis(3 * round));
        child.kill().expect("killed");
        child.wait().expect("ended");
        let found = format(&place);
        if found != old {
            assert_eq!(found, (7, old.1 + 4), "round {round}: all or nothing");
            new = Some(found);
        }
        let verified = scitt_server::verify(&place.at("log"), &[]).expect("a good log");
        assert_eq!(verified.size(), SIZE, "round {round}");
    }
    let server = Server::run(serving(&place)).expect("it starts");
    assert_eq!(server.get("/").status, 200, "it answers");
    drop(server);
    let last = format(&place);
    assert!(last.0 == 7 && new.is_none_or(|new| new == last), "{last:?}");
}

/// The number of entries that [`write_the_files`] makes, and of those that the
/// witness has signed.
const SIZE: u64 = 10;
const SIGNED: u64 = 8;

#[test]
fn the_files_of_every_released_version_open() {
    let mut versions = 0;
    for version in logs().read_dir().expect("the logs") {
        let version = version.expect("a directory").path();
        let name = version.display();
        let (_directory, place) = copy(&version);

        // The log, as it is.
        let verified = scitt_server::verify(&place.at("log"), &[]).expect("a good log");
        assert_eq!(verified.size(), SIZE, "{name}");
        let service = place.service();
        assert_eq!(service.read_only(), None, "{name}: the anchor file is good");
        let states: Vec<_> = service.receipt_keys().iter().map(|key| key.state().clone()).collect();
        assert!(
            matches!(
                states.as_slice(),
                [KeyState::Active, KeyState::Retired, KeyState::Withdrawn { .. }, KeyState::Active]
            ),
            "{name}: {states:?}"
        );
        // A receipt from before two changes of the keys, and one of now.
        let statement = fs::read(version.join("statement.cose")).expect("a statement");
        let old = fs::read(version.join("receipt.cose")).expect("a receipt");
        let id = Statement::read(&statement).expect("a statement").cose().entry();
        let keys = service.receipt_keys().iter().map(|key| key.key().clone()).collect();
        let trusted = TrustedLog::with_keys(keys).named(LOG);
        let new = service.receipt(&id).expect("the log").expect("a receipt");
        let times = [&old, &new].map(|receipt| {
            let receipt = Receipt::read(receipt).expect("a receipt");
            receipt.verify(&id, &trusted).expect("a good receipt").registered_at()
        });
        assert!(times[0].is_some() && times[0] == times[1], "{name}: {times:?}");
        drop(service);

        // It goes on, with new entries, a new policy and new keys.
        let issuer = place.key("issuer.pem");
        place.register(ISSUER, &issuer, "urn:example:new");
        let json = run(&mut place.command(&["policy", "next"]));
        place.sign_and_apply("policy", &json);
        place.new_receipt_key("receipt-key-new.pem", "--retire", &[]);
        place.register(ISSUER, &issuer, "urn:example:newer");
        let verified = scitt_server::verify(&place.at("log"), &[]).expect("a good log");
        assert_eq!(verified.size(), SIZE + 4, "{name}");

        // The witness has its state and its evidence, and goes on.
        let evidence =
            run(program().args(["witness", "evidence", "--data"]).arg(place.at("witness")));
        for kind in ["FORK: log.example/tlog/1 ", "NO PROOF: log.example/tlog/1 "] {
            assert!(evidence.contains(kind), "{name}: {evidence}");
        }
        let log = place.as_log();
        let witness = place.witness();
        assert_eq!(last(witness.address, &log).status, 200, "{name}: the last checkpoint");
        let reply = ask(witness.address, &log.request(0, SIZE)).expect("an answer");
        assert_eq!((reply.status, reply.body), (409, format!("{SIGNED}\n").into_bytes()), "{name}");
        let reply = ask(witness.address, &log.request(SIGNED, SIZE + 4)).expect("an answer");
        assert_eq!(reply.status, 200, "{name}: a cosignature");
        versions += 1;
    }
    assert!(versions > 0, "no log");
}

/// The entries of the second log, and those under its newest checkpoint with a
/// quorum. The last entry waits for its receipt.
const WITNESSED_SIZE: u64 = 6;
const WITNESSED: u64 = 5;

/// A log since format 7 can have witnesses, receipts that wait for them, issuers with
/// certificates, and entries that `restore` gave back.
#[test]
fn the_witnessed_logs_of_every_released_version_open() {
    let mut versions = 0;
    for version in logs().read_dir().expect("the logs") {
        let version = version.expect("a directory").path();
        let name = version.display();
        let files = version.join("witnessed");
        if !files.is_dir() {
            assert!(version.ends_with("0.1.0"), "{name}: 0.1.0 had none of it");
            continue;
        }
        let (_directory, place) = copy(&files);
        let size = || scitt_server::verify(&place.at("log"), &[]).expect("a good log").size();
        assert_eq!(size(), WITNESSED_SIZE, "{name}");

        let mut command = serving(&place);
        command.arg("--allow-http-to-witnesses");
        let server = Server::run(command).expect("it starts");
        let signed = server.get("/tlog/1/checkpoint");
        let signed = scitt::checkpoint::SignedCheckpoint::read(&signed.body);
        let signed = signed.expect("a checkpoint with a quorum");
        assert_eq!(signed.checkpoint().size(), WITNESSED, "{name}");
        assert_eq!(server.get("/tlog/1/checkpoint/newest").status, 200, "{name}");
        // The receipt from then, and one of now for the same statement.
        let service_key = fs::read_to_string(place.at("log/receipt-public-key.pem"));
        let key = scitt::key::PublicKey::from_pem(&service_key.expect("the key")).expect("a key");
        let trusted = TrustedLog::with_key(key).named(LOG);
        for file in ["key", "certificate", "restored"] {
            let statement = fs::read(files.join(format!("{file}.statement"))).expect("a statement");
            let id = Statement::read(&statement).expect("a statement").cose().entry();
            let then = fs::read(files.join(format!("{file}.receipt"))).expect("a receipt");
            let reply = server.post(&statement);
            assert_eq!(reply.status, 201, "{name}: {file}: {}", reply.head);
            let times = [&then, &reply.body].map(|receipt| {
                let receipt = Receipt::read(receipt).expect("a receipt");
                receipt.verify(&id, &trusted).expect("a good receipt").registered_at()
            });
            assert!(times[0].is_some() && times[0] == times[1], "{name}: {file}: {times:?}");
        }
        let waits = fs::read(files.join("waits.statement")).expect("a statement");
        assert_eq!(server.post(&waits).status, 202, "{name}: no witness signed it");
        // It goes on.
        let key = place.key("issuer.pem");
        let new = sign(&key, draft(ISSUER, "urn:example:new").key(key.public_key()));
        assert_eq!(server.post(&new).status, 202, "{name}: a new entry");
        drop(server);
        assert_eq!(size(), WITNESSED_SIZE + 1, "{name}");
        versions += 1;
    }
    assert!(versions > 0, "no log");
}

/// Makes the files of this version, once, right before its release:
/// `cargo test -p scitt-server --test old_logs -- --ignored`.
#[test]
#[ignore = "it writes the files that the other test reads"]
fn write_the_files() {
    let version = logs().join(env!("CARGO_PKG_VERSION"));
    fs::create_dir_all(logs()).expect("a directory");
    fs::create_dir(&version).expect("files of a version are never written again");
    // The log stores the path of its anchor file.
    let place = Place(PathBuf::from("/tmp/scitt-server-example"));
    fs::create_dir(&place.0).expect("a new directory");
    let make = |name: &str, kind| {
        let key = SigningKey::generate(kind).expect("a key");
        fs::write(place.at(name), key.to_pkcs8_pem().expect("a PEM text").as_str()).expect(name);
        mode(&place.at(name), 0o600);
        let public = place.at(name).with_added_extension("pub");
        fs::write(&public, key.public_key().to_pem()).expect("a public key");
        (key, public)
    };
    let (issuer, issuer_file) = make("issuer.pem", KeyType::MlDsa65);
    let (classical, classical_file) = make("classical-issuer.pem", KeyType::Ed25519);
    let (_, operator_file) = make("second-operator.pem", KeyType::MlDsa87);
    let mut init = place.command(&["init", "--url", LOG]);
    init.args(["--classical-receipt-key", "--classical-checkpoint-key", "--allow-removal"]);
    init.arg("--issuer").arg(ISSUER).arg(issuer_file).arg("--classical-issuer");
    init.arg(CLASSICAL_ISSUER).arg(classical_file).arg("--operator-key").arg(operator_file);
    run(&mut init);

    let (statement, receipt) = place.register(ISSUER, &issuer, "urn:example:1");
    place.register(CLASSICAL_ISSUER, &classical, "urn:example:2");
    let mut next = place.command(&["policy", "next", "--remove-issuer", CLASSICAL_ISSUER]);
    let json = run(&mut next).replace("\"runs_until\": null", "\"runs_until\": \"2036-12-31\"");
    assert!(json.contains("2036"), "{json}");
    place.sign_and_apply("policy", &json);
    place.new_receipt_key("receipt-key-2.pem", "--withdraw", &["1798000000", "an example"]);
    let more = ["--no-classical-checkpoint-key"];
    place.new_receipt_key("receipt-key-3.pem", "--retire", &more);
    place.register(ISSUER, &issuer, "urn:example:3");
    // Nothing confirms the log any more, and the operator lets it go on.
    fs::remove_file(place.at("log.anchor")).expect("the anchor file");
    let json = run(&mut place.command(&["override", "next"]));
    place.sign_and_apply("override", &json);
    place.register(ISSUER, &issuer, "urn:example:4");

    let mut init = program();
    init.args(["witness", "init", "--name", "witness.example/1", "--data"]);
    run(init.arg(place.at("witness")));
    let log = place.as_log();
    let witness = place.witness();
    // The second one is another version, and the last one has the proof for
    // another size.
    let wrong = log.request(4, SIZE).replacen("old 4\n", &format!("old {SIGNED}\n"), 1);
    for (request, status) in [
        (log.request(0, SIGNED), 200),
        (log.other_from(0).request(SIGNED, SIGNED), 422),
        (wrong, 422),
    ] {
        let reply = ask(witness.address, &request).expect("an answer");
        assert_eq!(reply.status, status, "{}", reply.head);
    }
    drop(witness);

    fs::write(version.join("statement.cose"), statement).expect("a file");
    fs::write(version.join("receipt.cose"), receipt).expect("a file");
    store(&place, &version);
    write_the_witnessed_log(&version.join("witnessed"));
}

/// The second log. It ends with an entry that no witness has signed.
fn write_the_witnessed_log(to: &Path) {
    fs::create_dir(to).expect("a new directory");
    let place = Place(PathBuf::from("/tmp/scitt-server-example"));
    fs::create_dir(&place.0).expect("a new directory");
    let mut init = program();
    init.args(["witness", "init", "--name", "witness.example/1", "--data"]);
    let line = run(init.arg(place.at("witness")));
    let line = line.split_whitespace().find(|word| word.parse::<KeyLine>().is_ok());
    let line = line.expect("the key of the witness");
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|port| port.local_addr());
    let address = port.expect("a port").to_string();
    let policy = place.at("witnesses.txt");
    fs::write(&policy, format!("witness w {line} http://{address}\nquorum w\n")).expect("a file");

    let vectors = Vectors::load();
    let root = place.at("root.txt");
    let bytes = vectors.certificate("root-long");
    let text = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
    let text = format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n");
    fs::write(&root, text).expect("a file");
    let key = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    fs::write(place.at("issuer.pem"), pem.as_str()).expect("a file");
    mode(&place.at("issuer.pem"), 0o600);
    let public = place.at("issuer.pem.pub");
    fs::write(&public, key.public_key().to_pem()).expect("a file");
    let mut init = place.command(&["init", "--url", LOG, "--receipt-after-quorum", "true"]);
    init.arg("--issuer").arg(ISSUER).arg(public).arg("--issuer-root").arg(ISSUER).arg(root);
    run(init.arg("--witnesses").arg(policy));

    let start = || {
        let mut command = serving(&place);
        command.args(["--allow-http-to-witnesses", "--witness-interval", "1"]);
        Server::run(command).expect("it starts")
    };
    let register = |server: &Server, name: &str, statement: &[u8]| {
        fs::write(to.join(format!("{name}.statement")), statement).expect("a file");
        let mut reply = None;
        wait_until("the receipt", || {
            let answer = server.post(statement);
            let done = matches!(answer.status, 200 | 201);
            reply = Some(answer);
            done
        });
        let receipt = reply.expect("an answer").body;
        fs::write(to.join(format!("{name}.receipt")), receipt).expect("a file");
    };
    let by_key = |subject: &str| sign(&key, draft(ISSUER, subject).key(key.public_key()));
    let database = place.at("log/log.sqlite");
    let older = place.at("older");

    let witness = place.witness_at(&address);
    let server = start();
    register(&server, "key", &by_key("urn:example:key"));
    drop(server);
    run(place.command(&["backup"]).arg("--out").arg(&older));
    let server = start();
    register(&server, "certificate", &vectors.statement("long"));
    drop(server);
    // The last entry is lost, and comes back.
    run(place.command(&["export"]).arg("--out").arg(place.at("export")));
    for end in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(place.at(&format!("log/log.sqlite{end}")));
    }
    fs::copy(older.join("log.sqlite"), &database).expect("a copy");
    run(place.command(&["restore"]).arg("--from").arg(place.at("export")));
    let server = start();
    register(&server, "restored", &by_key("urn:example:restored"));
    drop(witness);
    let waits = by_key("urn:example:waits");
    assert_eq!(server.post(&waits).status, 202, "it waits");
    fs::write(to.join("waits.statement"), waits).expect("a file");
    drop(server);

    let db = rusqlite::Connection::open(&database).expect("the database");
    let count = |table: &str| {
        let sql = format!("SELECT count(*) FROM {table}");
        db.query_row(&sql, [], |row| row.get::<_, u64>(0)).expect("a number")
    };
    assert_eq!(["cosigned", "quorum", "restored", "state"].map(count), [1; 4], "all of it");
    drop(db);
    store(&place, to);
}

/// Stores the files of `place`, with its private keys in a list, and removes it.
fn store(place: &Place, version: &Path) {
    let (mut files, mut keys) = (Vec::new(), Vec::new());
    for part in ["", "log/", "witness/"] {
        if !part.is_empty() {
            fs::create_dir(version.join(part)).expect("a directory");
        }
        for file in place.at(part).read_dir().expect("the files") {
            let file = file.expect("a file");
            let name = format!("{part}{}", file.file_name().display());
            if file.path().extension() == Some("pem".as_ref()) && !name.contains("public") {
                let pem = fs::read_to_string(file.path()).expect("a private key");
                let key: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
                keys.push(format!("{name} {key}\n"));
            } else if name.starts_with("log/log.") || name.starts_with("witness/witness.") {
                // Everything in one file, as after an orderly end.
                if file.path().extension() == Some("sqlite".as_ref()) {
                    let db = rusqlite::Connection::open(file.path()).expect("the database");
                    let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
                    db.query_row(sql, [], |_| Ok(())).expect("the write-ahead log is moved");
                    fs::copy(file.path(), version.join(&name)).expect("a copy");
                    files.push(name + "\n");
                }
            } else if !name.ends_with("/lock") && (name == "log.anchor" || name.contains("public"))
            {
                fs::copy(file.path(), version.join(&name)).expect("a copy");
                files.push(name + "\n");
            }
        }
    }
    files.sort();
    keys.sort();
    fs::write(version.join("files.txt"), files.concat()).expect("a file");
    fs::write(version.join(PRIVATE_KEYS), keys.concat()).expect("a file");
    fs::remove_dir_all(&place.0).expect("the directory");
}
