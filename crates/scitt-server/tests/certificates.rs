// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Issuers that the policy knows by a certificate. The rules for a path are
//! tested in `src/roots.rs`.

mod common;
#[path = "common/certificates.rs"]
mod vectors;

use std::path::Path;
use std::process::Output;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::signed_again::{entries, sign_again};
use common::{Directory, ISSUER, LOG, Log, program};
use rusqlite::Connection;
use scitt::certificate::PathRules;
use scitt::receipt::{Receipt, TrustedLog};
use scitt::statement::Statement;
use scitt_server::{
    PublicLog, Service, Verified, Watch, export, follow, restore, verify, verify_public,
};
use vectors::Vectors;

fn pem(certificate: &[u8]) -> String {
    let text = STANDARD.encode(certificate);
    format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n")
}

/// SRV-211, SRV-220: registered, and checked again with the time of the entry.
#[test]
fn an_issuer_registers_with_a_certificate() {
    let vectors = Vectors::load();
    let log = Log::with(|setup| setup.issuer_root(ISSUER, vectors.root("root-long")));
    let bytes = vectors.statement("long");
    let server = log.start();
    let reply = server.post(&bytes);
    assert_eq!(reply.status, 201, "{}", String::from_utf8_lossy(&reply.body));
    let word = server.post(&vectors.statement("es256-long")).word();
    assert_eq!(word, "algorithm", "a classical one, and the row has none");
    assert_eq!(server.post(&log.statement("urn:example:key")).status, 201, "a key beside it");
    drop(server);

    let service = Service::open(log.path()).expect("the log");
    let statement = Statement::read(&bytes).expect("a statement");
    let receipt = Receipt::read(&reply.body).expect("a receipt");
    let trusted = TrustedLog::with_key(service.receipt_key().clone()).named(LOG);
    drop(service);
    // Offline: the certificates, then the receipt.
    let roots = [vectors.root("root-long")];
    let verified = statement
        .verify_with_certificates(&roots, &PathRules::default(), 1_798_000_000)
        .expect("good certificates");
    let registered = receipt.verify_statement(&verified, &trusted).expect("a good receipt");
    assert!(registered.receipt().registered_at().is_some(), "the time for the certificates");

    assert_eq!(verify(log.path(), &[]).expect("a good log").size(), 4);
    // 2100 and 2019: a clock says so. The certificate is from 2020 to 2099.
    let set = |time: u64| {
        let db = Connection::open(log.database()).expect("the database");
        db.execute("UPDATE entry SET time = ?1 WHERE number = 2", [time]).expect("a change");
        verify(log.path(), &[]).map(|_| ()).map_err(|error| error.to_string())
    };
    for time in [4_102_444_800, 1_560_000_000] {
        let error = set(time).expect_err("not valid at that time");
        assert!(error.contains("entry 2") && error.contains("certificate-time"), "{error}");
    }
    assert_eq!(set(1_600_000_000), Ok(()), "a time at which it was valid");
}

/// SRV-211: what is in the log has its receipt, also when a certificate is no
/// longer valid. A new statement with it is refused.
#[test]
fn a_registered_statement_keeps_its_receipt() {
    let vectors = Vectors::load();
    let log = Log::with(|setup| setup.issuer_root(ISSUER, vectors.root("root-long")));
    let bytes = vectors.statement("long");
    let service = Service::open(log.path()).expect("the log");
    let first = service.register(&bytes).expect("a registration");
    drop(service);
    // The clock went on to 2100, after the certificates.
    let set = |time: u64| {
        let db = Connection::open(log.database()).expect("the database");
        db.execute("UPDATE entry SET time = ?1 WHERE number = 1", [time]).expect("a change");
    };
    set(4_102_444_800);
    let service = Service::open(log.path()).expect("the log");
    let again = service.register(&bytes).expect("its receipt");
    assert_eq!(again.id(), first.id());
    assert_eq!(service.size().expect("a size"), 3, "no new entry");
    drop(service);

    let empty = Log::with(|setup| setup.issuer_root(ISSUER, vectors.root("root-long")));
    let service = Service::open(empty.path()).expect("the log");
    let error = service.register(&vectors.statement("past")).map(|_| ()).expect_err("expired");
    assert!(error.to_string().contains("certificate-time"), "{error}");
    drop(service);
    // SRV-314: while the clock is far ahead, nobody is told that a certificate ended.
    let db = Connection::open(empty.database()).expect("the database");
    db.execute("UPDATE entry SET time = time - 40 * 86400", []).expect("a change");
    db.execute("DELETE FROM state", []).expect("a change");
    let service = Service::open(empty.path()).expect("the log");
    let error = service.register(&vectors.statement("past")).map(|_| ()).expect_err("no entry");
    assert!(error.to_string().contains("read-only"), "{error}");
}

/// SRV-725, SRV-226: `follow`, `export`, `verify --from` and `restore` judge an
/// entry at its own time, long after a certificate has ended.
#[test]
fn a_copy_judges_certificates_at_the_time_of_the_entry() {
    const THEN: u64 = 1_600_000_000;
    const LATER: u64 = 1_798_000_000;
    let vectors = Vectors::load();
    let log = Log::with(|setup| {
        let setup = setup.issuer_root(ISSUER, vectors.root("root-long"));
        setup.classical_issuer_root(ISSUER, vectors.root("root-p256"))
    });
    let files = log.beside("export");
    export(log.path(), &files).expect("an export");
    let mut all = entries(&files);
    for (time, _) in &mut all {
        *time = THEN;
    }
    // The certificate of the first ended in 2020. The second is signed with ML-DSA,
    // and only its root is classical.
    all.push((THEN, vectors.statement("past")));
    all.push((LATER, vectors.statement("classical-root")));
    sign_again(&log, &files, &all, LATER);

    let from = |place: &Path| PublicLog::new(place.to_str().expect("a text"));
    let check = |what: &str, found: Result<Verified, scitt_server::Error>| {
        let found = found.expect(what);
        assert_eq!(found.size(), 4, "{what}");
        assert_eq!(found.classical().collect::<Vec<_>>(), [(ISSUER, 1)], "{what}");
    };
    check("the log", verify_public(&from(&files), &[]));
    let (copy, again) = (log.beside("copy"), log.beside("again"));
    let copied = follow(&from(&files), &copy, &Watch::default(), |_| Ok(()));
    assert_eq!(copied.expect("a copy").size(), 4);
    check("the copy", verify_public(&from(&copy), &[]));
    assert_eq!(export(&copy, &again), Ok(4));
    check("its export", verify_public(&from(&again), &[]));
    for end in ["", "-wal", "-shm"] {
        std::fs::remove_file(log.path().join(format!("log.sqlite{end}"))).ok();
    }
    restore(log.path(), &from(&again), Some(LOG), None, &[]).expect("the log again");
    check("the restored log", verify(log.path(), &[]));

    // A log that let it in after its end broke its own policy.
    all[2].0 = LATER;
    sign_again(&log, &files, &all, LATER);
    let other = log.beside("other");
    for found in [
        verify_public(&from(&files), &[]).map(|_| ()),
        follow(&from(&files), &other, &Watch::default(), |_| Ok(())).map(|_| ()),
    ] {
        let error = found.expect_err("it had ended").to_string();
        assert!(error.contains("entry 2") && error.contains("certificate-time"), "{error}");
    }
}

fn run(arguments: &[&str]) -> Output {
    program().args(arguments).output().expect("an end")
}

/// SRV-225, SRV-226: the commands take a root, and a classical one only by its own
/// option.
#[test]
fn the_commands_take_roots() {
    let vectors = Vectors::load();
    let directory = Directory::new();
    let file = |name: &str, text: String| {
        let path = directory.path().join(name);
        std::fs::write(&path, text).expect("a file");
        path.to_str().expect("a text").to_owned()
    };
    let root = file("root.pem", pem(&vectors.certificate("root-long")));
    let classical = file("classical.pem", pem(&vectors.certificate("root-p256-long")));
    let leaf = file("leaf.pem", pem(&vectors.certificate("leaf-long")));
    let two = file("two.pem", pem(&vectors.certificate("root-long")).repeat(2));
    let data = directory.path().join("log").to_str().expect("a text").to_owned();
    let init = ["init", "--data", &data, "--url", LOG];
    for (option, file, says) in [
        ("--issuer-root", &classical, "not one for ML-DSA"),
        ("--classical-issuer-root", &root, "not a classical one"),
        ("--issuer-root", &leaf, "may not issue others"),
        ("--issuer-root", &two, "more than one certificate"),
    ] {
        let done = run(&[&init[..], &[option, ISSUER, file]].concat());
        let errors = String::from_utf8_lossy(&done.stderr);
        assert!(!done.status.success() && errors.contains(says), "{option} {file}: {errors}");
        assert!(!Path::new(&data).exists(), "no log");
    }
    let done = run(&[&init[..], &["--classical-issuer-root", ISSUER, &classical]].concat());
    let errors = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success() && errors.contains("CLASSICAL"), "{errors}");
    let service = Service::open(Path::new(&data)).expect("the log");
    service.register(&vectors.statement("es256-long")).expect("a registration");
    drop(service);
    let checked = verify(Path::new(&data), &[]).expect("a good log");
    let marked: Vec<_> = checked.classical().collect();
    assert_eq!(marked, [(ISSUER, 1)], "the mark in the log");

    let done = run(&["policy", "next", "--data", &data, "--issuer-root", ISSUER, &root]);
    let json: serde_json::Value = serde_json::from_slice(&done.stdout).expect("JSON");
    let table =
        ["root-p256-long", "root-long"].map(|name| STANDARD.encode(vectors.certificate(name)));
    assert_eq!(json["trusted_certificates"], serde_json::json!(table));
    let names =
        ["root-p256-long", "root-long"].map(|name| hex::encode(vectors.root(name).fingerprint()));
    assert_eq!(json["issuers"][0]["roots"], serde_json::json!(names));

    // Another issuer under a root that is there takes its name alone, and the
    // certificate of the one that goes, goes with it.
    let next = ["policy", "next", "--data", &data, "--remove-issuer", ISSUER];
    let other = ["--issuer-root", "https://other.example", &root];
    let done = run(&[&next[..], &other].concat());
    let json: serde_json::Value = serde_json::from_slice(&done.stdout).expect("JSON");
    assert_eq!(json["trusted_certificates"], serde_json::json!(table[1..]));
    assert_eq!(json["issuers"][0]["roots"], serde_json::json!(names[1..]));
}
