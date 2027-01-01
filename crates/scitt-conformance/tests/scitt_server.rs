// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service of this project, in the process of the test.

mod common;

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use common::{Ended, ISSUER, run, write_key};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt_server::witness::{self, Witness, WitnessOptions};
use scitt_server::{MadeCertificates, Options, Service, Setup, Tls, WitnessAccess};

const NAME: &str = "https://log.example";

/// The size of the log, the second line of its checkpoint.
fn size(address: SocketAddr) -> u64 {
    let mut stream = TcpStream::connect(address).expect("a connection");
    write!(stream, "GET /tlog/1/checkpoint HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .expect("a request");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    let (_, checkpoint) = answer.split_once("\r\n\r\n").expect("a body");
    checkpoint.lines().nth(1).expect("a size").parse().expect("a number")
}

/// `expected` is how many the run got.
fn check(ended: &Ended, expected: usize) {
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    let receipts = ended.json["receipts"].as_array().expect("a list");
    assert_eq!(receipts.len(), expected);
    for receipt in receipts {
        // SRV-501.
        assert_eq!(receipt["iss"], NAME);
        assert_eq!(receipt["sub"], "urn:example:scitt-conformance");
        assert_eq!(receipt["entry_rule"], "sha256");
        assert!(receipt["iat"].is_u64());
        assert_eq!(receipt["iat"], receipts[0]["iat"], "the time of registration");
    }
}

#[test]
fn scitt_server_passes_every_check_that_it_can_show() {
    for algorithm in [Algorithm::MlDsa65, Algorithm::MlDsa87] {
        let place = tempfile::tempdir().expect("a directory");
        let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let key = write_key(&place, &issuer);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let url = format!("http://{address}");
        let setup = Setup::new(&url)
            .allow_http()
            .algorithm(algorithm)
            .name(NAME)
            .issuer(ISSUER, issuer.public_key().clone());
        let log = place.path().join("log");
        scitt_server::init(&log, &setup).expect("a log");
        let service = Service::open(&log).expect("a service");
        // It ends with the process.
        let options = Options::default().plain_http();
        std::thread::spawn(move || scitt_server::serve(service, listener, options));

        let before = size(address);
        let key = key.to_str().expect("a path");
        let arguments = ["--url", &url, "--key", key, "--issuer", ISSUER, "--strict"];
        let ended = run(&[&arguments[..], &["--entry-rule", "sha256"]].concat());
        // One with the 201, and one that was asked for.
        check(&ended, 2);
        assert_eq!(size(address), before + 1, "the run makes the one entry that it says");
        assert_eq!(ended.json["entries"].as_array().map(Vec::len), Some(1));
        let mut untested = ended.checks("not-tested");
        // Whether the service limits the rate is no matter of this test.
        untested.retain(|name| !matches!(*name, "rate-limit" | "retry-after"));
        assert_eq!(
            untested,
            ["transport", "key-raw", "register-same-location", "resolve-no-store"]
        );
    }
}

/// Passes on what comes, each part of it after `wait`.
fn pass_on(mut from: TcpStream, mut to: TcpStream, wait: Duration) {
    std::thread::spawn(move || {
        let mut part = [0; 8192];
        while let Ok(length @ 1..) = from.read(&mut part) {
            std::thread::sleep(wait);
            if to.write_all(&part[..length]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
    });
}

/// SRV-507: every receipt waits for a witness that answers late.
#[test]
fn it_passes_too_if_receipts_wait_for_a_slow_witness() {
    let place = tempfile::tempdir().expect("a directory");
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let key = write_key(&place, &issuer);
    let bind = || TcpListener::bind("127.0.0.1:0").expect("a port");
    let (listener, door, late) = (bind(), bind(), bind());
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let address = late.local_addr().expect("an address");
    let witness_at = door.local_addr().expect("an address");
    let state = place.path().join("witness");
    let line = &witness::init(&state, "w.example", false).expect("a witness")[0];
    let setup = Setup::new(&url)
        .allow_http()
        .name(NAME)
        .issuer(ISSUER, issuer.public_key().clone())
        .witnesses(&format!("witness w {line} http://{address}\nquorum w\n"))
        .receipt_after_quorum();
    let log = place.path().join("log");
    scitt_server::init(&log, &setup).expect("a log");
    let service = Service::open(&log).expect("a service");
    let access = WitnessAccess::default().allow_http().interval(Duration::from_secs(1));
    let service = service.witness_access(&access).expect("access");
    let logs = place.path().join("logs");
    std::fs::write(&logs, format!("log {}\n", service.checkpoint_keys()[0])).expect("a file");
    // They end with the process.
    std::thread::spawn(move || {
        scitt_server::serve(service, listener, Options::default().plain_http())
    });
    std::thread::spawn(move || {
        let witness = Witness::open(&state, &logs, &WitnessOptions::default()).expect("a witness");
        scitt_server::serve_witness(witness, door, Options::default().plain_http())
    });
    std::thread::spawn(move || {
        for from in late.incoming() {
            let from = from.expect("a connection");
            let to = TcpStream::connect(witness_at).expect("the witness");
            let ways = [(&from, &to, Duration::ZERO), (&to, &from, Duration::from_secs(2))];
            for (from, to, wait) in ways {
                let copy = |stream: &TcpStream| stream.try_clone().expect("a copy");
                pass_on(copy(from), copy(to), wait);
            }
        }
    });
    // The log takes statements when it has asked the witness, or after ten seconds.
    std::thread::sleep(Duration::from_secs(5));

    let key = key.to_str().expect("a path");
    let ended = run(&["--url", &url, "--key", key, "--issuer", ISSUER, "--strict"]);
    check(&ended, 1);
    let untested = ended.checks("not-tested");
    for name in ["register-same-location", "resolve-no-store", "retry-after"] {
        assert!(!untested.contains(&name), "{name}: {ended:#?}");
    }
}

/// CNF-111.
#[test]
fn a_certificate_with_ml_dsa_can_be_demanded() {
    for (which, files, status) in [
        (MadeCertificates::MlDsa, ["ml-dsa-cert.pem", "ml-dsa-key.pem"], 0),
        (MadeCertificates::Classical, ["cert.pem", "key.pem"], 4),
    ] {
        let place = tempfile::tempdir().expect("a directory");
        let tls = place.path().join("tls");
        scitt_server::make_certificate(&tls, &["127.0.0.1".to_owned()], 90, which)
            .expect("a certificate");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let url = format!("https://{}", listener.local_addr().expect("an address"));
        let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
        let setup = Setup::new(&url).issuer(ISSUER, issuer.public_key().clone());
        let log = place.path().join("log");
        scitt_server::init(&log, &setup).expect("a log");
        let service = Service::open(&log).expect("a service");
        let options = Options::default().tls(Tls::new(&tls.join(files[0]), &tls.join(files[1])));
        // It ends with the process.
        std::thread::spawn(move || scitt_server::serve(service, listener, options));
        let ca = tls.join("ca.pem");
        let usual = ["--url", &url, "--ca", ca.to_str().expect("a path")];
        assert_eq!(run(&usual).status, 0, "each will do");
        let ended = run(&[&usual[..], &["--require-post-quantum-certificate"]].concat());
        assert_eq!(ended.status, status, "{ended:#?}");
        let url = url.replace("https:", "http:");
        let ended = run(&["--url", &url, "--require-post-quantum-certificate"]);
        assert!(ended.stderr.contains("http has no certificate"), "{ended:#?}");
    }
}
