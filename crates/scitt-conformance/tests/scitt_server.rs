// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service of this project, in the process of the test.

mod common;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};

use common::{Ended, ISSUER, run, write_key};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt_server::{MadeCertificates, Options, Service, Setup, Tls};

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

fn check(ended: &Ended) {
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    let receipts = ended.json["receipts"].as_array().expect("a list");
    assert_eq!(receipts.len(), 2, "one with the 201 and one that was asked for");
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
        check(&ended);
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
