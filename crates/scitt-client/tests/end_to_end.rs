// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command with the service of this project.
#![cfg(feature = "cli")]

mod common;

use std::net::TcpListener;
use std::path::Path;
use std::time::{Duration, Instant};

use common::{Log, Place, Server, answer, forged_tls, tls, words};
use scitt::checkpoint::{KeyLine, SignatureType, SignedCheckpoint};
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt_server::{MadeCertificates, Service, Setup, WitnessAccess};

const ISSUER: &str = "https://issuer.example";
const NAME: &str = "https://log.example";

/// Files with a certificate of each kind for a host of this name.
fn make_certificates(directory: &Path, name: &str) {
    let made =
        scitt_server::make_certificate(directory, &[name.to_owned()], 90, MadeCertificates::Both);
    made.expect("the certificates");
}

#[test]
fn a_statement_goes_to_the_service_and_its_receipt_comes_back() {
    for algorithm in [Algorithm::MlDsa65, Algorithm::MlDsa87] {
        let place = Place::with_statement();
        let issuer = String::from_utf8(place.read("key.pub")).expect("a text");
        let issuer = PublicKey::from_pem(&issuer).expect("a public key");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let url = format!("https://localhost:{port}");
        let tls = place.path("tls");
        make_certificates(&tls, "localhost");
        let setup = Setup::new(&url).algorithm(algorithm).name(NAME).issuer(ISSUER, issuer);
        scitt_server::init(&place.path("log"), &setup).expect("a log");
        let service = Service::open(&place.path("log")).expect("a service");
        let operator_says = service.receipt_key().to_pem();
        // It ends with the process.
        std::thread::spawn(move || {
            let tls = scitt_server::Tls::new(&tls.join("cert.pem"), &tls.join("key.pem"));
            scitt_server::serve(service, listener, scitt_server::Options::default().tls(tls))
        });

        let config = forged_tls(&place.path("tls"));
        let forger = Server::start_tls(config, |_, _| answer("404 Not Found", &[], b""));

        // The certificate is for no other name, and not one of a known authority.
        let fetch = ["fetch-keys", "--out", "service.pem", "--url"];
        let other = place.path("tls-of-other");
        make_certificates(&other, "log.example");
        for (url, ca) in [
            (format!("https://127.0.0.2:{port}"), "tls/ca.pem"),
            (url.clone(), "tls-of-other/ca.pem"),
            // It is not itself what a client has to trust.
            (url.clone(), "tls/cert.pem"),
            // Whoever stole its key can sign another one, and nobody takes it.
            (forger.https_url(), "tls/ca.pem"),
        ] {
            let refused = place.run(&[&fetch[..], &[&url, "--ca", ca]].concat());
            assert_eq!(refused.status, 7, "{refused:?}");
            assert_eq!(refused.json["error"], "no-connection", "{refused:?}");
        }
        assert!(forger.requests().is_empty(), "nothing was sent");
        place.ok(&[&fetch[..], &[&url, "--ca", "tls/ca.pem"]].concat());
        assert_eq!(place.read("service.pem"), operator_says.into_bytes());

        let register = |out: &str, more: &[&str]| {
            let usual = [
                "register",
                "--url",
                &url,
                "--ca",
                "tls/ca.pem",
                "--service-key",
                "service.pem",
                "--service-name",
                NAME,
                "--out",
                out,
            ];
            place.run(&[&usual[..], more].concat())
        };
        let first = register("receipt", &["statement"]);
        assert_eq!(first.status, 0, "{first:?}");
        let entry = first.json["entry"].as_str().expect("an entry");
        assert_eq!(first.json["location"], format!("{url}/entries/{entry}"));

        // As the README says, for an answer that was lost.
        let location = format!("/entries/{entry}");
        let again = register("again", &["--resume", &location, "statement"]);
        assert_eq!(again.status, 0, "{again:?}");
        // A service with one key has receipts under one algorithm.
        for (asked, its) in [("ml-dsa-65", Algorithm::MlDsa65), ("ml-dsa-87", Algorithm::MlDsa87)] {
            let more = ["--resume", &location, "--algorithm", asked, "statement"];
            let ended = register(asked, &more);
            assert_eq!(ended.status, if its == algorithm { 0 } else { 10 }, "{ended:?}");
        }
        // And the same statement twice is one entry.
        let twice = register("twice", &["statement"]);
        assert_eq!(twice.json["location"], first.json["location"]);

        for receipt in ["receipt", "again", "twice"] {
            let json = place.ok(&[
                "verify",
                "--statement",
                "statement",
                "--issuer-key",
                "key.pub",
                "--file",
                "file",
                "--receipt",
                receipt,
                "--service-key",
                "service.pem",
            ]);
            assert_eq!(words(&json, "proven"), ["issuer-signature", "file", "registered"]);
        }

        place.ok(&[
            "sign",
            "--key",
            "key",
            "--issuer",
            "https://other.example",
            "--subject",
            "s",
            "--out",
            "other",
            "file",
        ]);
        let refused = register("none", &["other"]);
        assert_eq!((refused.status, refused.json["error"].as_str()), (5, Some("refused")));
        assert!(!place.has("none"));
    }
}

/// CLI-111 to CLI-113 and SRV-431: from the registration to the check without a
/// network, with a witness that signs whatever the log sends.
#[test]
fn a_registered_statement_gets_a_proof_that_a_witness_signed() {
    let place = Place::with_statement();
    let key = Log::new(KeyType::MlDsa44);
    let line =
        KeyLine::new("w.example", SignatureType::MlDsa44Cosignature, key.0.public_key().clone())
            .expect("a key line");
    let own_line = line.clone();
    let witness = Server::start(move |request, _| {
        if request.method != "POST" {
            return answer("404 Not Found", &[], b"");
        }
        let body = std::str::from_utf8(&request.body).expect("a text");
        let (_, note) = body.split_once("\n\n").expect("a checkpoint");
        let mut note = SignedCheckpoint::read(note.as_bytes()).expect("a checkpoint");
        let since = std::time::SystemTime::UNIX_EPOCH.elapsed().expect("a clock").as_secs();
        let message = note.checkpoint().to_be_signed(&own_line, since);
        let signature = key.0.sign(&message).expect("a signature");
        note.add_signature(&own_line, since, &signature).expect("a line");
        let text = note.to_string();
        let last = text.lines().last().expect("a line");
        answer("200 OK", &[], format!("{last}\n").as_bytes())
    });

    let issuer = String::from_utf8(place.read("key.pub")).expect("a text");
    let issuer = PublicKey::from_pem(&issuer).expect("a public key");
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let quorum = format!("witness w {line} {}\nquorum w\n", witness.url());
    let setup = Setup::new(&url).allow_http().name(NAME).issuer(ISSUER, issuer).witnesses(&quorum);
    scitt_server::init(&place.path("log"), &setup).expect("a log");
    let service = Service::open(&place.path("log")).expect("a service");
    let service = service.witness_access(&WitnessAccess::default().allow_http());
    let service = service.expect("a service");
    std::thread::spawn(move || {
        scitt_server::serve(service, listener, scitt_server::Options::default().plain_http())
    });

    place.ok(&["fetch-keys", "--url", &url, "--out", "service.pem"]);
    let json = place.ok(&["fetch-witness-policy", "--url", &url, "--out", "policy"]);
    assert_eq!(json["witnesses_for_a_second_log"], 1);
    place.ok(&[
        "register",
        "--url",
        &url,
        "--service-key",
        "service.pem",
        "--out",
        "receipt",
        "statement",
    ]);
    place.ok(&[
        "attach",
        "--statement",
        "statement",
        "--receipt",
        "receipt",
        "--out",
        "transparent",
    ]);
    let begin = Instant::now();
    loop {
        let fetched = place.run(&[
            "fetch-proof",
            "--url",
            &url,
            "--statement",
            "transparent",
            "--witness-policy",
            "policy",
            "--out",
            "proof",
        ]);
        if fetched.status == 0 {
            break;
        }
        assert_eq!(fetched.status, 6, "no signature yet: {fetched:?}");
        assert!(begin.elapsed() < Duration::from_secs(60), "{fetched:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    let json = place.ok(&[
        "verify",
        "--proof",
        "proof",
        "--witness-policy",
        "policy",
        "--issuer-key",
        "key.pub",
        "--service-key",
        "service.pem",
        "--file",
        "file",
    ]);
    assert_eq!(words(&json, "proven"), ["issuer-signature", "file", "registered", "in-log"]);
    assert_eq!(json["proof"]["checkpoint"]["witnesses"][0]["name"], "w.example");
}

/// CLI-119: a service with a classical certificate alone gets no request.
#[test]
fn a_certificate_with_ml_dsa_can_be_demanded() {
    const REQUIRE: &str = "--require-post-quantum-certificate";
    let place = Place::with_statement();
    let issuer = String::from_utf8(place.read("key.pub")).expect("a text");
    let issuer = PublicKey::from_pem(&issuer).expect("a public key");
    let setup = Setup::new("https://localhost").name(NAME).issuer(ISSUER, issuer);
    scitt_server::init(&place.path("log"), &setup).expect("a log");
    let files = place.path("tls");
    make_certificates(&files, "localhost");
    let classical = [files.join("cert.pem"), files.join("key.pem")];
    let ml_dsa = [files.join("ml-dsa-cert.pem"), files.join("ml-dsa-key.pem")];
    for (number, (first, second)) in
        [(&classical, Some(&ml_dsa)), (&ml_dsa, None), (&classical, None)].into_iter().enumerate()
    {
        // Each has a log of its own, since one process at a time writes to one.
        let log = place.path(&format!("log-{number}"));
        scitt_server::init(&log, &setup).expect("a log");
        let service = Service::open(&log).expect("a service");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let mut pairs = scitt_server::Tls::new(&first[0], &first[1]);
        if let Some([certificate, key]) = second {
            pairs = pairs.and(certificate, key);
        }
        // It ends with the process.
        std::thread::spawn(move || {
            scitt_server::serve(service, listener, scitt_server::Options::default().tls(pairs))
        });
        let out = format!("service-{number}.pem");
        let url = format!("https://localhost:{port}");
        let fetch = ["fetch-keys", "--url", &url, "--ca", "tls/ca.pem", "--out", &out];
        let strict = place.run(&[&fetch[..], &[REQUIRE]].concat());
        if number < 2 {
            assert_eq!(strict.status, 0, "{strict:?}");
            continue;
        }
        let found = (strict.status, strict.json["error"].as_str());
        assert_eq!(found, (7, Some("no-post-quantum-certificate")), "{strict:?}");
        assert!(strict.stderr.contains("ML-DSA (FIPS 204)"), "{}", strict.stderr);
        assert!(!place.has(&out));
        place.ok(&fetch);
    }

    // It looks like the service, and has a certificate that --ca trusts.
    let (certificate, config) = tls(&[]);
    place.write("ca.pem", certificate.as_bytes());
    let server = Server::start_tls(config, |_, _| answer("404 Not Found", &[], b""));
    let url = format!("https://{}", server.address);
    let resume = [
        "register",
        "--url",
        &url,
        "--ca",
        "ca.pem",
        "--service-key",
        "service-0.pem",
        "statement",
        "--resume",
        "/entries/7",
        "--out",
        "out",
    ];
    let ended = place.run(&[&resume[..], &[REQUIRE]].concat());
    let found = (ended.status, ended.json["error"].as_str());
    assert_eq!(found, (8, Some("no-post-quantum-certificate")), "{ended:?}");
    assert!(ended.stderr.contains("the state of the entry is unknown"), "{}", ended.stderr);
    assert_eq!(server.connections(), 1, "one try and no more");
    assert!(server.requests().is_empty(), "nothing was sent");
    let url = url.replace("https:", "http:");
    let fetch = ["fetch-keys", "--url", &url, "--out", "keys", REQUIRE];
    let ended = place.run(&fetch);
    assert_eq!(ended.json["error"], "url", "http has no certificate: {ended:?}");
    assert_eq!(server.connections(), 1, "nobody connected");
}
