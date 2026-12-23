// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command with the service of this project.
#![cfg(feature = "cli")]

mod common;

use std::net::TcpListener;

use common::{Place, Server, answer, forged_tls, words};
use scitt::key::{Algorithm, PublicKey};
use scitt_server::{Service, Setup};

const ISSUER: &str = "https://issuer.example";
const NAME: &str = "https://log.example";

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
        let names = ["localhost".to_owned()];
        scitt_server::make_certificate(&tls, &names, 90).expect("a certificate");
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
        let names = ["log.example".to_owned()];
        scitt_server::make_certificate(&other, &names, 90).expect("a certificate");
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
