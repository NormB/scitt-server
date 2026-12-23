// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command with the service of this project.
#![cfg(feature = "cli")]

mod common;

use std::net::TcpListener;

use common::{Place, words};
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
        let url = format!("http://{}", listener.local_addr().expect("an address"));
        let setup = Setup::new(&url).algorithm(algorithm).name(NAME);
        let setup = setup.classical_issuer(ISSUER, issuer);
        scitt_server::init(&place.path("log"), &setup).expect("a log");
        let service = Service::open(&place.path("log")).expect("a service");
        let operator_says = service.receipt_key().to_pem();
        // It ends with the process.
        std::thread::spawn(move || {
            scitt_server::serve(service, listener, scitt_server::Options::default())
        });

        place.ok(&["fetch-keys", "--url", &url, "--out", "service.pem"]);
        assert_eq!(place.read("service.pem"), operator_says.into_bytes());

        let register = |out: &str, more: &[&str]| {
            let usual = [
                "register",
                "--url",
                &url,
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
        for asked in ["es256", "ml-dsa-65"] {
            let more = ["--resume", &location, "--algorithm", asked, "statement"];
            let ended = register(asked, &more);
            let has_it = asked == "ml-dsa-65" && algorithm == Algorithm::MlDsa65;
            assert_eq!(ended.status, if has_it { 0 } else { 10 }, "{ended:?}");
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
