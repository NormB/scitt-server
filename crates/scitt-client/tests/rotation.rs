// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The command while the service of this project changes its keys. A program of
//! its own, because the service stops at a signal to the whole process.
#![cfg(feature = "cli")]

mod common;

use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::thread::JoinHandle;

use common::{Ended, Place, hex, words};
use scitt::key::{KeyType, PublicKey};
use scitt_server::{Change, KeyChanges, Service, Setup, WitnessAccess};

const NAME: &str = "https://log.example";

/// Starts the service at `address`, and waits until it answers.
fn start(place: &Place, address: SocketAddr) -> JoinHandle<Result<(), scitt_server::Error>> {
    let service = Service::open(&place.path("log")).expect("a service");
    let listener = TcpListener::bind(address).expect("the port");
    std::thread::spawn(move || {
        scitt_server::serve(service, listener, scitt_server::Options::default().plain_http())
    })
}

/// Stops the service, changes its keys, and starts it again. It has answered a
/// request before, so it hears the signal.
fn change(
    place: &Place,
    address: SocketAddr,
    running: JoinHandle<Result<(), scitt_server::Error>>,
    changes: &KeyChanges,
) -> JoinHandle<Result<(), scitt_server::Error>> {
    let process = std::process::id().to_string();
    let sent = Command::new("kill").args(["-TERM", &process]).status().expect("kill");
    assert!(sent.success());
    running.join().expect("the service").expect("a good end");
    let data = place.path("log");
    let operator = scitt_server::read_private_key(&data.join("operator-key.pem")).expect("a key");
    let next = scitt_server::next_keys(&data, changes).expect("the next keys");
    let signed = scitt_server::sign_change(Change::Keys, next.json().as_bytes(), &operator);
    let signed = signed.expect("a signature");
    scitt_server::apply(&data, None, &WitnessAccess::default(), Change::Keys, signed.statement())
        .expect("new keys");
    start(place, address)
}

fn id(key: &PublicKey) -> String {
    hex(&key.thumbprint())
}

/// CLI-108 to CLI-110, from the first key over its rotation to its withdrawal.
#[test]
fn the_client_follows_a_rotation_and_a_withdrawal() {
    let place = Place::with_statement();
    let issuer = String::from_utf8(place.read("key.pub")).expect("a text");
    let issuer = PublicKey::from_pem(&issuer).expect("a public key");
    let free = TcpListener::bind("127.0.0.1:0").and_then(|found| found.local_addr());
    let address = free.expect("a port that is free");
    let url = format!("http://{address}");
    let data = place.path("log");
    let setup = Setup::new(&url).allow_http().name(NAME).issuer("https://issuer.example", issuer);
    scitt_server::init(&data, &setup).expect("a log");
    let public = |name: &str| {
        let key = scitt_server::read_private_key(&data.join(name)).expect("a private key");
        key.public_key().clone()
    };
    // As the operator hands it out.
    place.write("operator.pem", &place.read("log/operator-public-key.pem"));
    let old = public("receipt-key.pem");

    let fetch = |out: &str, known: &[&str]| -> Ended {
        place.run(&[&["fetch-keys", "--url", &url, "--out", out], known].concat())
    };
    let register = |keys: &str, out: &str, more: &[&str]| {
        let statement = format!("{keys}.keys-statement");
        let usual = ["register", "--url", &url, "--service-key", keys, "--out", out];
        let states = ["--keys-statement", &statement, "--operator-key", "operator.pem"];
        place.run(&[&usual[..], &states, more, &["statement"]].concat())
    };
    let verify = |receipt: &str, keys: &str, statement: &str, more: &[&str]| {
        let usual = ["verify", "--statement", "statement", "--issuer-key", "key.pub"];
        let of_service = ["--receipt", receipt, "--service-key", keys];
        let states = ["--keys-statement", statement, "--operator-key", "operator.pem"];
        place.run(&[&usual[..], &of_service, &states, more].concat())
    };

    let running = start(&place, address);
    let first = fetch("one.pem", &[]);
    assert_eq!((first.status, first.json["keys_statement"]["number"].as_u64()), (0, Some(1)));
    let registered = register("one.pem", "receipt", &[]);
    assert_eq!(registered.status, 0, "{registered:?}");
    let entry = registered.json["entry"].as_str().expect("an entry");
    let location = format!("/entries/{entry}");
    let resume = ["--resume", location.as_str()];

    // The key is replaced and retired. Its receipt stays as good as it was.
    let new = scitt_server::make_key(&data.join("receipt-key-2.pem"), KeyType::MlDsa65);
    let new = new.expect("a new key");
    let changes = KeyChanges::default().receipt_key(new.clone()).retire(&id(&old));
    let running = change(&place, address, running, &changes);
    let second = fetch("two.pem", &["--known-statement", "one.pem.keys-statement"]);
    assert_eq!(second.status, 0, "{second:?}");
    assert_eq!(place.read("two.pem"), (new.to_pem() + &old.to_pem()).into_bytes());
    let known = ["--known-statement", "one.pem.keys-statement"];
    let ended = verify("receipt", "one.pem", "two.pem.keys-statement", &known);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(words(&ended.json, "proven"), ["issuer-signature", "registered", "key-state"]);
    assert_eq!(ended.json["receipts"][0]["service"]["key_state"]["state"], "retired");

    // Then it is withdrawn.
    let changes = KeyChanges::default().withdraw(&id(&old), 1_700_000_000, "copied\u{1b}[2J\n");
    let running = change(&place, address, running, &changes);
    let third = fetch("three.pem", &["--known-statement", "two.pem.keys-statement"]);
    assert_eq!(third.status, 0, "{third:?}");
    assert_eq!(place.read("three.pem"), new.to_pem().into_bytes(), "without the withdrawn key");
    assert_eq!(third.json["left_out"][0]["thumbprint"], id(&old));
    for keys in ["two.pem", "three.pem"] {
        let ended = verify("receipt", keys, "three.pem.keys-statement", &[]);
        assert_eq!((ended.status, ended.json["error"].as_str()), (13, Some("withdrawn-key")));
        assert_eq!(
            ended.json["receipts"][0]["service"]["key_state"]["in_doubt_since"],
            1_700_000_000
        );
        assert_eq!(words(&ended.json, "proven"), ["issuer-signature"]);
    }

    // The statement from before would hide it.
    let known = ["--known-statement", "three.pem.keys-statement"];
    let ended = verify("receipt", "two.pem", "two.pem.keys-statement", &known);
    assert_eq!((ended.status, ended.json["error"].as_str()), (4, Some("old-keys-statement")));

    // A fresh receipt settles it, for the entry from before.
    let ended = register("three.pem", "fresh", &resume);
    assert_eq!(ended.status, 0, "{ended:?}");
    let ended = verify("fresh", "two.pem", "three.pem.keys-statement", &[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert_eq!(ended.json["receipts"][0]["service"]["key"]["thumbprint"], id(&new));
    assert_eq!(ended.json["receipts"][0]["service"]["key_state"]["state"], "active");
    drop(running);
}
