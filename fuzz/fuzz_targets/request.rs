// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Requests to the server: no address of a `GET` and no body of a `POST` is an
//! error of the log, which would stop the service.
#![no_main]

use std::fmt::Write as _;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm};
use scitt_server::{RegisterError, Service, Setup, init, status_of_get};

/// A service with three entries, and the identifier of the last.
static SERVICE: LazyLock<(Service, String)> = LazyLock::new(|| {
    let directory = std::env::temp_dir().join(format!("scitt-fuzz-request-{}", std::process::id()));
    std::fs::create_dir(&directory).expect("a directory");
    let log = directory.join("log");
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let setup = Setup::new("https://log.example", Algorithm::Es256);
    init(&log, &setup.issuer("urn:issuer", key.public_key().clone())).expect("a log");
    let service = Service::open(&log).expect("the log");
    let sha256 = HashAlgorithm::Sha256;
    let draft = Draft::hash_envelope("urn:issuer", "urn:subject", sha256, &[1; 32]);
    let draft = draft.expect("a statement").key(key.public_key());
    let statement = draft.prepare(Algorithm::Es256).expect("a statement");
    let statement = statement.sign(&key).expect("a signature");
    let entry = service.register(&statement).expect("a registration");
    let id = entry.id().iter().fold(String::new(), |mut id, byte| {
        write!(id, "{byte:02x}").expect("a string");
        id
    });
    (service, id)
});

fuzz_target!(|bytes: &[u8]| {
    let (service, id) = &*SERVICE;
    if let Ok(target) = std::str::from_utf8(bytes) {
        // `{id}` stands for the entry, which is another one in each run.
        let status = status_of_get(service, &target.replace("{id}", id));
        let status = status.expect("no error of the log");
        assert!((200..500).contains(&status), "{status}");
    }
    let refused = service.register(bytes);
    assert!(matches!(refused, Err(RegisterError::Refused(_))), "{refused:?}");
});
