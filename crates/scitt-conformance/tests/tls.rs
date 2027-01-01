// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The connection: with ML-KEM, unless an option allows less.

#[path = "../../scitt-server/tests/common/broken_pem.rs"]
mod broken_pem;
mod common;

use std::io::Read as _;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::run;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use scitt::key::KeyType;
use scitt::signer::SigningKey;
use scitt_server::{Options, Service, Setup, Tls};

/// One item of DER with a length below 65,536.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let [high, low] = u16::try_from(content.len()).expect("a short item").to_be_bytes();
    let head = match (high, low) {
        (0, 0..=127) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [head, content].concat()
}

/// Writes `cert.pem`, a certificate for 127.0.0.1 that its key signs, and
/// `key.pem`: RFC 5280 written out by hand.
fn write_certificate(directory: &Path) {
    let key = SigningKey::generate(KeyType::Ed25519).expect("a key");
    let sequence = |parts: &[&[u8]]| der(0x30, parts);
    let algorithm = sequence(&[b"\x06\x03\x2b\x65\x70"]);
    let name = sequence(&[&der(0x31, &[&sequence(&[b"\x06\x03\x55\x04\x03", &der(12, &[b"t"])])])]);
    let validity = sequence(&[&der(23, &[b"260101000000Z"]), &der(24, &[b"21000101000000Z"])]);
    let address = der(4, &[&sequence(&[&der(0x87, &[&[127, 0, 0, 1]])])]);
    let extensions = sequence(&[&sequence(&[b"\x06\x03\x55\x1d\x11", &address])]);
    let signed = sequence(&[
        &der(0xa0, &[&[2, 1, 2]]),
        &[2, 1, 1],
        &algorithm,
        &name,
        &validity,
        &name,
        &key.public_key().to_spki(),
        &der(0xa3, &[&extensions]),
    ]);
    let signature = key.sign(&signed).expect("a signature");
    let certificate = sequence(&[&signed, &algorithm, &der(3, &[&[0], &signature])]);
    let label = "CERTIFICATE";
    let text = STANDARD.encode(certificate);
    let pem = format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n");
    std::fs::write(directory.join("cert.pem"), pem).expect("a file");
    let path = directory.join("key.pem");
    std::fs::write(&path, key.to_pkcs8_pem().expect("a PEM text").as_str()).expect("a file");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(path, mode).expect("the mode");
}

#[test]
fn scitt_server_is_tested_over_tls_with_ml_kem() {
    let place = tempfile::tempdir().expect("a directory");
    write_certificate(place.path());
    let certificate = place.path().join("cert.pem");
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("https://{}", listener.local_addr().expect("an address"));
    let issuer = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let setup = Setup::new("https://log.example").issuer("urn:x", issuer.public_key().clone());
    let log = place.path().join("log");
    scitt_server::init(&log, &setup).expect("a log");
    let service = Service::open(&log).expect("a service");
    let tls = Tls::new(&certificate, &place.path().join("key.pem"));
    // It ends with the process.
    std::thread::spawn(move || {
        scitt_server::serve(service, listener, Options::default().tls(tls)).expect("it serves");
    });

    let ca = certificate.to_str().expect("a path");
    let ended = run(&["--url", &url, "--ca", ca]);
    assert_eq!((ended.status, ended.checks("fail").len()), (0, 0), "{ended:#?}");
    assert!(ended.checks("pass").contains(&"transport"));
    // The authorities of the system do not know this certificate.
    assert_eq!(run(&["--url", &url]).status, if has_authorities() { 4 } else { 3 });
}

fn has_authorities() -> bool {
    !rustls_native_certs::load_native_certs().certs.is_empty()
}

#[test]
fn a_service_without_ml_kem_needs_an_option() {
    let place = tempfile::tempdir().expect("a directory");
    write_certificate(place.path());
    let certificate = place.path().join("cert.pem");
    let chain = vec![CertificateDer::from_pem_file(&certificate).expect("a certificate")];
    let key = PrivateKeyDer::from_pem_file(place.path().join("key.pem")).expect("a key");
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::SECP256R1];
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(rustls::ALL_VERSIONS)
        .expect("the versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("a certificate for the key");
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("https://{}", listener.local_addr().expect("an address"));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let connection = ServerConnection::new(Arc::clone(&config)).expect("TLS");
            // It reads some of the request and ends the connection.
            let _ = StreamOwned::new(connection, stream).read(&mut [0; 1024]);
        }
    });

    let arguments = ["--url", &url, "--ca", certificate.to_str().expect("a path")];
    let refused = run(&arguments);
    assert_eq!(refused.status, 4, "{refused:?}");
    assert!(refused.stderr.contains("--allow-classical-tls"), "{refused:?}");
    let allowed = run(&[&arguments[..], &["--allow-classical-tls"]].concat());
    assert_eq!(allowed.status, 4, "{allowed:?}");
    assert!(!allowed.stderr.contains("--allow-classical-tls"), "{allowed:?}");
    assert_ne!(allowed.stderr, refused.stderr, "TLS works, and then the answer is missing");
}

#[test]
fn authorities_that_cannot_be_read_are_named_without_their_content() {
    let place = tempfile::tempdir().expect("a directory");
    let file = place.path().join("broken.pem");
    for (fault, text) in broken_pem::unreadable("CERTIFICATE") {
        std::fs::write(&file, text).expect("a file");
        let ended = run(&["--url", "https://127.0.0.1:1", "--ca", file.to_str().expect("a path")]);
        assert_ne!(ended.status, 0, "{fault}: {ended:?}");
        assert!(ended.stderr.contains("broken.pem: "), "{fault}: {ended:?}");
        broken_pem::assert_no_content(&format!("{} {}", ended.stderr, ended.json), fault);
    }
}
