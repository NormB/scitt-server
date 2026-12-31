// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Certificates with ML-DSA (FIPS 204) in TLS, SRV-425 to SRV-428.

mod common;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::witness::{TestWitness, metric, wait_until};
use common::{Log, Server, certificate, mode, program};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, SignatureScheme, StreamOwned,
};
use scitt::key::Algorithm;
use scitt_server::{MadeCertificates, PublicLog, make_certificate, verify_public};

const ML_DSA: [SignatureScheme; 3] =
    [SignatureScheme::ML_DSA_44, SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87];
const REQUIRE: &str = "--require-post-quantum-certificate-of-log";

fn make(directory: &Path, which: MadeCertificates) {
    make_certificate(directory, &["127.0.0.1".to_owned()], 90, which).expect("certificates");
}

/// The file with a certificate, and the one with its key.
type Pair = (PathBuf, PathBuf);

fn classical(files: &Path) -> Pair {
    (files.join("cert.pem"), files.join("key.pem"))
}

fn ml_dsa(files: &Path) -> Pair {
    (files.join("ml-dsa-cert.pem"), files.join("ml-dsa-key.pem"))
}

fn command(log: &Log, pairs: &[Pair]) -> Command {
    let mut command = program();
    command.args(["serve", "--listen", "127.0.0.1:0", "--metrics", "127.0.0.1:0", "--data"]);
    command.arg(log.path());
    for (certificate, key) in pairs {
        command.arg("--tls-cert").arg(certificate).arg("--tls-key").arg(key);
    }
    command
}

fn start(log: &Log, pairs: &[Pair]) -> Server {
    let errors = File::create(log.beside("errors")).expect("a file");
    Server::run_with(command(log, pairs), errors.into()).expect("it starts")
}

fn said(log: &Log) -> String {
    std::fs::read_to_string(log.beside("errors")).expect("the output")
}

/// The names and versions that a client offers.
#[derive(Clone, Copy)]
struct Offer {
    ml_dsa: bool,
    classical: bool,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
}

const NEW: Offer = Offer { ml_dsa: true, classical: true, versions: rustls::ALL_VERSIONS };
const TLS_12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
const OLD: Offer = Offer { ml_dsa: false, ..NEW };
const STRICT: Offer = Offer { classical: false, ..NEW };

/// Gets the start page, and says which certificate the service showed.
fn shown(address: SocketAddr, ca: &Path, offer: Offer) -> std::io::Result<CertificateDer<'static>> {
    Ok(shown_chain(address, ca, offer)?.swap_remove(0))
}

/// The same, with the certificates after it.
fn shown_chain(
    address: SocketAddr,
    ca: &Path,
    offer: Offer,
) -> std::io::Result<Vec<CertificateDer<'static>>> {
    let mut provider = aws_lc_rs::default_provider();
    let taken = &mut provider.signature_verification_algorithms;
    let is_taken = |(scheme, _): &&(SignatureScheme, _)| {
        if ML_DSA.contains(scheme) { offer.ml_dsa } else { offer.classical }
    };
    taken.mapping = taken.mapping.iter().filter(is_taken).copied().collect::<Vec<_>>().leak();
    if offer.versions.iter().all(|version| version.version == ProtocolVersion::TLSv1_2) {
        // rustls would offer those of TLS 1.3 all the same.
        provider.cipher_suites.retain(|suite| suite.version().version == ProtocolVersion::TLSv1_2);
    }
    let mut roots = RootCertStore::empty();
    for one in CertificateDer::pem_file_iter(ca).expect("a file") {
        roots.add(one.expect("a certificate")).expect("a root");
    }
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(offer.versions)
        .expect("the versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("127.0.0.1").expect("a name");
    let connection = ClientConnection::new(Arc::new(config), name).expect("a client");
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut stream = StreamOwned::new(connection, stream);
    stream.write_all(b"GET / HTTP/1.1\r\nHost: log.example\r\nConnection: close\r\n\r\n")?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    Ok(stream.conn.peer_certificates().expect("a certificate").to_vec())
}

fn read((certificate, _): &Pair) -> CertificateDer<'static> {
    CertificateDer::from_pem_file(certificate).expect("a certificate")
}

fn of_kind(name: &str, kind: &str) -> String {
    format!("scitt_tls_certificate_{name}{{certificate=\"{kind}\"}}")
}

/// SRV-425, SRV-427: whatever the order of the options.
#[test]
fn a_client_gets_the_post_quantum_certificate_if_it_can_check_it() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::Both);
    let ca = files.join("ca.pem");
    let (old, new) = (classical(&files), ml_dsa(&files));
    for pairs in [[old.clone(), new.clone()], [new.clone(), old.clone()]] {
        let mut command = command(&log, &pairs);
        command.arg("--allow-classical-tls");
        let server = Server::run(command).expect("it starts");
        let shown = |offer| shown(server.address, &ca, offer).ok();
        assert_eq!(shown(NEW), Some(read(&new)), "a client that can check both");
        assert_eq!(shown(STRICT), Some(read(&new)), "one that takes nothing else");
        assert_eq!(shown(OLD), Some(read(&old)), "one without ML-DSA");
        let tls_12 = Offer { versions: TLS_12, ..NEW };
        assert_eq!(shown(tls_12), Some(read(&old)), "TLS 1.2 has no ML-DSA");
        for kind in ["ml-dsa", "classical"] {
            assert!((metric(&server, &of_kind("chosen_total", kind)) - 2.0).abs() < 0.1, "{kind}");
            assert!(
                metric(&server, &of_kind("end_timestamp_seconds", kind)) > 1_700_000_000.0,
                "{kind}"
            );
        }
    }
}

/// SRV-426: with one certificate a client that cannot check it is refused, and the
/// operator reads why.
#[test]
fn one_certificate_is_never_replaced_by_a_weaker_one() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::Both);
    let ca = files.join("ca.pem");
    let cases = [
        (ml_dsa(&files), OLD, "It has only one with ML-DSA (FIPS 204)"),
        (classical(&files), STRICT, "It has only a classical one"),
    ];
    for (pair, refused, reason) in cases {
        let server = start(&log, std::slice::from_ref(&pair));
        assert_eq!(shown(server.address, &ca, NEW).ok(), Some(read(&pair)));
        assert!(shown(server.address, &ca, refused).is_err(), "{reason}");
        wait_until("the notice", || said(&log).contains(reason));
        let name = "scitt_tls_handshakes_total{result=\"refused-without-common-signature\"}";
        assert!((metric(&server, name) - 1.0).abs() < 0.1);
    }
}

/// SRV-425, SRV-428: both are read again at a SIGHUP, or none of them.
#[test]
fn both_certificates_are_renewed_together() {
    let log = Log::new(Algorithm::MlDsa65);
    let (files, next) = (log.beside("tls"), log.beside("tls-next"));
    make(&files, MadeCertificates::Both);
    let names = ["127.0.0.1".to_owned()];
    make_certificate(&next, &names, 10, MadeCertificates::Both).expect("certificates");
    let pairs = [classical(&files), ml_dsa(&files)];
    let server = start(&log, &pairs);
    let old = std::fs::read(files.join("ca.pem")).expect("a file");
    let both = log.beside("both.pem");
    let new = std::fs::read(next.join("ca.pem")).expect("a file");
    std::fs::write(&both, [old, new].concat()).expect("a file");
    for kind in ["post-quantum (ML-DSA, FIPS 204)", "classical"] {
        wait_until(kind, || said(&log).contains(&format!("certificate: {kind}, ")));
    }
    let shown = |offer| shown(server.address, &both, offer).expect("an answer");
    let before = (shown(NEW), shown(OLD));
    let reload = || {
        let id = server.child.id().to_string();
        let sent = Command::new("kill").args(["-HUP", &id]).status().expect("a signal");
        assert!(sent.success(), "a signal");
    };

    for name in ["cert.pem", "key.pem", "ml-dsa-cert.pem"] {
        std::fs::copy(next.join(name), files.join(name)).expect("a copy");
    }
    reload();
    wait_until("the refusal", || said(&log).contains("ml-dsa-cert.pem: with the key"));
    assert_eq!((shown(NEW), shown(OLD)), before, "one wrong file, and both stay");
    assert!(!said(&log).contains("CERTIFICATE ENDS"), "nothing about files that are not taken");

    std::fs::copy(next.join("ml-dsa-key.pem"), files.join("ml-dsa-key.pem")).expect("a copy");
    reload();
    wait_until("the new ones", || said(&log).matches("CERTIFICATE ENDS").count() == 2);
    assert!(!said(&log).contains("TWO AUTHORITIES"), "one ca.pem has both: {}", said(&log));
    wait_until("the new ones", || shown(NEW) == read(&pairs[1]) && shown(OLD) == read(&pairs[0]));
    for (file, _) in &pairs {
        assert!(said(&log).contains(&format!("in {} is good", file.display())), "{}", said(&log));
    }
}

#[test]
fn two_certificates_of_one_kind_or_a_wrong_key_stop_the_start() {
    let log = Log::new(Algorithm::MlDsa65);
    let (files, other) = (log.beside("tls"), log.beside("other"));
    make(&files, MadeCertificates::Both);
    make(&other, MadeCertificates::Both);
    let mixed = (ml_dsa(&files).0, ml_dsa(&other).1);
    for (pairs, reason) in [
        (vec![classical(&files), classical(&other)], "second classical certificate"),
        (vec![ml_dsa(&files), ml_dsa(&other)], "second ml-dsa certificate"),
        (vec![classical(&files), mixed], "with the key"),
        (vec![(ml_dsa(&files).0, classical(&files).1)], "with the key"),
        (vec![(classical(&files).0, ml_dsa(&files).1)], "with the key"),
    ] {
        let output = command(&log, &pairs).output().expect("it ends");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && error.contains(reason), "{reason}: {error}");
    }
    let mut uneven = command(&log, &[classical(&files)]);
    let output = uneven.arg("--tls-cert").arg(ml_dsa(&files).0).output().expect("it ends");
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs its --tls-key"));
    let output = command(&log, &[(ml_dsa(&files).0, files.join("ca.pem"))]).output();
    assert!(!output.expect("it ends").status.success(), "a file without a key");
    mode(&ml_dsa(&files).1, 0o640);
    let output = command(&log, &[ml_dsa(&files)]).output().expect("it ends");
    assert!(String::from_utf8_lossy(&output.stderr).contains("chmod 600"));
}

/// SRV-425: `cert create` makes what it is asked for, and says how to start.
#[test]
fn the_made_files_are_those_that_were_asked_for() {
    let log = Log::new(Algorithm::MlDsa65);
    let both = ["ca.pem", "cert.pem", "key.pem", "ml-dsa-cert.pem", "ml-dsa-key.pem"];
    for (algorithm, expected, authorities) in [
        (None, &both[..], 2),
        (Some("es256"), &both[..3], 1),
        (Some("ml-dsa-65"), &["ca.pem", "ml-dsa-cert.pem", "ml-dsa-key.pem"], 1),
    ] {
        let files = log.beside(algorithm.unwrap_or("both"));
        let mut command = program();
        command.args(["cert", "create", "--name", "localhost", "--dir"]).arg(&files);
        command.args(algorithm.map(|name| ["--algorithm", name]).iter().flatten());
        let output = command.output().expect("it ends");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        for name in expected {
            // Clients can be other users.
            let permissions = files.join(name).metadata().expect("a file").permissions().mode();
            let is_key = name.ends_with("key.pem");
            assert_eq!(permissions & 0o077 & !0o022, if is_key { 0 } else { 0o044 }, "{name}");
        }
        let mut found: Vec<_> = std::fs::read_dir(&files)
            .expect("a directory")
            .map(|file| file.expect("a file").file_name().into_string().expect("a name"))
            .collect();
        found.sort_unstable();
        assert_eq!(found, expected);
        let text = String::from_utf8(output.stdout).expect("a text");
        for name in expected {
            assert!(text.contains(&format!("/{name}")), "{name}: {text}");
        }
        assert_eq!(text.contains("--require-post-quantum-certificate"), algorithm.is_none());
        let ca = CertificateDer::pem_file_iter(files.join("ca.pem")).expect("a file").count();
        assert_eq!(ca, authorities);
    }
}

/// SRV-429: this program as a client. A log with a classical certificate gets no
/// request, although its authority is trusted.
#[test]
fn a_copy_can_demand_a_post_quantum_certificate() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::Both);
    for (pairs, is_good) in [
        (vec![classical(&files), ml_dsa(&files)], true),
        (vec![ml_dsa(&files)], true),
        (vec![classical(&files)], false),
    ] {
        let server = start(&log, &pairs);
        let place = format!("https://{}", server.address);
        let public = PublicLog::new(&place).authorities(&files.join("ca.pem"));
        verify_public(&public, &[]).expect("without the demand each will do");
        let before = connections(&server);
        let strict = verify_public(&public.require_post_quantum_certificate(), &[]);
        if is_good {
            strict.expect("a certificate with ML-DSA");
            assert!(connections(&server) > before);
        } else {
            let error = strict.expect_err("a classical one").to_string();
            assert!(error.contains(REQUIRE) && error.contains("ML-DSA (FIPS 204)"), "{error}");
            assert!((connections(&server) - before).abs() < 0.1, "nothing was sent");
        }
    }
}

/// How many TLS connections there were. Without one nothing can be sent.
fn connections(server: &Server) -> f64 {
    metric(server, "scitt_tls_handshakes_total{result=\"post-quantum\"}")
}

/// SRV-429: over plain HTTP nobody shows a certificate.
#[test]
fn plain_http_is_no_way_around_the_demand() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let place = format!("http://{}", listener.local_addr().expect("an address"));
    let public = PublicLog::new(&place).allow_http().require_post_quantum_certificate();
    let error = verify_public(&public, &[]).expect_err("no certificate").to_string();
    assert!(error.contains(REQUIRE), "{error}");
    listener.set_nonblocking(true).expect("a socket");
    assert!(listener.accept().is_err(), "nobody connected");
}

/// A certificate that was not made here, by the server and by a client of it.
#[test]
fn another_classical_certificate_beside_ml_dsa_works() {
    let log = Log::new(Algorithm::MlDsa65);
    let (files, own) = (log.beside("tls"), log.beside("own"));
    make(&files, MadeCertificates::MlDsa);
    std::fs::create_dir(&own).expect("a directory");
    let root = certificate(&own);
    let server = start(&log, &[classical(&own), ml_dsa(&files)]);
    let ca = own.join("cert.pem");
    assert_eq!(shown(server.address, &ca, OLD).ok().as_deref(), Some(root.as_slice()));
    let first = said(&log);
    assert!(first.contains("TWO AUTHORITIES: ") && first.contains("is from \"scitt-server ca "));
    // A client gets what it can check, not what it trusts, so its operator adds the
    // new authority first. The operator of the service sees who did not.
    let name = "scitt_tls_handshakes_total{result=\"ended-by-client-unknown-ca\"}";
    assert!(metric(&server, name) < 0.1);
    assert!(shown(server.address, &ca, NEW).is_err());
    wait_until("the notice", || said(&log).contains("does not trust the authority"));
    assert!((metric(&server, name) - 1.0).abs() < 0.1);
    let public = PublicLog::new(&format!("https://{}", server.address)).authorities(&ca);
    let error = verify_public(&public, &[]).expect_err("an unknown authority").to_string();
    assert!(error.contains("needs the authority of that one too"), "{error}");
}

/// SRV-426: TLS 1.2 has no ML-DSA, and the operator reads that.
#[test]
fn tls_1_2_with_ml_dsa_alone_is_refused_with_a_reason() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::MlDsa);
    let errors = File::create(log.beside("errors")).expect("a file");
    let mut command = command(&log, &[ml_dsa(&files)]);
    command.arg("--allow-classical-tls");
    let server = Server::run_with(command, errors.into()).expect("it starts");
    for offer in [NEW, OLD] {
        let old = Offer { versions: TLS_12, ..offer };
        assert!(shown(server.address, &files.join("ca.pem"), old).is_err());
    }
    wait_until("the notice", || said(&log).contains("which TLS 1.2 cannot use"));
    let name = "scitt_tls_handshakes_total{result=\"refused-without-common-signature\"}";
    // A client can see its refusal before the server has counted it.
    wait_until("both are counted", || (metric(&server, name) - 2.0).abs() < 0.1);
}

/// Somebody who can write in the directory could put another `ca.pem` there.
#[test]
fn certificates_are_not_made_where_others_can_write() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    std::fs::create_dir(&files).expect("a directory");
    let names = ["localhost".to_owned()];
    for (permissions, is_good) in [(0o777, false), (0o775, false), (0o755, true)] {
        mode(&files, permissions);
        let made = make_certificate(&files, &names, 90, MadeCertificates::Both);
        assert_eq!(made.is_ok(), is_good, "{permissions:o}");
        let count = std::fs::read_dir(&files).expect("the directory").count();
        assert_eq!(count, if is_good { 5 } else { 0 });
    }
}

/// SRV-419: while the service runs, not only when it reads the files.
#[test]
fn the_operator_hears_of_the_end_again_and_again() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    let names = ["127.0.0.1".to_owned()];
    make_certificate(&files, &names, 10, MadeCertificates::Both).expect("certificates");
    let mut command = command(&log, &[ml_dsa(&files), classical(&files)]);
    command.env("SCITT_SERVER_TEST_WARN_MS", "100");
    let errors = File::create(log.beside("errors")).expect("a file");
    let _server = Server::run_with(command, errors.into()).expect("it starts");
    for file in ["/cert.pem", "/ml-dsa-cert.pem"] {
        let count = || said(&log).matches(&format!("{file} is good until")).count();
        wait_until("the third warning", || count() >= 3);
    }
}

/// SRV-429, WIT-110: the witness signs nothing for a log that shows it a classical
/// certificate alone.
#[test]
fn a_witness_can_demand_a_post_quantum_certificate() {
    const REQUIRE: &str = "--require-post-quantum-certificate-of-logs";
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::Both);
    let key = std::fs::read_to_string(log.path().join("checkpoint-public-keys.txt"));
    let key = key.expect("the keys of the log");
    let key = key.lines().next().expect("a key line");
    let witness = TestWitness::new();
    for (pair, is_good) in [(classical(&files), false), (ml_dsa(&files), true)] {
        let service = start(&log, std::slice::from_ref(&pair));
        let line = format!("log {key} https://{}/tlog/1\n", service.address);
        std::fs::write(witness.beside("logs"), line).expect("a file");
        let mut command = witness.command();
        command.arg(REQUIRE).arg("--ca").arg(files.join("ca.pem"));
        let _server = witness.start_with(command);
        if is_good {
            wait_until("the log is asked", || connections(&service) > 0.0);
        } else {
            wait_until("it is refused", || witness.errors().contains(REQUIRE));
            assert!(connections(&service) < 0.1, "nothing was sent");
        }
    }
}

/// The warning is for `http` alone: with a directory the option changes nothing.
#[test]
fn plain_http_is_told_only_where_it_is() {
    let log = Log::new(Algorithm::MlDsa65);
    let directory = log.beside("none").to_str().expect("a path").to_owned();
    // Refused at once: it is no loopback address, and there are no authorities.
    let places = [("http://192.0.2.1", true), ("https://192.0.2.1", false), (&*directory, false)];
    for (place, is_http) in places {
        let mut command = program();
        command.args(["verify", "--allow-http-to-log", "--ca", "/none.pem", "--from", place]);
        let errors = command.output().expect("it ends").stderr;
        let errors = String::from_utf8_lossy(&errors);
        assert_eq!(errors.contains("PLAIN HTTP TO A LOG"), is_http, "{place}: {errors}");
    }
}

const WITHOUT_KEY: &str = "CERTIFICATE WITHOUT A KEY: ";

/// Writes the files one after the other into a new one with the permissions of a key.
fn join(files: &[&Path], to: &Path) {
    let read = |file: &&Path| std::fs::read(file).expect("a file");
    std::fs::write(to, files.iter().map(read).collect::<Vec<_>>().concat()).expect("a file");
    mode(to, 0o600);
}

/// SRV-425: both pairs in one pair of files, in any order of the certificates and of
/// the keys.
#[test]
fn one_file_can_have_both_certificates() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::Both);
    let ca = files.join("ca.pem");
    let (old, new) = (classical(&files), ml_dsa(&files));
    let one = (files.join("one-cert.pem"), files.join("one-key.pem"));
    for (certificates, keys) in [
        ([&*old.0, &*new.0], [&*old.1, &*new.1]),
        ([&*new.0, &*old.0], [&*old.1, &*new.1]),
        ([&*old.0, &*new.0], [&*new.1, &*old.1]),
    ] {
        join(&certificates, &one.0);
        join(&keys, &one.1);
        let server = start(&log, std::slice::from_ref(&one));
        assert_eq!(shown(server.address, &ca, NEW).ok(), Some(read(&new)));
        assert_eq!(shown(server.address, &ca, OLD).ok(), Some(read(&old)));
        for kind in ["ml-dsa", "classical"] {
            assert!(metric(&server, &of_kind("end_timestamp_seconds", kind)) > 0.0, "{kind}");
        }
    }
}

/// SRV-425: a certificate and the one that vouches for it are one chain, and stay so
/// beside another one.
#[test]
fn a_chain_in_the_file_stays_a_chain() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    make(&files, MadeCertificates::Both);
    let ca = files.join("ca.pem");
    let (old, new) = (classical(&files), ml_dsa(&files));
    let text = std::fs::read_to_string(&ca).expect("the authorities");
    let end = "-----END CERTIFICATE-----\n";
    let authorities: Vec<_> = text.split_inclusive(end).collect();
    let [old_ca, new_ca] = [("old-ca", 0), ("new-ca", 1)].map(|(name, number)| {
        std::fs::write(files.join(name), authorities[number]).expect("a file");
        files.join(name)
    });
    let one = (files.join("one-cert.pem"), files.join("one-key.pem"));
    let all = |file: &Path| -> Vec<CertificateDer<'static>> {
        let found = CertificateDer::pem_file_iter(file).expect("a file");
        found.map(|one| one.expect("a certificate")).collect()
    };

    join(&[&old.0, &old_ca], &one.0);
    join(&[&old.1], &one.1);
    let server = start(&log, std::slice::from_ref(&one));
    let chain = shown_chain(server.address, &ca, NEW).expect("an answer");
    assert_eq!(chain, all(&one.0), "one key, and one chain");
    assert!(!said(&log).contains(WITHOUT_KEY), "it vouches for the first: {}", said(&log));
    drop(server);

    // Two certificates and one key: the start says which one is not served.
    join(&[&old.0, &old_ca, &new.0], &one.0);
    let server = start(&log, std::slice::from_ref(&one));
    wait_until("the warning", || said(&log).contains(WITHOUT_KEY));
    assert_eq!(shown(server.address, &ca, NEW).ok(), Some(read(&old)));
    assert!(shown(server.address, &ca, STRICT).is_err(), "the other one is not served");
    drop(server);

    join(&[&old.0, &old_ca, &new.0, &new_ca], &one.0);
    join(&[&new.1, &old.1], &one.1);
    let server = start(&log, std::slice::from_ref(&one));
    let [first, second] = [OLD, NEW].map(|offer| shown_chain(server.address, &ca, offer));
    let every = all(&one.0);
    assert_eq!(first.expect("an answer"), every[..2]);
    assert_eq!(second.expect("an answer"), every[2..]);
    assert!(!said(&log).contains(WITHOUT_KEY), "{}", said(&log));
}

const UNUSED_KEY: &str = "KEY WITHOUT A CERTIFICATE: ";

/// SRV-425: before 0.4.1 the first key was used and the others ignored, so more keys
/// than certificates stop no start.
#[test]
fn a_key_that_is_not_used_is_told() {
    let log = Log::new(Algorithm::MlDsa65);
    let (files, other) = (log.beside("tls"), log.beside("other"));
    make(&files, MadeCertificates::Both);
    make(&other, MadeCertificates::Both);
    let ca = files.join("ca.pem");
    let (old, new) = (classical(&files), ml_dsa(&files));
    let (old_too, new_too) = (classical(&other), ml_dsa(&other));
    let one = (files.join("one-cert.pem"), files.join("one-key.pem"));
    let damaged = files.join("damaged");
    let label = "PRIVATE KEY";
    let text = format!("-----BEGIN {label}-----\nMAA=\n-----END {label}-----\n");
    std::fs::write(&damaged, text).expect("a file");
    for (certificates, keys, has_new, without_key) in [
        (vec![&*old.0], vec![&*old.1, &*new.1], false, false),
        (vec![&*old.0], vec![&*new.1, &*old.1], false, false),
        (vec![&*old.0], vec![&*old.1, &*damaged], false, false),
        (vec![&*old.0, &*new.0], vec![&*old.1, &*new_too.1], false, true),
        (vec![&*old.0, &*new.0], vec![&*old.1, &*old.1, &*new.1], true, false),
        (vec![&*old.0, &*old_too.0], vec![&*old.1, &*old_too.1], false, true),
    ] {
        join(&certificates, &one.0);
        join(&keys, &one.1);
        let server = start(&log, std::slice::from_ref(&one));
        wait_until("the warning", || said(&log).contains(UNUSED_KEY));
        assert_eq!(shown(server.address, &ca, OLD).ok(), Some(read(&old)));
        assert_eq!(shown(server.address, &ca, STRICT).is_ok(), has_new);
        let said = said(&log);
        assert_eq!(said.contains(WITHOUT_KEY), without_key, "{said}");
        assert!(said.contains("does not use 1 of the private keys"), "{said}");
        assert!(!said.contains("BEGIN"), "no key in a message");
    }

    for (certificates, keys) in [
        (vec![&*ca, &*old.0, &*new.0], vec![&*old.1, &*new.1]),
        (vec![&*old.0], vec![&*old_too.1, &*new.1]),
        (vec![&*old.0], vec![&*damaged, &*damaged]),
    ] {
        join(&certificates, &one.0);
        join(&keys, &one.1);
        let output = command(&log, std::slice::from_ref(&one)).output().expect("it ends");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && error.contains("a second --tls-cert"), "{error}");
        assert!(!error.contains("BEGIN"), "no key in a message");
    }
}
