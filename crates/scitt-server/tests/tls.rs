// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service over TLS (SRV-410).

mod common;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Directory, Log, Server, program};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    StreamOwned,
};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;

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

/// Writes a new key and a certificate for 127.0.0.1 that it signs for itself,
/// RFC 5280 written out by hand. Returns the certificate.
fn certificate(directory: &Path) -> Vec<u8> {
    let key = SigningKey::generate(KeyType::P256).expect("a key");
    let sequence = |parts: &[&[u8]]| der(0x30, parts);
    let algorithm = sequence(&[b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"]);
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
    // r and s, as X.509 has them.
    let raw = key.sign(&signed).expect("a signature");
    let number = |bytes: &[u8]| {
        let start = bytes.iter().position(|byte| *byte != 0).expect("not 0");
        let sign: &[u8] = if bytes[start] >= 0x80 { &[0] } else { &[] };
        der(2, &[sign, &bytes[start..]])
    };
    let signature = sequence(&[&number(&raw[..32]), &number(&raw[32..])]);
    let certificate = sequence(&[&signed, &algorithm, &der(3, &[&[0], &signature])]);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&certificate)
    );
    std::fs::write(directory.join("cert.pem"), pem).expect("a file");
    let pem = key.to_pkcs8_pem().expect("a PEM text");
    std::fs::write(directory.join("key.pem"), pem.as_str()).expect("a file");
    mode(&directory.join("key.pem"), 0o600);
    certificate
}

fn mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("the mode");
}

fn command(log: &Log, files: &Path) -> Command {
    let mut command = program();
    command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    command.arg("--tls-cert").arg(files.join("cert.pem"));
    command.arg("--tls-key").arg(files.join("key.pem"));
    command
}

/// What a client offers.
struct Offer {
    groups: Vec<&'static dyn SupportedKxGroup>,
    suites: fn(CipherSuite) -> bool,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
}

/// Gets the start page over TLS. Returns what was agreed.
fn get(
    address: SocketAddr,
    root: &[u8],
    offer: Offer,
) -> Result<(NamedGroup, ProtocolVersion), std::io::Error> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = offer.groups;
    provider.cipher_suites.retain(|suite| (offer.suites)(suite.suite()));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root.to_vec())).expect("a root");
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
    let group = stream.conn.negotiated_key_exchange_group().expect("a key exchange").name();
    Ok((group, stream.conn.protocol_version().expect("a version")))
}

const TLS_13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS_12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// D19: a client needs a key exchange with ML-KEM, unless the operator allows
/// others by an option that is seen in the output and in the metrics.
#[test]
fn a_key_exchange_without_ml_kem_is_refused_unless_it_is_allowed() {
    let any = |_: CipherSuite| true;
    let chacha = |suite| suite == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;
    let (hybrid, p256, x25519): (&dyn SupportedKxGroup, &dyn SupportedKxGroup, _) =
        (kx_group::X25519MLKEM768, kx_group::SECP256R1, kx_group::X25519);
    for allowed in [false, true] {
        let log = Log::new(Algorithm::MlDsa65);
        let files = Directory::new();
        let root = certificate(files.path());
        let output = files.path().join("stderr");
        let mut command = command(&log, files.path());
        command.args(["--metrics", "127.0.0.1:0"]);
        if allowed {
            command.arg("--allow-classical-tls");
        }
        let server = Server::run_with(command, File::create(&output).expect("a file").into());
        let server = server.expect("it starts");
        let offer = |groups, suites, versions| {
            get(server.address, &root, Offer { groups, suites, versions }).ok()
        };
        let hybrid_name = Some((NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3));
        assert_eq!(offer(vec![hybrid, p256], any, TLS_13), hybrid_name, "a new client");
        assert_eq!(offer(vec![p256, hybrid], any, TLS_13), hybrid_name, "whatever it likes best");
        #[cfg(feature = "aws-lc")]
        for group in [kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024] {
            let found = offer(vec![group], any, TLS_13).map(|(name, _)| name);
            assert_eq!(found, Some(group.name()), "with a curve of NIST");
        }

        let if_allowed = |version| allowed.then_some((NamedGroup::secp256r1, version));
        let old = offer(vec![p256], any, TLS_13);
        assert_eq!(old, if_allowed(ProtocolVersion::TLSv1_3), "an old client");
        let older = offer(vec![p256], any, TLS_12);
        assert_eq!(older, if_allowed(ProtocolVersion::TLSv1_2), "TLS 1.2");
        assert_eq!(offer(vec![x25519], any, TLS_13), None, "X25519 alone is not one of NIST");
        assert_eq!(offer(vec![hybrid], chacha, TLS_13), None, "nor is ChaCha20");
        assert!(common::send(server.address, "GET", "/", &[], b"").is_err(), "plain HTTP");

        let post_quantum = if cfg!(feature = "aws-lc") { 4 } else { 2 };
        let (classical, refused) = if allowed { (2, 1) } else { (0, 3) };
        let lines = [
            format!("scitt_tls_handshakes_total{{result=\"post-quantum\"}} {post_quantum}"),
            format!("scitt_tls_handshakes_total{{result=\"classical\"}} {classical}"),
            format!("scitt_tls_handshakes_total{{result=\"refused-without-ml-kem\"}} {refused}"),
            "scitt_tls_handshakes_total{result=\"failed\"} 2".to_owned(),
            format!("scitt_classical_tls_allowed {}", u8::from(allowed)),
        ];
        // A client can see its refusal before the server has counted it.
        let address = server.metrics.expect("an address");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let metrics = common::send(address, "GET", "/metrics", &[], b"").expect("the metrics");
            let metrics = String::from_utf8(metrics.body).expect("a text");
            let Some(line) = lines.iter().find(|line| !metrics.contains(*line)) else { break };
            assert!(Instant::now() < deadline, "{line} in\n{metrics}");
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(server);
        let output = std::fs::read_to_string(&output).expect("the output");
        assert_eq!(output.contains("CLASSICAL TLS ALLOWED"), allowed, "{output}");
        let notices = output.matches("refused a TLS client").count();
        assert_eq!(notices, 1, "why, and not for every client: {output}");
    }
}

/// SRV-414: the notice has the key exchanges that this build takes, and the
/// option only where it is off and would help.
#[test]
fn the_operator_reads_why_a_client_is_refused() {
    let any: fn(CipherSuite) -> bool = |_| true;
    let chacha: fn(CipherSuite) -> bool = |s| s == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;
    let mut cases = vec![
        ("an old client", false, kx_group::SECP256R1, any, TLS_13, true),
        ("TLS 1.2", false, kx_group::SECP384R1, any, TLS_12, true),
        ("a curve that is never taken", false, kx_group::X25519, any, TLS_13, false),
        ("a cipher that is never taken", false, kx_group::SECP256R1, chacha, TLS_13, false),
        ("the option is on already", true, kx_group::X25519, any, TLS_13, false),
    ];
    let post_quantum = if cfg!(feature = "aws-lc") {
        "TLS 1.3 with X25519MLKEM768, secp256r1MLKEM768, secp384r1MLKEM1024"
    } else {
        for allowed in [false, true] {
            let group = kx_group::SECP256R1MLKEM768;
            cases.push(("ML-KEM that OpenSSL lacks", allowed, group, any, TLS_13, false));
        }
        "TLS 1.3 with X25519MLKEM768"
    };
    let log = Log::new(Algorithm::MlDsa65);
    let files = Directory::new();
    let root = certificate(files.path());
    let output = files.path().join("stderr");
    for (what, allowed, group, suites, versions, helps) in cases {
        let mut command = command(&log, files.path());
        if allowed {
            command.arg("--allow-classical-tls");
        }
        let server = Server::run_with(command, File::create(&output).expect("a file").into());
        let server = server.expect("it starts");
        let offer = Offer { groups: vec![group], suites, versions };
        assert!(get(server.address, &root, offer).is_err(), "{what}: refused");
        // The client can hear of it before the operator does.
        let start = Instant::now();
        let notice = loop {
            let text = std::fs::read_to_string(&output).expect("the output");
            let mut lines = text.split_inclusive('\n').filter(|line| line.ends_with('\n'));
            if let Some(line) = lines.find(|line| line.contains("refused a TLS client")) {
                break line.to_owned();
            }
            assert!(start.elapsed() < Duration::from_secs(20), "{what}: no notice in {text}");
            std::thread::sleep(Duration::from_millis(10));
        };
        let taken = if allowed {
            format!("({post_quantum}, or TLS 1.2 or 1.3 with secp256r1, secp384r1)")
        } else {
            format!("({post_quantum})")
        };
        assert!(notice.contains(&taken), "{what}: {notice}");
        assert_eq!(notice.contains("--allow-classical-tls"), helps, "{what}: {notice}");
    }
}

/// The files are read again at a SIGHUP, and wrong ones change nothing.
#[test]
fn a_new_certificate_is_taken_without_a_restart() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = Directory::new();
    let old = certificate(files.path());
    let server = Server::run(command(&log, files.path())).expect("it starts");
    let works = |root: &[u8]| {
        let groups: Vec<&dyn SupportedKxGroup> = vec![kx_group::X25519MLKEM768];
        get(server.address, root, Offer { groups, suites: |_| true, versions: TLS_13 }).is_ok()
    };
    let classical_works = |root: &[u8]| {
        let offers: [(&dyn SupportedKxGroup, _); 3] = [
            (kx_group::SECP256R1, TLS_13),
            (kx_group::SECP256R1, TLS_12),
            (kx_group::X25519, TLS_13),
        ];
        offers.into_iter().any(|(group, versions)| {
            let offer = Offer { groups: vec![group], suites: |_| true, versions };
            get(server.address, root, offer).is_ok()
        })
    };
    let reload = || {
        let id = server.child.id().to_string();
        let sent = Command::new("kill").args(["-HUP", &id]).status().expect("a signal");
        assert!(sent.success(), "a signal");
        std::thread::sleep(Duration::from_millis(300));
    };
    assert!(works(&old), "the first one");
    let new = certificate(files.path());
    mode(&files.path().join("key.pem"), 0o644);
    reload();
    assert!(works(&old), "the old one stays, because others can read the new key");
    mode(&files.path().join("key.pem"), 0o600);
    reload();
    assert!(works(&new) && !works(&old), "the new one");
    assert!(!classical_works(&new), "and a client without ML-KEM is refused as before");
}

#[test]
fn wrong_files_stop_the_start() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = Directory::new();
    let other = Directory::new();
    certificate(files.path());
    certificate(other.path());
    let error = |files: &Path| {
        let output = command(&log, files).output().expect("it ends");
        assert!(!output.status.success(), "it must not start");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    mode(&files.path().join("key.pem"), 0o640);
    assert!(error(files.path()).contains("chmod 600"), "a key that others can read");
    mode(&files.path().join("key.pem"), 0o600);
    std::fs::copy(other.path().join("key.pem"), files.path().join("key.pem")).expect("a copy");
    assert!(error(files.path()).contains("cert.pem"), "the key of another certificate");
    std::fs::write(files.path().join("cert.pem"), "").expect("a file");
    assert!(error(files.path()).contains("cert.pem"), "no certificate");
}
