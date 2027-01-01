// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The service over TLS (SRV-410).

#[path = "common/broken_pem.rs"]
mod broken_pem;
mod common;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Directory, Log, Server, certificate, mode, program};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    StreamOwned,
};
use scitt::key::Algorithm;

fn command(log: &Log, files: &Path) -> Command {
    let mut command = program();
    command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    command.arg("--tls-cert").arg(files.join("cert.pem"));
    command.arg("--tls-key").arg(files.join("key.pem"));
    command
}

/// SRV-418: the files of `cert create` are taken by the service, their owner
/// alone can read them, and they are not written over.
#[test]
fn a_made_certificate_serves_and_stays() {
    let place = Directory::new();
    let files = place.path().join("tls");
    let create = |more: &[&str]| {
        let mut command = program();
        command.args(["cert", "create", "--dir"]).arg(&files).args(more);
        command.output().expect("it ends")
    };
    for wrong in [&[][..], &["--name", "https://a.example"], &["--name", "a", "--days", "398"]] {
        assert!(!create(wrong).status.success(), "{wrong:?}");
        assert!(!files.exists(), "nothing is left behind: {wrong:?}");
    }
    let made = create(&["--name", "localhost", "--name", "log.example"]);
    let shown = String::from_utf8(made.stdout).expect("a text");
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    for text in ["Good until 2", "/ca.pem", "Renew: ", "ML-DSA-65, FIPS 204", "classical one"] {
        assert!(shown.contains(text), "{text}: {shown}");
    }
    let key = files.join("key.pem");
    assert_eq!(key.metadata().expect("the key").permissions().mode() & 0o777, 0o600);
    let before = std::fs::read(&key).expect("the key");
    assert!(!create(&["--name", "localhost"]).status.success(), "not written over");
    assert_eq!(std::fs::read(&key).expect("the key"), before);

    let log = Log::new(Algorithm::MlDsa65);
    let server = Server::run(command(&log, &files)).expect("it starts");
    let pem = std::fs::read(files.join("ca.pem")).expect("the certificate");
    let root = CertificateDer::from_pem_slice(&pem).expect("a certificate");
    let offer = Offer {
        groups: vec![kx_group::X25519MLKEM768],
        suites: |_| true,
        versions: rustls::ALL_VERSIONS,
    };
    let (group, _) = get(server.address, &root, offer).expect("an answer");
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

/// A log of 0.1.0 can have an http address for ever. Over TLS its clients would
/// refuse what it says, so the start tells the operator.
#[test]
fn a_log_with_an_http_address_is_told_from_one_with_https() {
    let place = Directory::new();
    let issuer = place.path().join("issuer.pem");
    let key = scitt::signer::SigningKey::generate(scitt::key::KeyType::MlDsa65).expect("a key");
    std::fs::write(&issuer, key.public_key().to_pem()).expect("a file");
    let init = |url: &str, more: &[&str]| {
        let data = place.path().join("log");
        let mut command = program();
        command.args(["init", "--url", url, "--issuer", "https://issuer.example"]);
        command.arg(&issuer).arg("--data").arg(&data).args(more);
        (command.output().expect("it ends"), data)
    };
    for (url, more) in [
        ("http://localhost:8080", &[][..]),
        ("http://log.example", &["--allow-http"]),
        ("http://192.0.2.1", &["--allow-http"]),
        ("http://127.0.0.1.example", &["--allow-http"]),
    ] {
        let (output, data) = init(url, more);
        assert!(!output.status.success() && !data.exists(), "{url} {more:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("is not https"), "{url}");
    }
    let (output, data) = init("http://[::1]:8080", &["--allow-http"]);
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    let start = " --plain-http --listen [::1]:8080\n";
    assert!(output.status.success() && shown.contains(start), "{shown}");
    // The anchor file is beside the log.
    let remove = || {
        std::fs::remove_dir_all(&data).expect("the log is removed");
        std::fs::remove_file(data.with_extension("anchor")).expect("the anchor file is removed");
    };
    for (url, listen) in [
        ("https://localhost:8443", ""),
        ("https://localhost", " --listen 127.0.0.1:443"),
        ("https://127.0.0.1:9000/log", " --listen 127.0.0.1:9000"),
        ("https://localhost.example:9000", ""),
        ("https://log.example", ""),
    ] {
        remove();
        let (output, _) = init(url, &[]);
        let shown = String::from_utf8_lossy(&output.stdout).into_owned();
        let start = format!(" --tls-cert FILE --tls-key FILE{listen}\n");
        assert!(output.status.success() && shown.contains(&start), "{url}: {shown}");
    }
    remove();
    assert!(init("http://[::1]:8080", &["--allow-http"]).0.status.success(), "again");

    certificate(place.path());
    let mut command = program();
    command.args(["serve", "--listen", "127.0.0.1:0", "--data"]).arg(&data);
    command.arg("--tls-cert").arg(place.path().join("cert.pem"));
    command.arg("--tls-key").arg(place.path().join("key.pem"));
    let errors = place.path().join("errors");
    let file = File::create(&errors).expect("a file");
    drop(Server::run_with(command, file.into()).expect("it starts"));
    let errors = std::fs::read_to_string(&errors).expect("the output");
    assert!(errors.contains("WRONG ADDRESS: "), "{errors}");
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
        // It writes the notice after it has counted.
        let notice = "refused a TLS client";
        let read = || std::fs::read_to_string(&output).expect("the output");
        while !read().contains(notice) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(server);
        let output = read();
        assert_eq!(output.contains("CLASSICAL TLS ALLOWED"), allowed, "{output}");
        let notices = output.matches(notice).count();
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
        "TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024"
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

/// SRV-419, SRV-904: at the start and at each SIGHUP.
#[test]
fn the_operator_hears_that_the_certificate_ends() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = log.beside("tls");
    let create = |days| {
        let _ = std::fs::remove_dir_all(&files);
        let made = scitt_server::make_certificate(
            &files,
            &["127.0.0.1".to_owned()],
            days,
            scitt_server::MadeCertificates::Classical,
        );
        made.expect("a certificate");
    };
    create(13);
    let errors = log.beside("errors");
    let file = File::create(&errors).expect("a file");
    let mut command = command(&log, &files);
    command.args(["--metrics", "127.0.0.1:0"]);
    let server = Server::run_with(command, file.into()).expect("it starts");
    let said = || std::fs::read_to_string(&errors).expect("the output");
    let end = || {
        common::witness::metric(
            &server,
            "scitt_tls_certificate_end_timestamp_seconds{certificate=\"classical\"}",
        )
    };
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().expect("a time").as_secs_f64();
    assert!((end() - now - 13.0 * 86_400.0).abs() < 60.0, "{}", end());
    assert!(said().contains("CERTIFICATE ENDS: "), "{}", said());

    let reload = || {
        let id = server.child.id().to_string();
        let sent = Command::new("kill").args(["-HUP", &id]).status().expect("a signal");
        assert!(sent.success(), "a signal");
    };
    common::certificate_until(&files, "20260601000000Z");
    reload();
    common::witness::wait_until("the warning", || said().contains("CERTIFICATE EXPIRED: "));
    assert!((end() - 1_780_272_000.0).abs() < 1.0, "{}", end());

    let before = said();
    create(90);
    reload();
    common::witness::wait_until("the new end", || end() > now + 89.0 * 86_400.0);
    assert_eq!(said().matches("CERTIFICATE").count(), before.matches("CERTIFICATE").count());
}

/// SRV-416: what a proxy says of its own connection proves nothing.
#[test]
fn without_tls_the_start_says_what_it_cannot_see() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = Directory::new();
    certificate(files.path());
    let notice = |mut command: Command, use_it: &dyn Fn(&Server)| {
        let errors = files.path().join("errors");
        let file = File::create(&errors).expect("a file");
        command.args(["--metrics", "127.0.0.1:0"]);
        use_it(&Server::run_with(command, file.into()).expect("it starts"));
        let errors = std::fs::read_to_string(&errors).expect("the output");
        errors.lines().any(|line| line.contains("proxy") && line.contains("ML-KEM"))
    };
    let mut plain = program();
    plain.args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"]).arg(log.path());
    let claimed = notice(plain, &|server| {
        let headers = [
            ("X-Forwarded-Proto", "https"),
            ("Forwarded", "for=192.0.2.1;proto=https"),
            ("X-SSL-Protocol", "TLSv1.3"),
            ("X-SSL-Curve", "X25519MLKEM768"),
        ];
        assert_eq!(server.send("GET", "/", &headers, b"").status, 200, "an answer");
        let address = server.metrics.expect("an address");
        let numbers = common::send(address, "GET", "/metrics", &[], b"").expect("the metrics");
        let numbers = String::from_utf8(numbers.body).expect("a text");
        for result in ["post-quantum", "classical"] {
            let line = format!("scitt_tls_handshakes_total{{result=\"{result}\"}} 0");
            assert!(numbers.lines().any(|found| found == line), "{line} in\n{numbers}");
        }
    });
    assert!(claimed, "the start says that the proxy has to use ML-KEM");
    assert!(!notice(command(&log, files.path()), &|_| {}), "with TLS there is nothing to say");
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
        let shown = String::from_utf8_lossy(&output.stdout);
        assert!(!shown.contains("listening"), "it does not listen: {shown}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(error(&files.path().join("none")).contains("none/cert.pem: "), "no file");
    mode(&files.path().join("key.pem"), 0o640);
    assert!(error(files.path()).contains("chmod 600"), "a key that others can read");
    mode(&files.path().join("key.pem"), 0o600);
    std::fs::copy(other.path().join("key.pem"), files.path().join("key.pem")).expect("a copy");
    assert!(error(files.path()).contains("cert.pem"), "the key of another certificate");
    std::fs::copy(files.path().join("cert.pem"), files.path().join("key.pem")).expect("a copy");
    mode(&files.path().join("key.pem"), 0o600);
    let told = error(files.path());
    assert!(told.contains("no private key in it"), "a certificate in place of the key: {told}");
    std::fs::write(files.path().join("cert.pem"), "").expect("a file");
    assert!(error(files.path()).contains("cert.pem"), "no certificate");
}

/// The start ends with the name of the file and the kind of fault.
#[test]
fn a_file_that_cannot_be_read_as_pem_is_named_without_its_content() {
    let log = Log::new(Algorithm::MlDsa65);
    let files = Directory::new();
    certificate(files.path());
    for (name, label) in [("cert.pem", "CERTIFICATE"), ("key.pem", "PRIVATE KEY")] {
        let path = files.path().join(name);
        let good = std::fs::read(&path).expect("a file");
        for (fault, text) in broken_pem::unreadable(label) {
            std::fs::write(&path, text).expect("a file");
            let output = command(&log, files.path()).output().expect("it ends");
            assert!(!output.status.success(), "{name}, {fault}: it must not start");
            let told = String::from_utf8_lossy(&output.stderr);
            assert!(told.contains(&format!("{name}: ")), "{fault}: {told}");
            broken_pem::assert_no_content(&told, fault);
            broken_pem::assert_no_content(&String::from_utf8_lossy(&output.stdout), fault);
        }
        std::fs::write(&path, good).expect("a file");
    }
}
