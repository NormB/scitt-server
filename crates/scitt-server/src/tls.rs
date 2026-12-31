// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::crypto::tls13::Hkdf;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::{self, PemObject as _};
use rustls::server::{Acceptor, ClientHello};
use rustls::sign::CertifiedKey;
use rustls::{
    AlertDescription, ClientConfig, NamedGroup, PeerIncompatible, RootCertStore, ServerConfig,
    ServerConnection, SupportedCipherSuite, SupportedProtocolVersion,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::pem::Problem;
use crate::{Error, certificate, files};

mod signatures;

pub(crate) use signatures::{CertificateNumbers, Kind};
use signatures::{Certificates, certified, is_only_ml_dsa, verified};

/// What the operator has to hear about a certificate that was read.
#[derive(Debug)]
pub(crate) struct Loaded {
    pub(crate) file: PathBuf,
    /// The last second in which it is good, if that can be read.
    pub(crate) end: Option<u64>,
    kind: Kind,
    /// Whether it and those after it are signed with ML-DSA.
    is_ml_dsa_signed: bool,
    /// Who signed the last one of the chain, if that can be read.
    issuer: Option<certificate::Name>,
    /// Whose the certificates are that vouch for no other one, and have no key.
    without_key: Vec<String>,
    /// The file of keys, and how many in it are not used.
    unused_keys: Option<(PathBuf, usize)>,
}

impl Loaded {
    fn new(kind: Kind, file: &Path, chain: &[CertificateDer<'_>]) -> Self {
        let names = |one: &CertificateDer<'_>| certificate::issuer_and_subject(one);
        // One that signed itself needs no other.
        let needed = chain.iter().filter_map(names).filter(|(issuer, subject)| issuer != subject);
        let needed: Vec<_> = needed.map(|(issuer, _)| issuer).collect();
        let (mut path, mut without_key) = (Vec::with_capacity(chain.len()), Vec::new());
        for (index, one) in chain.iter().enumerate() {
            match names(one) {
                Some((_, subject)) if index > 0 && !needed.contains(&subject) => {
                    without_key.push(subject.text);
                }
                _ => path.push(one),
            }
        }
        Self {
            file: file.to_owned(),
            end: chain.first().and_then(|own| certificate::end_of(own)),
            kind,
            is_ml_dsa_signed: path.iter().all(|one| certificate::is_ml_dsa_signed(one)),
            issuer: path.last().and_then(|last| Some(names(last)?.0)),
            without_key,
            unused_keys: None,
        }
    }

    /// Warnings if a certificate in the file has no key, and does not vouch for
    /// another one either, and if a key has no certificate.
    pub(crate) fn warnings(&self) -> impl Iterator<Item = String> {
        let names = self.without_key.join(" and ");
        let certificate = (!self.without_key.is_empty()).then(|| {
            format!(
                "CERTIFICATE WITHOUT A KEY: the service cannot use that of {names} in {}. The \
                 file of --tls-key has no key for it, or another one of its kind comes first. Add \
                 its key to that file, or take it out.",
                self.file.display()
            )
        });
        let key = self.unused_keys.as_ref().map(|(file, keys)| {
            format!(
                "KEY WITHOUT A CERTIFICATE: the service does not use {keys} of the private keys in \
                 {}. The file of --tls-cert has no certificate for it, or another one of its kind \
                 comes first. Add its certificate to that file, or take the key out.",
                file.display()
            )
        });
        certificate.into_iter().chain(key)
    }

    /// What it is, for each start.
    pub(crate) fn describe(&self) -> String {
        let what = match (self.kind, self.is_ml_dsa_signed) {
            (Kind::MlDsa, true) => "post-quantum (ML-DSA, FIPS 204)",
            (Kind::MlDsa, false) => {
                "key for ML-DSA (FIPS 204), but a classical signature vouches for it"
            }
            (Kind::Classical, _) => "classical",
        };
        format!("certificate: {what}, {}", self.file.display())
    }
}

/// A warning if the two certificates are from two authorities: a client that trusts
/// one of them need not trust the other.
pub(crate) fn two_authorities(loaded: &[Loaded]) -> Option<String> {
    let of = |kind| loaded.iter().find(|one| one.kind == kind);
    let (new, old) = (of(Kind::MlDsa)?, of(Kind::Classical)?);
    let (new_issuer, old_issuer) = (new.issuer.as_ref()?, old.issuer.as_ref()?);
    (new_issuer.der != old_issuer.der).then(|| {
        format!(
            "TWO AUTHORITIES: the certificate with a key for ML-DSA in {0} is from {1}, and the \
             classical one in {2} from {3}. Every client that offers ML-DSA gets the first, and \
             cannot connect if it does not trust {1}. Give each client that authority.",
            new.file.display(),
            new_issuer.text,
            old.file.display(),
            old_issuer.text,
        )
    })
}

/// The files with the certificate of the service and its key, for
/// [`serve`](crate::serve). They are read at the start and at each SIGHUP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// One or two, each a certificate and its key.
    pairs: Vec<(PathBuf, PathBuf)>,
    allow_classical: bool,
}

impl Tls {
    /// `certificates` is a PEM file with the certificate of the service first,
    /// each one issued by the next. `key` is a PEM file with its private key,
    /// which only its owner can read.
    ///
    /// The two files can also have two certificates, each followed by those that
    /// vouch for it, and their two keys: what [`and`](Self::and) adds from files of
    /// its own.
    #[must_use]
    pub fn new(certificates: &Path, key: &Path) -> Self {
        Self { pairs: vec![(certificates.to_owned(), key.to_owned())], allow_classical: false }
    }

    /// Another certificate of the same service, with its key. One of the two has a
    /// key for ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and
    /// one a classical key, in any order. A client that can check ML-DSA gets that
    /// one, and any other the classical one.
    #[must_use]
    pub fn and(mut self, certificates: &Path, key: &Path) -> Self {
        self.pairs.push((certificates.to_owned(), key.to_owned()));
        self
    }

    /// Lets clients in that offer no key exchange with ML-KEM, and TLS 1.2.
    /// **Whoever records such a connection today can read it when a quantum
    /// computer can break elliptic curves.**
    #[must_use]
    pub const fn allow_classical(mut self) -> Self {
        self.allow_classical = true;
        self
    }

    pub(crate) const fn allows_classical(&self) -> bool {
        self.allow_classical
    }

    /// Reads the files. With the configuration comes what the operator has to hear.
    /// If one file is wrong, `numbers` stay as they are.
    pub(crate) fn load(
        &self,
        numbers: &Arc<CertificateNumbers>,
    ) -> Result<(Arc<ServerConfig>, Vec<Loaded>), Error> {
        let provider = provider(self.allow_classical, false);
        let mut found: Vec<(Kind, Arc<CertifiedKey>, Loaded)> = Vec::new();
        for (certificates, key) in &self.pairs {
            let of_file =
                |error: String| Error::new(error).within(&certificates.display().to_string());
            let chain = read_certificates(certificates)?;
            let pem = files::read_private(key)?;
            let (read, unused) = certified(chain, &pem, &provider).map_err(|error| {
                let key = key.display();
                of_file(format!("with the key {key}: {error}"))
            })?;
            let mut unused_keys = (unused > 0).then(|| (key.clone(), unused));
            for (kind, certified) in read {
                if found.iter().any(|(other, ..)| *other == kind) {
                    return Err(of_file(format!(
                        "this is the second {} certificate: two are for one with ML-DSA and a \
                         classical one",
                        kind.as_str()
                    )));
                }
                let mut loaded = Loaded::new(kind, certificates, &certified.cert);
                loaded.unused_keys = unused_keys.take();
                found.push((kind, Arc::new(certified), loaded));
            }
        }
        found.sort_by_key(|(kind, ..)| *kind as usize);

        let (keys, loaded): (Vec<_>, Vec<_>) =
            found.into_iter().map(|(kind, key, loaded)| ((kind, key), loaded)).unzip();
        for kind in Kind::ALL {
            let one = loaded.iter().find(|one| one.kind == kind);
            numbers.set(kind, one.is_some(), one.and_then(|one| one.end));
        }
        let certificates = Certificates { keys, numbers: Arc::clone(numbers) };
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions(self.allow_classical))
            .map_err(|error| Error::new(format!("TLS: {error}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(certificates));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok((Arc::new(config), loaded))
    }
}

/// The groups with ML-KEM are defined for TLS 1.3 only.
const fn versions(allow_classical: bool) -> &'static [&'static SupportedProtocolVersion] {
    const NEW_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
    if allow_classical { rustls::ALL_VERSIONS } else { NEW_ONLY }
}

/// The certificates in a PEM file, at least one.
fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let found = CertificateDer::pem_file_iter(path).and_then(Iterator::collect::<Result<_, _>>);
    let problem = match found {
        Ok(found) if !Vec::is_empty(&found) => return Ok(found),
        Ok(_) => Problem::NoCertificate,
        Err(pem::Error::Io(error)) => return Err(Error::file(path)(error)),
        Err(_) => Problem::Unreadable,
    };
    Err(Error::new(problem.as_str()).within(&path.display().to_string()))
}

/// What this program asks of a server that it connects to.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Demands {
    /// A key exchange without ML-KEM will do, and TLS 1.2.
    pub(crate) allow_classical: bool,
    /// The server and all who vouch for it have to sign with ML-DSA.
    pub(crate) post_quantum_certificate: bool,
}

/// The other side: how this program connects to a server. It trusts the
/// certificate authorities in the PEM file `authorities` alone, or those of the
/// system.
pub(crate) fn client(
    authorities: Option<&Path>,
    demands: Demands,
) -> Result<Arc<ClientConfig>, Error> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = authorities {
        let of_file = |error: String| Error::new(error).within(&path.display().to_string());
        for certificate in read_certificates(path)? {
            roots.add(certificate).map_err(|error| of_file(error.to_string()))?;
        }
    } else {
        let found = rustls_native_certs::load_native_certs();
        // Systems have some that nobody can read.
        roots.add_parsable_certificates(found.certs);
        if roots.is_empty() {
            return Err(Error::new("this system has no certificate authorities"));
        }
    }
    let provider = provider(demands.allow_classical, demands.post_quantum_certificate);
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions(demands.allow_classical))
        .map_err(|error| Error::new(format!("TLS: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Whether a configuration of [`client`] has key exchanges without ML-KEM.
pub(crate) fn client_allows_classical(config: &ClientConfig) -> bool {
    config.crypto_provider().kx_groups.iter().any(|group| !has_ml_kem(group.name()))
}

/// Whether a configuration of [`client`] takes signatures with ML-DSA alone.
pub(crate) fn client_needs_ml_dsa(config: &ClientConfig) -> bool {
    is_only_ml_dsa(&config.crypto_provider().signature_verification_algorithms)
}

/// How a TLS handshake ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handshake {
    PostQuantum,
    Classical,
    /// The client offers no key exchange that the service takes.
    NoKeyExchange {
        /// It offers one that [`Tls::allow_classical`] adds.
        has_classical: bool,
    },
    /// The client can check no signature that a certificate of the service makes.
    NoSignature,
    /// The client ended it: it does not trust the authority of the certificate.
    UnknownAuthority,
    Failed,
}

impl Handshake {
    fn done(connection: &ServerConnection) -> Self {
        let group = connection.negotiated_key_exchange_group().map(SupportedKxGroup::name);
        if group.is_some_and(has_ml_kem) { Self::PostQuantum } else { Self::Classical }
    }

    fn refused(error: &std::io::Error, has_classical: bool, has_tls_12: bool) -> Self {
        match error.get_ref().and_then(|error| error.downcast_ref()) {
            Some(rustls::Error::PeerIncompatible(
                PeerIncompatible::NoKxGroupsInCommon
                | PeerIncompatible::SupportedVersionsExtensionRequired
                | PeerIncompatible::Tls12NotOfferedOrEnabled,
            )) => Self::NoKeyExchange { has_classical },
            Some(rustls::Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon)) => {
                Self::NoSignature
            }
            // TLS 1.2 has no cipher suite for a key for ML-DSA.
            Some(rustls::Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon))
                if has_tls_12 =>
            {
                Self::NoSignature
            }
            Some(rustls::Error::AlertReceived(AlertDescription::UnknownCA)) => {
                Self::UnknownAuthority
            }
            _ => Self::Failed,
        }
    }
}

/// Makes a TLS connection with a configuration of [`Tls::load`], and says how
/// that ended.
pub(crate) async fn accept<T>(
    config: Arc<ServerConfig>,
    stream: T,
) -> (Handshake, Option<TlsStream<T>>)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(start) = LazyConfigAcceptor::new(Acceptor::default(), stream).await else {
        // A client that speaks something else.
        return (Handshake::Failed, None);
    };
    let has_classical = has_classical(&start.client_hello(), &config);
    let has_tls_12 = has_tls_12(&start.client_hello(), &config);
    match start.into_stream(config).await {
        Ok(stream) => (Handshake::done(stream.get_ref().1), Some(stream)),
        Err(error) => (Handshake::refused(&error, has_classical, has_tls_12), None),
    }
}

/// Whether the client offers a key exchange that [`Tls::allow_classical`] adds,
/// and a cipher suite to use it with.
fn has_classical(hello: &ClientHello<'_>, config: &ServerConfig) -> bool {
    let groups = hello.named_groups().unwrap_or_default();
    let suites = &config.crypto_provider().cipher_suites;
    groups.iter().any(|group| matches!(group, NamedGroup::secp256r1 | NamedGroup::secp384r1))
        && suites.iter().any(|suite| hello.cipher_suites().contains(&suite.suite()))
}

/// Whether the client offers a cipher suite of TLS 1.2 that the service takes.
fn has_tls_12(hello: &ClientHello<'_>, config: &ServerConfig) -> bool {
    let suites = &config.crypto_provider().cipher_suites;
    let mut suites = suites.iter().filter(|suite| suite.tls13().is_none());
    suites.any(|suite| hello.cipher_suites().contains(&suite.suite()))
}

/// The key exchanges that the service takes, for the operator.
pub(crate) fn key_exchanges(allow_classical: bool) -> String {
    let groups = provider(allow_classical, false).kx_groups;
    let names = |ml_kem: bool| {
        let names = groups.iter().map(|group| group.name());
        let names = names.filter(|name| has_ml_kem(*name) == ml_kem);
        names.map(group_name).collect::<Vec<_>>().join(", ")
    };
    let post_quantum = format!("TLS 1.3 with {}", names(true));
    if allow_classical {
        format!("{post_quantum}, or TLS 1.2 or 1.3 with {}", names(false))
    } else {
        post_quantum
    }
}

/// The name of a key exchange as RFC 10024 and RFC 8446 write it. rustls writes some
/// of them in another way.
fn group_name(group: NamedGroup) -> String {
    match group {
        NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768".to_owned(),
        NamedGroup::secp384r1MLKEM1024 => "SecP384r1MLKEM1024".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Whether the key exchange needs ML-KEM of FIPS 203 to be broken too.
const fn has_ml_kem(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 | NamedGroup::secp384r1MLKEM1024
    )
}

/// HMAC and HKDF with SHA-256, from the library that TLS has too.
pub(crate) fn hkdf() -> &'static dyn Hkdf {
    #[cfg(feature = "aws-lc")]
    use rustls::crypto::aws_lc_rs::cipher_suite;
    #[cfg(all(feature = "openssl", not(feature = "aws-lc")))]
    use rustls_openssl::cipher_suite;

    match cipher_suite::TLS13_AES_128_GCM_SHA256 {
        SupportedCipherSuite::Tls13(suite) => suite.hkdf_provider,
        SupportedCipherSuite::Tls12(_) => unreachable!("it is one of TLS 1.3"),
    }
}

/// The algorithms for TLS. With `only_ml_dsa` the other side has to sign with
/// ML-DSA, and so has everybody who vouches for it. The rest: those of NIST, and
/// X25519 only together with ML-KEM-768. Every key exchange has ML-KEM, unless the operator allows
/// classical ones too.
#[cfg(feature = "aws-lc")]
pub(crate) fn provider(allow_classical: bool, only_ml_dsa: bool) -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};

    let mut kx_groups =
        vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024];
    if allow_classical {
        kx_groups.extend([kx_group::SECP256R1, kx_group::SECP384R1]);
    }
    let usual = default_provider();
    CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups,
        signature_verification_algorithms: verified(
            usual.signature_verification_algorithms,
            only_ml_dsa,
        ),
        ..usual
    }
}

/// The same with OpenSSL, but for the key exchanges of ML-KEM with P-256 and
/// P-384, which `rustls-openssl` does not have.
#[cfg(all(feature = "openssl", not(feature = "aws-lc")))]
pub(crate) fn provider(allow_classical: bool, only_ml_dsa: bool) -> CryptoProvider {
    use rustls_openssl::{cipher_suite, custom_provider, kx_group};

    let mut kx_groups = vec![kx_group::X25519MLKEM768];
    if allow_classical {
        kx_groups.extend([kx_group::SECP256R1, kx_group::SECP384R1]);
    }
    let mut provider = custom_provider(
        vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups,
    );
    provider.signature_verification_algorithms =
        verified(provider.signature_verification_algorithms, only_ml_dsa);
    provider
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::ServerName;
    use scitt::key::KeyType;
    use tokio_rustls::TlsConnector;

    use super::*;

    /// How the handshake ends for the service, and whether the client is content.
    fn meet(key_type: KeyType, demands: Demands, trusts_it: bool) -> (Handshake, bool) {
        let name = format!("scitt-tls-{}-{key_type:?}-{trusts_it}", std::process::id());
        let place = std::env::temp_dir().join(format!("{name}-{demands:?}"));
        let other = place.join("other");
        std::fs::create_dir_all(&other).expect("a directory");
        certificate::write_for_test(&place, key_type).expect("a certificate");
        certificate::write_for_test(&other, key_type).expect("a certificate");
        let numbers = Arc::default();
        let tls = Tls::new(&place.join("cert"), &place.join("key")).load(&numbers);
        let (server, loaded) = tls.expect("the files");
        let is_ml_dsa = key_type != KeyType::P256;
        assert_eq!(loaded[0].describe().contains("post-quantum (ML-DSA"), is_ml_dsa);
        let ca = if trusts_it { &place } else { &other }.join("ca");
        let client = client(Some(&ca), demands).expect("the authority");
        std::fs::remove_dir_all(&place).expect("the directory is removed");
        let runtime =
            tokio::runtime::Builder::new_current_thread().enable_io().build().expect("a runtime");
        runtime.block_on(async {
            let (ours, theirs) = tokio::net::UnixStream::pair().expect("a connection");
            let name = ServerName::try_from("127.0.0.1").expect("a name");
            let client = TlsConnector::from(client).connect(name, theirs);
            // Both ends stay open until both are done.
            let ((handshake, _stream), client) = tokio::join!(accept(server, ours), client);
            (handshake, client.is_ok())
        })
    }

    /// With each size of ML-DSA of FIPS 204, and a client that takes nothing else.
    #[test]
    fn every_ml_dsa_of_the_standard_works_in_tls() {
        let strict = Demands { post_quantum_certificate: true, ..Demands::default() };
        for key_type in [KeyType::MlDsa44, KeyType::MlDsa65, KeyType::MlDsa87] {
            assert_eq!(meet(key_type, strict, true), (Handshake::PostQuantum, true));
            let lenient = meet(key_type, Demands::default(), true);
            assert_eq!(lenient, (Handshake::PostQuantum, true));
        }
        assert_eq!(meet(KeyType::P256, strict, true), (Handshake::NoSignature, false));
        assert_eq!(meet(KeyType::P256, Demands::default(), true), (Handshake::PostQuantum, true));
    }

    #[test]
    fn a_client_that_does_not_know_the_authority_says_so() {
        for key_type in [KeyType::P256, KeyType::MlDsa65] {
            let ended = meet(key_type, Demands::default(), false);
            assert_eq!(ended, (Handshake::UnknownAuthority, false), "{key_type:?}");
        }
    }
}
