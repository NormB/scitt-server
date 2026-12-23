// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::server::{Acceptor, ClientHello};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, NamedGroup, PeerIncompatible, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::{Error, certificate, files};

mod signatures;

pub(crate) use signatures::{CertificateNumbers, Kind};
use signatures::{Certificates, certified, is_only_ml_dsa, verified};

/// The files with certificates, and the last second in which each is good, if that
/// can be read.
pub(crate) type Ends = Vec<(Kind, PathBuf, Option<u64>)>;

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

    /// Reads the files. With the configuration comes when each certificate ends, for
    /// [`certificate::warning`]. If one file is wrong, `numbers` stay as they are.
    pub(crate) fn load(
        &self,
        numbers: &Arc<CertificateNumbers>,
    ) -> Result<(Arc<ServerConfig>, Ends), Error> {
        let provider = provider(self.allow_classical, false);
        let mut found: Vec<(Kind, Arc<CertifiedKey>, &Path)> = Vec::new();
        for (certificates, key) in &self.pairs {
            let of_file =
                |error: String| Error::new(error).within(&certificates.display().to_string());
            let chain = CertificateDer::pem_file_iter(certificates)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|error| of_file(error.to_string()))?;
            if chain.is_empty() {
                return Err(of_file("there is no certificate in it".to_owned()));
            }
            let pem = files::read_private(key)?;
            let (kind, certified) = certified(chain, &pem, &provider).map_err(|error| {
                let key = key.display();
                of_file(format!("with the key {key}: {error}"))
            })?;
            if found.iter().any(|(other, ..)| *other == kind) {
                return Err(of_file(format!(
                    "this is the second {} certificate: two are for one with ML-DSA and a \
                     classical one",
                    kind.as_str()
                )));
            }
            found.push((kind, Arc::new(certified), certificates));
        }
        found.sort_by_key(|(kind, ..)| *kind as usize);

        let mut ends = Vec::new();
        for kind in Kind::ALL {
            let one = found.iter().find(|(other, ..)| *other == kind);
            let end = one.and_then(|(_, key, _)| certificate::end_of(key.cert.first()?));
            numbers.set_end(kind, end.unwrap_or(0));
            if let Some((.., file)) = one {
                ends.push((kind, file.to_path_buf(), end));
            }
        }
        let keys = found.into_iter().map(|(kind, key, _)| (kind, key)).collect();
        let certificates = Certificates { keys, numbers: Arc::clone(numbers) };
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions(self.allow_classical))
            .map_err(|error| Error::new(format!("TLS: {error}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(certificates));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok((Arc::new(config), ends))
    }
}

/// The groups with ML-KEM are defined for TLS 1.3 only.
const fn versions(allow_classical: bool) -> &'static [&'static SupportedProtocolVersion] {
    const NEW_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
    if allow_classical { rustls::ALL_VERSIONS } else { NEW_ONLY }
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
        let found = CertificateDer::pem_file_iter(path).map_err(|error| of_file(error.to_string()));
        for certificate in found? {
            let certificate = certificate.map_err(|error| of_file(error.to_string()))?;
            roots.add(certificate).map_err(|error| of_file(error.to_string()))?;
        }
        if roots.is_empty() {
            return Err(of_file("there is no certificate in it".to_owned()));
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
    Failed,
}

impl Handshake {
    fn done(connection: &ServerConnection) -> Self {
        let group = connection.negotiated_key_exchange_group().map(SupportedKxGroup::name);
        if group.is_some_and(has_ml_kem) { Self::PostQuantum } else { Self::Classical }
    }

    fn refused(error: &std::io::Error, has_classical: bool) -> Self {
        match error.get_ref().and_then(|error| error.downcast_ref()) {
            Some(rustls::Error::PeerIncompatible(
                PeerIncompatible::NoKxGroupsInCommon
                | PeerIncompatible::SupportedVersionsExtensionRequired
                | PeerIncompatible::Tls12NotOfferedOrEnabled,
            )) => Self::NoKeyExchange { has_classical },
            Some(rustls::Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon)) => {
                Self::NoSignature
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
    match start.into_stream(config).await {
        Ok(stream) => (Handshake::done(stream.get_ref().1), Some(stream)),
        Err(error) => (Handshake::refused(&error, has_classical), None),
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

/// The key exchanges that the service takes, for the operator.
pub(crate) fn key_exchanges(allow_classical: bool) -> String {
    let groups = provider(allow_classical, false).kx_groups;
    let names = |ml_kem: bool| {
        let names = groups.iter().map(|group| group.name());
        let names = names.filter(|name| has_ml_kem(*name) == ml_kem);
        names.map(|name| format!("{name:?}")).collect::<Vec<_>>().join(", ")
    };
    let post_quantum = format!("TLS 1.3 with {}", names(true));
    if allow_classical {
        format!("{post_quantum}, or TLS 1.2 or 1.3 with {}", names(false))
    } else {
        post_quantum
    }
}

/// Whether the key exchange needs ML-KEM of FIPS 203 to be broken too.
const fn has_ml_kem(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 | NamedGroup::secp384r1MLKEM1024
    )
}

/// The algorithms for TLS. With `only_ml_dsa` the other side has to sign with
/// ML-DSA, and so has everybody who vouches for it. The rest: those of NIST, and X25519 only together with
/// ML-KEM-768. Every key exchange has ML-KEM, unless the operator allows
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
