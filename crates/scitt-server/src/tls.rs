// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::crypto::tls13::Hkdf;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{Acceptor, ClientHello};
use rustls::{
    ClientConfig, NamedGroup, PeerIncompatible, RootCertStore, ServerConfig, ServerConnection,
    SupportedCipherSuite, SupportedProtocolVersion,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::{Error, certificate, files};

/// The files with the certificate of the service and its key, for
/// [`serve`](crate::serve). They are read at the start and at each SIGHUP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    certificates: PathBuf,
    key: PathBuf,
    allow_classical: bool,
}

impl Tls {
    /// `certificates` is a PEM file with the certificate of the service first,
    /// each one issued by the next. `key` is a PEM file with its private key,
    /// which only its owner can read.
    #[must_use]
    pub fn new(certificates: &Path, key: &Path) -> Self {
        Self { certificates: certificates.to_owned(), key: key.to_owned(), allow_classical: false }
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

    /// Reads the files. With the configuration comes the time when the certificate
    /// of the service ends, in seconds since 1970, if it can be read.
    pub(crate) fn load(&self) -> Result<(Arc<ServerConfig>, Option<u64>), Error> {
        let of_file = |path: &Path| {
            let place = path.display().to_string();
            move |error: String| Error::new(error).within(&place)
        };
        let certificates = CertificateDer::pem_file_iter(&self.certificates)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|error| of_file(&self.certificates)(error.to_string()))?;
        let end = certificates.first().and_then(|own| certificate::end_of(own));
        let pem = files::read_private(&self.key)?;
        let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|error| of_file(&self.key)(error.to_string()))?;
        let config = ServerConfig::builder_with_provider(Arc::new(provider(self.allow_classical)))
            .with_protocol_versions(versions(self.allow_classical))
            .map_err(|error| Error::new(format!("TLS: {error}")))?
            .with_no_client_auth()
            .with_single_cert(certificates, key);
        let mut config = config.map_err(|error| of_file(&self.certificates)(error.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok((Arc::new(config), end))
    }
}

/// The groups with ML-KEM are defined for TLS 1.3 only.
const fn versions(allow_classical: bool) -> &'static [&'static SupportedProtocolVersion] {
    const NEW_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
    if allow_classical { rustls::ALL_VERSIONS } else { NEW_ONLY }
}

/// The other side: how this program connects to a server. It trusts the
/// certificate authorities in the PEM file `authorities` alone, or those of the
/// system.
pub(crate) fn client(
    authorities: Option<&Path>,
    allow_classical: bool,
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
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider(allow_classical)))
        .with_protocol_versions(versions(allow_classical))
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
    let groups = provider(allow_classical).kx_groups;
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

/// The algorithms for TLS: those of NIST, and X25519 only together with
/// ML-KEM-768. Every key exchange has ML-KEM, unless the operator allows
/// classical ones too.
#[cfg(feature = "aws-lc")]
pub(crate) fn provider(allow_classical: bool) -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};

    let mut kx_groups =
        vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024];
    if allow_classical {
        kx_groups.extend([kx_group::SECP256R1, kx_group::SECP384R1]);
    }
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
        ..default_provider()
    }
}

/// The same with OpenSSL, but for the key exchanges of ML-KEM with P-256 and
/// P-384, which `rustls-openssl` does not have.
#[cfg(all(feature = "openssl", not(feature = "aws-lc")))]
pub(crate) fn provider(allow_classical: bool) -> CryptoProvider {
    use rustls_openssl::{cipher_suite, custom_provider, kx_group};

    let mut kx_groups = vec![kx_group::X25519MLKEM768];
    if allow_classical {
        kx_groups.extend([kx_group::SECP256R1, kx_group::SECP384R1]);
    }
    custom_provider(
        vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups,
    )
}
