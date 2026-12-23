// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, PeerIncompatible, ServerConfig, ServerConnection};

use crate::{Error, files};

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

    /// Reads the files.
    pub(crate) fn load(&self) -> Result<Arc<ServerConfig>, Error> {
        let of_file = |path: &Path| {
            let place = path.display().to_string();
            move |error: String| Error::new(error).within(&place)
        };
        let certificates = CertificateDer::pem_file_iter(&self.certificates)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|error| of_file(&self.certificates)(error.to_string()))?;
        let pem = files::read_private(&self.key)?;
        let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|error| of_file(&self.key)(error.to_string()))?;
        // The groups with ML-KEM are defined for TLS 1.3 only.
        let (all, new_only) = (rustls::ALL_VERSIONS, &[&rustls::version::TLS13][..]);
        let versions = if self.allow_classical { all } else { new_only };
        let config = ServerConfig::builder_with_provider(Arc::new(provider(self.allow_classical)))
            .with_protocol_versions(versions)
            .map_err(|error| Error::new(format!("TLS: {error}")))?
            .with_no_client_auth()
            .with_single_cert(certificates, key);
        let mut config = config.map_err(|error| of_file(&self.certificates)(error.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

/// How a TLS handshake ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handshake {
    PostQuantum,
    Classical,
    /// The client offers no key exchange with ML-KEM.
    WithoutMlKem,
    Failed,
}

impl Handshake {
    /// Reads the end of a handshake with a server that this module set up.
    pub(crate) fn of(result: Result<&ServerConnection, &std::io::Error>) -> Self {
        match result {
            Ok(connection) => {
                let group = connection.negotiated_key_exchange_group().map(SupportedKxGroup::name);
                if group.is_some_and(has_ml_kem) { Self::PostQuantum } else { Self::Classical }
            }
            Err(error) => {
                let error = error.get_ref().and_then(|error| error.downcast_ref());
                match error {
                    Some(rustls::Error::PeerIncompatible(
                        PeerIncompatible::NoKxGroupsInCommon
                        | PeerIncompatible::SupportedVersionsExtensionRequired
                        | PeerIncompatible::Tls12NotOfferedOrEnabled,
                    )) => Self::WithoutMlKem,
                    _ => Self::Failed,
                }
            }
        }
    }
}

/// Whether the key exchange needs ML-KEM of FIPS 203 to be broken too.
const fn has_ml_kem(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 | NamedGroup::secp384r1MLKEM1024
    )
}

/// The algorithms for TLS: those of NIST, and X25519 only together with
/// ML-KEM-768. Every key exchange has ML-KEM, unless the operator allows
/// classical ones too.
#[cfg(feature = "aws-lc")]
fn provider(allow_classical: bool) -> CryptoProvider {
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
fn provider(allow_classical: bool) -> CryptoProvider {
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
