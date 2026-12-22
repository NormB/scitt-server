// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::{Error, files};

/// The files with the certificate of the service and its key, for
/// [`serve`](crate::serve). They are read at the start and at each SIGHUP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    certificates: PathBuf,
    key: PathBuf,
}

impl Tls {
    /// `certificates` is a PEM file with the certificate of the service first,
    /// each one issued by the next. `key` is a PEM file with its private key,
    /// which only its owner can read.
    #[must_use]
    pub fn new(certificates: &Path, key: &Path) -> Self {
        Self { certificates: certificates.to_owned(), key: key.to_owned() }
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
        let config = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|error| Error::new(format!("TLS: {error}")))?
            .with_no_client_auth()
            .with_single_cert(certificates, key);
        let mut config = config.map_err(|error| of_file(&self.certificates)(error.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

/// The algorithms for TLS: those of NIST, and X25519 only together with
/// ML-KEM-768. The post-quantum key exchange comes first.
#[cfg(feature = "aws-lc")]
fn provider() -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};

    CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..default_provider()
    }
}

/// The same with OpenSSL, but for the key exchange `SecP256r1MLKEM768`, which
/// `rustls-openssl` does not have.
#[cfg(all(feature = "openssl", not(feature = "aws-lc")))]
fn provider() -> CryptoProvider {
    use rustls_openssl::{cipher_suite, custom_provider, kx_group};

    custom_provider(
        vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        vec![kx_group::X25519MLKEM768, kx_group::SECP256R1, kx_group::SECP384R1],
    )
}
