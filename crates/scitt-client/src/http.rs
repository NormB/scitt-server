// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The one place that uses the HTTP library and the TLS library.

use std::io::{self, Read as _};
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use scitt::client::{Method, Request};
use ureq::http::{HeaderMap, Response};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};
use ureq::{Agent, Body, Timeout};

use crate::{Error, Roots};

/// The longest wait for a connection, TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest head of an answer, in bytes.
const MAX_HEAD_LEN: usize = 16_384;

#[derive(Debug)]
pub(crate) struct Http {
    agent: Agent,
}

/// An answer, its body cut at the length that the request allows.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    pub(crate) location: Option<String>,
    pub(crate) retry_after: Option<String>,
    pub(crate) content_type: Option<String>,
}

/// Why there is no whole answer.
pub(crate) struct Failure {
    pub(crate) cause: String,
    /// False if it is certain that nothing of the request was sent.
    pub(crate) maybe_sent: bool,
}

impl Http {
    /// Without `roots` it sends plain `http`, and with them `https` only.
    pub(crate) fn new(roots: Option<&Roots>) -> Result<Self, Error> {
        let mut config = Agent::config_builder()
            .https_only(roots.is_some())
            .http_status_as_error(false)
            // A redirect is an answer like any other, and never followed.
            .max_redirects(0)
            .max_redirects_will_error(false)
            // Otherwise the library reads HTTPS_PROXY and its like.
            .proxy(None)
            .max_response_header_size(MAX_HEAD_LEN)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .user_agent(concat!("scitt-client/", env!("CARGO_PKG_VERSION")));
        if let Some(roots) = roots {
            let tls = TlsConfig::builder()
                .root_certs(certificates(roots)?)
                .unversioned_rustls_crypto_provider(Arc::new(provider()))
                .build();
            config = config.tls_config(tls);
        }
        Ok(Self { agent: config.build().new_agent() })
    }

    pub(crate) fn send(&self, request: &Request<'_>) -> Result<Answer, Failure> {
        // The library takes no time at all for no limit.
        let time_left = request.time_left.map(|time| time.max(Duration::from_millis(1)));
        let response = if request.method == Method::Post {
            let mut post = self.agent.post(&request.url);
            for (name, value) in request.headers {
                post = post.header(*name, *value);
            }
            post.config().timeout_global(time_left).build().send(request.body)
        } else {
            let mut get = self.agent.get(&request.url);
            for (name, value) in request.headers {
                get = get.header(*name, *value);
            }
            get.config().timeout_global(time_left).build().call()
        };
        let response = response.map_err(|error| Failure {
            maybe_sent: maybe_sent(&error),
            cause: error.to_string(),
        })?;
        read(response, request.max_answer_len)
            .map_err(|error| Failure { maybe_sent: true, cause: error.to_string() })
    }
}

fn read(mut response: Response<Body>, max_len: usize) -> io::Result<Answer> {
    let mut body = Vec::new();
    let limit = u64::try_from(max_len).unwrap_or(u64::MAX);
    response.body_mut().as_reader().take(limit).read_to_end(&mut body)?;
    let text = |headers: &HeaderMap, name| Some(headers.get(name)?.to_str().ok()?.to_owned());
    let headers = response.headers();
    Ok(Answer {
        status: response.status().as_u16(),
        body,
        location: text(headers, "location"),
        retry_after: text(headers, "retry-after"),
        content_type: text(headers, "content-type"),
    })
}

/// False for the errors that come before the first byte of a request.
fn maybe_sent(error: &ureq::Error) -> bool {
    match error {
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Tls(_)
        | ureq::Error::Timeout(Timeout::Resolve | Timeout::Connect) => false,
        ureq::Error::Rustls(error) => tls_maybe_sent(error),
        ureq::Error::Io(error) => {
            let tls = error.get_ref().and_then(|inner| inner.downcast_ref());
            error.kind() != io::ErrorKind::ConnectionRefused && tls.is_none_or(tls_maybe_sent)
        }
        _ => true,
    }
}

/// False if the two sides did not agree on a connection.
const fn tls_maybe_sent(error: &rustls::Error) -> bool {
    use rustls::{AlertDescription, Error};
    !matches!(
        error,
        Error::InvalidCertificate(_)
            | Error::PeerIncompatible(_)
            | Error::AlertReceived(
                AlertDescription::HandshakeFailure | AlertDescription::ProtocolVersion
            )
    )
}

fn certificates(roots: &Roots) -> Result<RootCerts, Error> {
    let found: Vec<Certificate<'static>> = match roots {
        Roots::Platform => {
            let found = rustls_native_certs::load_native_certs();
            if found.certs.is_empty() {
                let cause = found.errors.first().map(ToString::to_string);
                return Err(Error::Roots(cause.unwrap_or("this system has none".to_owned())));
            }
            found.certs.iter().map(|found| Certificate::from_der(found).to_owned()).collect()
        }
        Roots::Pem(pem) => {
            let mut found = Vec::new();
            for item in parse_pem(pem.as_bytes()) {
                match item {
                    Ok(PemItem::Certificate(certificate)) => found.push(certificate),
                    Ok(_) => return Err(Error::Roots("the PEM text has other things".to_owned())),
                    Err(error) => return Err(Error::Roots(error.to_string())),
                }
            }
            if found.is_empty() {
                return Err(Error::Roots("the PEM text has no certificate".to_owned()));
            }
            // The library below would leave out a damaged one without a word.
            let mut store = RootCertStore::empty();
            for certificate in &found {
                store
                    .add(certificate.der().to_vec().into())
                    .map_err(|error| Error::Roots(error.to_string()))?;
            }
            found
        }
    };
    Ok(RootCerts::new_with_certs(&found))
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
/// `rustls-openssl` does not have. What this OpenSSL cannot do is offered all
/// the same, so that a connection fails and does not get weaker in silence.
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
