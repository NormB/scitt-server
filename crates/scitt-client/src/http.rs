// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The one place that uses the HTTP library and the TLS library.

use std::io::{self, Read as _};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::{RootCertStore, SignatureScheme};
use scitt::client::{Method, Request};
use ureq::config::{Config, ConfigBuilder};
use ureq::http::Uri;
use ureq::http::{HeaderMap, Response};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};
use ureq::typestate::AgentScope;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    ConnectionDetails, Connector, NextTimeout, RustlsConnector, TcpConnector,
};
use ureq::{Agent, Body, Timeout};

use crate::pem::Problem;
use crate::{Error, Roots, Settings};

/// The longest wait for a connection, TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest head of an answer, in bytes.
const MAX_HEAD_LEN: usize = 16_384;

#[derive(Debug)]
pub(crate) struct Http {
    agent: Agent,
    classical_tls: bool,
    /// Whether the service has to sign with ML-DSA.
    only_ml_dsa: bool,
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
    /// True if classical TLS was not allowed, and the two sides found no TLS
    /// that both have.
    pub(crate) no_post_quantum_tls: bool,
    /// True if a certificate with ML-DSA was demanded, and there was none, or the two
    /// sides found no TLS that both have.
    pub(crate) no_post_quantum_certificate: bool,
}

impl Failure {
    /// As an error of a request of which nothing was sent.
    pub(crate) fn into_error(self) -> Error {
        if self.is_refusal() {
            self.into_refusal(None)
        } else {
            Error::NoConnection { cause: self.cause }
        }
    }

    /// Whether the TLS of the service is not what the settings demand.
    pub(crate) const fn is_refusal(&self) -> bool {
        self.no_post_quantum_tls || self.no_post_quantum_certificate
    }

    /// As that error.
    pub(crate) fn into_refusal(self, location: Option<String>) -> Error {
        let cause = self.cause;
        if self.no_post_quantum_certificate {
            Error::NoPostQuantumCertificate { cause, location }
        } else {
            Error::NoPostQuantumTls { cause, location }
        }
    }
}

/// Finds addresses, and refuses all of them if one is not of this machine. The
/// connection goes to an address that was looked at here: nothing asks for the
/// name a second time, when it could have another answer.
#[derive(Debug)]
struct ThisMachine<R>(R);

impl<R: Resolver> Resolver for ThisMachine<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.0.resolve(uri, config, timeout)?;
        for address in &found {
            if !address.ip().to_canonical().is_loopback() {
                let host = uri.host().unwrap_or_default();
                let text = format!("http is only for this machine, and {host} is {address}");
                return Err(ureq::Error::Other(text.into()));
            }
        }
        Ok(found)
    }
}

/// A step before there is a connection: the search for the address, or the connection
/// without its TLS. Whatever fails there, nothing was sent. The error alone does not
/// say that, because a connection in use can end with "host unreachable" too.
#[derive(Debug)]
struct Before<S>(S);

/// The error of such a step, which [`maybe_sent`] knows by its form.
fn nothing_sent(uri: &Uri, error: ureq::Error) -> ureq::Error {
    let host = uri.host().unwrap_or_default();
    let text = match error {
        // That of `ThisMachine`.
        ureq::Error::Other(_) => return error,
        // Without the words of the library.
        ureq::Error::Io(error) => format!("{host}: {error}"),
        error => format!("{host}: {error}"),
    };
    ureq::Error::Other(text.into())
}

impl<R: Resolver> Resolver for Before<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        self.0.resolve(uri, config, timeout).map_err(|error| nothing_sent(uri, error))
    }
}

impl<C: Connector> Connector for Before<C> {
    type Out = C::Out;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.0.connect(details, chained).map_err(|error| nothing_sent(details.uri, error))
    }
}

/// TLS comes after the steps of [`Before`], so its errors stay as they are.
fn agent(config: Config, resolver: impl Resolver, connector: impl Connector) -> Agent {
    let connector = Before(connector).chain(RustlsConnector::default());
    Agent::with_parts(config, connector, Before(resolver))
}

fn config() -> ConfigBuilder<AgentScope> {
    Agent::config_builder()
        .http_status_as_error(false)
        // A redirect is an answer like any other, and never followed.
        .max_redirects(0)
        .max_redirects_will_error(false)
        // Otherwise the library reads HTTPS_PROXY and its like.
        .proxy(None)
        .max_response_header_size(MAX_HEAD_LEN)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .user_agent(concat!("scitt-client/", env!("CARGO_PKG_VERSION")))
}

impl Http {
    /// It sends `https` only, or plain `http` to this machine only.
    pub(crate) fn new(is_https: bool, settings: &Settings) -> Result<Self, Error> {
        if !is_https {
            return Ok(Self::plain(DefaultResolver::default()));
        }
        let classical_tls = settings.allow_classical_tls;
        let only_ml_dsa = settings.require_post_quantum_certificate;
        let tls = TlsConfig::builder()
            .root_certs(certificates(&settings.roots)?)
            .unversioned_rustls_crypto_provider(Arc::new(provider(classical_tls, only_ml_dsa)))
            .build();
        let config = config().https_only(true).tls_config(tls).build();
        let agent = agent(config, DefaultResolver::default(), TcpConnector::default());
        Ok(Self { agent, classical_tls, only_ml_dsa })
    }

    fn plain(resolver: impl Resolver) -> Self {
        let agent = agent(config().build(), ThisMachine(resolver), TcpConnector::default());
        Self { agent, classical_tls: false, only_ml_dsa: false }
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
            no_post_quantum_tls: !self.classical_tls && tls_error(&error).is_some_and(no_agreement),
            no_post_quantum_certificate: self.only_ml_dsa
                && tls_error(&error)
                    .is_some_and(|error| no_agreement(error) || is_classical_signature(error)),
            cause: match error {
                error if tls_error(&error).is_some_and(is_unknown_issuer) => format!(
                    "{error}. The authority that signed the certificate of the service is not one \
                     that this client trusts. A service with two certificates shows this client \
                     the one with ML-DSA (FIPS 204), so the authority of that one is needed"
                ),
                // Those of `ThisMachine` and `Before`, without the words of the library.
                ureq::Error::Other(error) => error.to_string(),
                error => error.to_string(),
            },
        })?;
        read(response, request.max_answer_len).map_err(|error| Failure {
            maybe_sent: true,
            no_post_quantum_tls: false,
            no_post_quantum_certificate: false,
            cause: error.to_string(),
        })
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
    if let Some(error) = tls_error(error) {
        return !(no_agreement(error) || matches!(error, rustls::Error::InvalidCertificate(_)));
    }
    match error {
        // Those of `ThisMachine` and `Before`.
        ureq::Error::Other(_)
        // Those of the start of TLS.
        | ureq::Error::Tls(_)
        | ureq::Error::Timeout(Timeout::Connect) => false,
        _ => true,
    }
}

/// The error of the TLS library behind `error`, if it is one.
fn tls_error(error: &ureq::Error) -> Option<&rustls::Error> {
    match error {
        ureq::Error::Rustls(error) => Some(error),
        ureq::Error::Io(error) => error.get_ref()?.downcast_ref(),
        _ => None,
    }
}

/// Whether a certificate of the service, or of an authority, is signed with an
/// algorithm that was not asked for.
const fn is_classical_signature(error: &rustls::Error) -> bool {
    use rustls::CertificateError::{
        UnsupportedSignatureAlgorithmContext, UnsupportedSignatureAlgorithmForPublicKeyContext,
    };
    matches!(
        error,
        rustls::Error::InvalidCertificate(
            UnsupportedSignatureAlgorithmContext { .. }
                | UnsupportedSignatureAlgorithmForPublicKeyContext { .. }
        )
    )
}

const fn is_unknown_issuer(error: &rustls::Error) -> bool {
    matches!(error, rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
}

/// True if the two sides have no version or no algorithm in common.
const fn no_agreement(error: &rustls::Error) -> bool {
    use rustls::{AlertDescription, Error};
    matches!(
        error,
        Error::PeerIncompatible(_)
            | Error::AlertReceived(
                AlertDescription::HandshakeFailure
                    | AlertDescription::InsufficientSecurity
                    | AlertDescription::ProtocolVersion
            )
    )
}

fn certificates(roots: &Roots) -> Result<RootCerts, Error> {
    let found: Vec<Certificate<'static>> = match roots {
        Roots::Platform => {
            let found = rustls_native_certs::load_native_certs();
            if found.certs.is_empty() {
                let cause = found.errors.first().map(|error| match error.kind {
                    rustls_native_certs::ErrorKind::Pem(_) => {
                        format!("those of this system: {}", Problem::Unreadable.as_str())
                    }
                    _ => error.to_string(),
                });
                return Err(Error::Roots(cause.unwrap_or("this system has none".to_owned())));
            }
            found.certs.iter().map(|found| Certificate::from_der(found).to_owned()).collect()
        }
        Roots::Pem(text) => {
            let mut found = Vec::new();
            for item in parse_pem(text.as_bytes()) {
                match item {
                    Ok(PemItem::Certificate(certificate)) => found.push(certificate),
                    Ok(_) => return Err(Error::Roots("the PEM text has other things".to_owned())),
                    Err(_) => return Err(Error::Roots(Problem::Unreadable.as_str().to_owned())),
                }
            }
            if found.is_empty() {
                return Err(Error::Roots(Problem::NoCertificate.as_str().to_owned()));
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

/// The signatures that are taken in TLS: those of `usual` and ML-DSA
/// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), which is asked for first,
/// or with `only_ml_dsa` nothing else. `usual` is the same at each call.
///
/// Their numbers in TLS are those of
/// [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/),
/// which is not an RFC yet.
fn verified(usual: WebPkiSupportedAlgorithms, only_ml_dsa: bool) -> WebPkiSupportedAlgorithms {
    const ML_DSA: [SignatureScheme; 3] =
        [SignatureScheme::ML_DSA_44, SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87];
    // rustls wants them for as long as the program runs, so they are made once.
    static SETS: OnceLock<[WebPkiSupportedAlgorithms; 2]> = OnceLock::new();
    let sets = SETS.get_or_init(|| {
        let own: &'static [&'static dyn SignatureVerificationAlgorithm] =
            Box::leak(Box::new(scitt::certificate::ml_dsa()));
        let own_mapping = || ML_DSA.into_iter().zip(own.chunks(1));
        let is_other = |one: &&dyn SignatureVerificationAlgorithm| {
            own.iter().all(|known| known.signature_alg_id() != one.signature_alg_id())
        };
        let others = usual.all.iter().copied().filter(is_other);
        let other_mapping =
            usual.mapping.iter().copied().filter(|(name, _)| !ML_DSA.contains(name));
        [
            WebPkiSupportedAlgorithms {
                all: Vec::leak(own.iter().copied().chain(others).collect()),
                mapping: Vec::leak(own_mapping().chain(other_mapping).collect()),
            },
            WebPkiSupportedAlgorithms { all: own, mapping: Vec::leak(own_mapping().collect()) },
        ]
    });
    sets[usize::from(only_ml_dsa)]
}

/// The algorithms for TLS: TLS 1.3 with a key exchange that has ML-KEM
/// ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), and with
/// `classical` also TLS 1.2 and the curves of NIST alone, in the last place.
///
/// Without a cipher suite for TLS 1.2 rustls does not offer that version.
#[cfg(feature = "aws-lc")]
fn provider(classical: bool, only_ml_dsa: bool) -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};

    let usual = default_provider();
    let mut provider = CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1MLKEM1024,
        ],
        signature_verification_algorithms: verified(
            usual.signature_verification_algorithms,
            only_ml_dsa,
        ),
        ..usual
    };
    if classical {
        provider.cipher_suites.extend([
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ]);
        provider.kx_groups.extend([kx_group::SECP256R1, kx_group::SECP384R1]);
    }
    provider
}

/// The same with OpenSSL. Of the key exchanges with ML-KEM `rustls-openssl` has
/// the first one only. What this OpenSSL cannot do is offered all the same, so
/// that a connection fails and does not get weaker in silence.
#[cfg(all(feature = "openssl", not(feature = "aws-lc")))]
fn provider(classical: bool, only_ml_dsa: bool) -> CryptoProvider {
    use rustls_openssl::{cipher_suite, custom_provider, kx_group};

    let mut provider = custom_provider(
        vec![cipher_suite::TLS13_AES_256_GCM_SHA384, cipher_suite::TLS13_AES_128_GCM_SHA256],
        vec![kx_group::X25519MLKEM768],
    );
    provider.signature_verification_algorithms =
        verified(provider.signature_verification_algorithms, only_ml_dsa);
    if classical {
        provider.cipher_suites.extend([
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ]);
        provider.kx_groups.extend([kx_group::SECP256R1 as _, kx_group::SECP384R1]);
    }
    provider
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

    use scitt::client::ServiceUrl;
    use ureq::unversioned::transport::{Buffers, LazyBuffers, Transport};

    use super::*;

    /// A name service with one answer for every name.
    #[derive(Debug)]
    struct Says(Vec<SocketAddr>);

    impl Resolver for Says {
        fn resolve(
            &self,
            _: &Uri,
            _: &Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let mut found = self.empty();
            self.0.iter().for_each(|address| found.push(*address));
            Ok(found)
        }
    }

    fn ask(addresses: Vec<SocketAddr>) -> Failure {
        // Port 1: only the answer of `Says` leads to the listener.
        let service = ServiceUrl::allowing_http("http://localhost:1").expect("a URL");
        let mut request = service.keys_request();
        request.time_left = Some(Duration::from_millis(500));
        Http::plain(Says(addresses)).send(&request).err().expect("nobody answers")
    }

    /// A step that fails.
    #[derive(Debug)]
    struct Fails(fn() -> ureq::Error);

    impl Resolver for Fails {
        fn resolve(
            &self,
            _: &Uri,
            _: &Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            Err(self.0())
        }
    }

    impl Connector for Fails {
        type Out = ();

        fn connect(
            &self,
            _: &ConnectionDetails<'_>,
            _: Option<()>,
        ) -> Result<Option<()>, ureq::Error> {
            Err(self.0())
        }
    }

    /// Connections that take the request and fail then.
    #[derive(Debug)]
    struct Breaks(fn() -> ureq::Error);

    impl Connector for Breaks {
        type Out = Broken;

        fn connect(
            &self,
            details: &ConnectionDetails<'_>,
            _: Option<()>,
        ) -> Result<Option<Broken>, ureq::Error> {
            let config = details.config;
            let buffers = LazyBuffers::new(config.input_buffer_size(), config.output_buffer_size());
            Ok(Some(Broken(buffers, self.0)))
        }
    }

    #[derive(Debug)]
    struct Broken(LazyBuffers, fn() -> ureq::Error);

    impl Transport for Broken {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.0
        }

        fn transmit_output(&mut self, _: usize, _: NextTimeout) -> Result<(), ureq::Error> {
            Ok(())
        }

        fn await_input(&mut self, _: NextTimeout) -> Result<bool, ureq::Error> {
            Err(self.1())
        }

        fn is_open(&mut self) -> bool {
            false
        }
    }

    /// The place of an error decides, and not its kind.
    #[test]
    fn nothing_was_sent_if_there_was_no_connection() {
        let here = || Says(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 1))]);
        let failure = |agent| {
            let service = ServiceUrl::allowing_http("http://localhost:1").expect("a URL");
            let http = Http { agent, classical_tls: false, only_ml_dsa: false };
            http.send(&service.keys_request()).err().expect("no answer")
        };
        let errors: [fn() -> ureq::Error; 5] = [
            || io::Error::other("the name is not known").into(),
            || io::Error::from(io::ErrorKind::HostUnreachable).into(),
            || io::Error::from(io::ErrorKind::NetworkUnreachable).into(),
            || io::Error::from(io::ErrorKind::ConnectionRefused).into(),
            || ureq::Error::Timeout(Timeout::Global),
        ];
        for error in errors {
            let config = || config().build();
            for failure in [
                failure(agent(config(), Fails(error), TcpConnector::default())),
                failure(agent(config(), here(), Fails(error))),
            ] {
                assert!(!failure.maybe_sent, "{}", failure.cause);
                assert!(failure.cause.starts_with("localhost: "), "{}", failure.cause);
            }
            let broken = failure(agent(config(), here(), Breaks(error)));
            assert!(broken.maybe_sent, "the request was on its way: {}", broken.cause);
        }
    }

    /// One address that is not of this machine is enough, wherever it is in the
    /// answer. Otherwise the connection goes to the address that was checked.
    #[test]
    fn localhost_is_this_machine_only_if_every_address_is() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        listener.set_nonblocking(true).expect("a listener");
        let ours = listener.local_addr().expect("an address");
        let private = Ipv4Addr::new(10, 0, 0, 1);
        let documented: IpAddr = "2001:db8::1".parse().expect("an address");
        for other in [
            private.into(),
            Ipv4Addr::new(120, 0, 0, 1).into(),
            private.to_ipv6_mapped().into(),
            documented,
        ] {
            let other = SocketAddr::new(other, 1);
            for found in [vec![other], vec![ours, other], vec![other, ours]] {
                let failure = ask(found);
                assert!(!failure.maybe_sent, "{other}");
                assert!(failure.cause.contains("localhost is "), "{}", failure.cause);
            }
        }
        assert!(listener.accept().is_err(), "nobody came");
        assert!(ask(vec![ours]).maybe_sent, "it waits for an answer");
        assert!(listener.accept().is_ok(), "at the checked address");
    }
}
