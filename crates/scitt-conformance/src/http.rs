// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Requests to the one service that is tested.

use std::cell::Cell;
use std::io::Read as _;
use std::net::{IpAddr, ToSocketAddrs as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::{NamedGroup, ProtocolVersion, SignatureScheme};
use ureq::config::Config;
use ureq::http::{HeaderMap, Uri};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, RequestBuilder};

use crate::pem::Problem;

/// The longest wait for one answer.
const TIME: Duration = Duration::from_secs(30);

/// The longest body that is read, in bytes.
const MAX_BODY_LEN: u64 = 1 << 20;

/// Where a service is: `scheme://host:port`, and a path without `/` at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Base {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

impl Base {
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let uri: Uri = text.parse().map_err(|error| format!("{text}: {error}"))?;
        let Some((base, None)) = Self::split(&uri) else {
            return Err(format!("{text}: it has to be https://HOST, without a user or a query"));
        };
        Ok(base)
    }

    /// The parts of an absolute URL, and its query.
    fn split(uri: &Uri) -> Option<(Self, Option<&str>)> {
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let default = match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let authority = uri.authority()?;
        if authority.as_str().contains('@') {
            return None;
        }
        let host = authority.host().to_ascii_lowercase();
        let port = authority.port_u16().unwrap_or(default);
        let path = uri.path().trim_end_matches('/').to_owned();
        Some((Self { scheme, host, port, path }, uri.query()))
    }

    fn origin(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }

    pub(crate) fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Whether the host is a loopback address, or `localhost` and that name has
    /// loopback addresses only.
    pub(crate) fn is_loopback(&self) -> bool {
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        if host == "localhost" {
            let found = (host, 0).to_socket_addrs().map(Iterator::collect::<Vec<_>>);
            return found.is_ok_and(|all| {
                let is_ours = |address: IpAddr| address.to_canonical().is_loopback();
                !all.is_empty() && all.iter().all(|address| is_ours(address.ip()))
            });
        }
        host.parse::<IpAddr>().is_ok_and(|address| address.to_canonical().is_loopback())
    }

    /// Path and query of the URL `text` if it is one of this service.
    fn target_of(&self, text: &str) -> Option<String> {
        let uri: Uri = text.parse().ok()?;
        let (base, query) = Self::split(&uri)?;
        if (&base.scheme, &base.host, base.port) != (&self.scheme, &self.host, self.port) {
            return None;
        }
        let rest = uri.path().strip_prefix(self.path.as_str())?;
        rest.starts_with('/').then(|| match query {
            Some(query) => format!("{rest}?{query}"),
            None => rest.to_owned(),
        })
    }
}

/// How the service is reached.
#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) base: Base,
    /// What [`Base::is_loopback`] said. It is asked once: a second answer could be
    /// another one, after the user's options were checked with the first.
    pub(crate) on_this_machine: bool,
    /// The URL that the service gives itself in its answers, if it is another.
    pub(crate) public: Option<Base>,
    /// Added to the query of every request.
    pub(crate) query: Option<String>,
    pub(crate) token: Option<String>,
    pub(crate) classical_tls: bool,
    /// Whether the service has to sign with ML-DSA.
    pub(crate) only_ml_dsa: bool,
}

#[derive(Debug)]
pub(crate) struct Site {
    agent: Agent,
    settings: Settings,
    requests: Cell<u32>,
    posts: Cell<u32>,
}

/// A path at the service.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Target<'a> {
    /// At the root of the host.
    Root(&'a str),
    /// Under the URL of the service.
    Service(&'a str),
}

#[derive(Debug, Clone)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
    /// Whether there was more than this program reads.
    pub(crate) is_cut: bool,
}

impl Answer {
    /// `None` if there is no such header, or if it is not text.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok().map(str::trim)
    }

    /// The media type without its parameters, in lower case.
    pub(crate) fn media_type(&self) -> String {
        let value = self.header("content-type").unwrap_or_default();
        value.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
    }
}

/// Refuses the addresses of a name if one is not of this machine. The look at the
/// command line is not enough: each connection asks for the name again, and it can
/// have another answer then.
#[derive(Debug, Default)]
struct ThisMachine(DefaultResolver);

impl Resolver for ThisMachine {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.0.resolve(uri, config, timeout)?;
        if found.iter().all(|address| address.ip().to_canonical().is_loopback()) {
            Ok(found)
        } else {
            Err(ureq::Error::Other("the name does not lead to this machine only".into()))
        }
    }
}

impl Site {
    /// Trusts the authorities in the PEM file `authorities`, or those of the system.
    pub(crate) fn new(settings: Settings, authorities: Option<&Path>) -> Result<Self, String> {
        let mut config = Agent::config_builder()
            .http_status_as_error(false)
            // A redirect is an answer like any other, and never followed: it can
            // lead to a service that nobody asked to test.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .timeout_global(Some(TIME))
            // Each request has its own connection. An old one can end at the
            // moment when it is used, which would look like a fault.
            .max_idle_connections(0)
            .user_agent(concat!("scitt-conformance/", env!("CARGO_PKG_VERSION")));
        if settings.base.is_https() {
            let roots = RootCerts::new_with_certs(&roots(authorities)?);
            let provider = Arc::new(provider(settings.classical_tls, settings.only_ml_dsa));
            let tls = TlsConfig::builder().root_certs(roots);
            config = config.tls_config(tls.unversioned_rustls_crypto_provider(provider).build());
        }
        let agent = if !settings.base.is_https() && settings.on_this_machine {
            Agent::with_parts(config.build(), DefaultConnector::default(), ThisMachine::default())
        } else {
            config.build().new_agent()
        };
        Ok(Self { agent, settings, requests: Cell::new(0), posts: Cell::new(0) })
    }

    pub(crate) const fn base(&self) -> &Base {
        &self.settings.base
    }

    pub(crate) const fn is_on_this_machine(&self) -> bool {
        self.settings.on_this_machine
    }

    /// How many requests were sent, and how many of them were a `POST`.
    pub(crate) fn sent(&self) -> (u32, u32) {
        (self.requests.get(), self.posts.get())
    }

    pub(crate) fn get(&self, target: Target<'_>, accept: &str) -> Result<Answer, String> {
        let request = self.agent.get(self.url(target)).header("Accept", accept);
        self.finish(self.with_token(request).call())
    }

    pub(crate) fn post(&self, body: &[u8]) -> Result<Answer, String> {
        self.posts.set(self.posts.get() + 1);
        let request = self
            .agent
            .post(self.url(Target::Service("/entries")))
            .header("Accept", "application/cbor, application/cose")
            .header("Content-Type", "application/cose");
        self.finish(self.with_token(request).send(body))
    }

    /// The path at the service that the header `Location` of an answer to
    /// `POST /entries` names.
    pub(crate) fn target_of(&self, location: &str) -> Result<String, String> {
        let Settings { base, public, .. } = &self.settings;
        if location.contains("://") {
            let mut known = [Some(base), public.as_ref()].into_iter().flatten();
            return known.find_map(|base| base.target_of(location)).ok_or_else(|| {
                format!(
                    "{location} is not under the URL that is tested. If it is right, name the URL \
                     of the service with --public-url"
                )
            });
        }
        // A reference as seen from <base>/entries, RFC 3986 section 5.2.
        if location.starts_with("//") || location.is_empty() {
            return Err(format!("{location:?} is not the URL of a receipt"));
        }
        let absolute = if location.starts_with('/') {
            format!("{}{location}", base.origin())
        } else {
            format!("{}{}/{location}", base.origin(), base.path)
        };
        base.target_of(&absolute).ok_or_else(|| format!("{location:?} is not a URL of the service"))
    }

    fn url(&self, target: Target<'_>) -> String {
        let base = &self.settings.base;
        let (path, rest) = match target {
            Target::Root(rest) => ("", rest),
            Target::Service(rest) => (base.path.as_str(), rest),
        };
        let mut url = format!("{}{path}{rest}", base.origin());
        if let Some(query) = &self.settings.query {
            url.push(if rest.contains('?') { '&' } else { '?' });
            url.push_str(query);
        }
        url
    }

    fn with_token<T>(&self, request: RequestBuilder<T>) -> RequestBuilder<T> {
        match &self.settings.token {
            Some(token) => request.header("Authorization", format!("Bearer {token}")),
            None => request,
        }
    }

    fn finish(
        &self,
        response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Answer, String> {
        self.requests.set(self.requests.get() + 1);
        let mut response = response.map_err(|error| error.to_string())?;
        let mut body = Vec::new();
        let reader = response.body_mut().as_reader();
        reader
            .take(MAX_BODY_LEN + 1)
            .read_to_end(&mut body)
            .map_err(|error| format!("the answer is cut off: {error}"))?;
        let is_cut = body.len() as u64 > MAX_BODY_LEN;
        let (status, headers) = (response.status().as_u16(), response.headers().clone());
        Ok(Answer { status, headers, body, is_cut })
    }
}

fn roots(authorities: Option<&Path>) -> Result<Vec<Certificate<'static>>, String> {
    let Some(path) = authorities else {
        let found = rustls_native_certs::load_native_certs();
        if found.certs.is_empty() {
            return Err("this system has no certificate authorities: use --ca".to_owned());
        }
        return Ok(found.certs.iter().map(|one| Certificate::from_der(one).to_owned()).collect());
    };
    certificates(path)
}

/// The certificates in a PEM file, at least one.
pub(crate) fn certificates(path: &Path) -> Result<Vec<Certificate<'static>>, String> {
    let of_file = |error: String| format!("{}: {error}", path.display());
    let pem = std::fs::read(path).map_err(|error| of_file(error.to_string()))?;
    let mut found = Vec::new();
    for item in parse_pem(&pem) {
        match item {
            Ok(PemItem::Certificate(certificate)) => found.push(certificate),
            Ok(_) => return Err(of_file("it has other things than certificates".to_owned())),
            Err(_) => return Err(of_file(Problem::Unreadable.as_str().to_owned())),
        }
    }
    if found.is_empty() {
        return Err(of_file(Problem::NoCertificate.as_str().to_owned()));
    }
    Ok(found)
}

/// TLS 1.3 with a key exchange that has ML-KEM
/// ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)); with `classical` also
/// everything else that rustls has. A signature with ML-DSA
/// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) is asked for first, and
/// with `only_ml_dsa` nothing else.
fn provider(classical: bool, only_ml_dsa: bool) -> CryptoProvider {
    let mut provider = default_provider();
    let signatures = &mut provider.signature_verification_algorithms;
    let is_ml_dsa = |scheme: SignatureScheme| {
        use SignatureScheme as S;
        matches!(scheme, S::ML_DSA_44 | S::ML_DSA_65 | S::ML_DSA_87)
    };
    let mut mapping = signatures.mapping.to_vec();
    mapping.sort_by_key(|(scheme, _)| !is_ml_dsa(*scheme));
    if only_ml_dsa {
        mapping.retain(|(scheme, _)| is_ml_dsa(*scheme));
        signatures.all = Vec::leak(mapping.iter().flat_map(|(_, all)| *all).copied().collect());
    }
    // rustls wants them for as long as the program runs. This is asked for once.
    signatures.mapping = Vec::leak(mapping);
    let post_quantum =
        vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024];
    if classical {
        let known: Vec<NamedGroup> = post_quantum.iter().map(|group| group.name()).collect();
        provider.kx_groups.retain(|group| !known.contains(&group.name()));
        provider.kx_groups.splice(..0, post_quantum);
    } else {
        provider.kx_groups = post_quantum;
        provider.cipher_suites.retain(|suite| suite.version().version == ProtocolVersion::TLSv1_3);
    }
    provider
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(url: &str, public: Option<&str>, query: Option<&str>) -> Site {
        let base = |url| Base::read(url).expect("a URL");
        let settings = Settings {
            base: base(url),
            on_this_machine: false,
            public: public.map(base),
            query: query.map(str::to_owned),
            token: None,
            classical_tls: false,
            only_ml_dsa: false,
        };
        Site::new(settings, None).expect("a client")
    }

    /// As if `localhost` had one answer when the options were checked, and another
    /// one later.
    #[test]
    fn http_for_this_machine_never_goes_to_another() {
        let settings = Settings {
            base: Base::read("http://192.0.2.1:1").expect("a URL"),
            on_this_machine: true,
            public: None,
            query: None,
            token: Some("secret".to_owned()),
            classical_tls: false,
            only_ml_dsa: false,
        };
        let site = Site::new(settings, None).expect("a client");
        let error = site.get(Target::Service("/"), "*/*").expect_err("nothing is sent");
        assert!(error.contains("does not lead to this machine"), "{error}");
    }

    #[test]
    fn a_location_is_followed_at_the_service_that_is_tested_only() {
        let site = site("http://127.0.0.1:8080/scitt", Some("https://Log.example"), None);
        for (location, target) in [
            ("http://127.0.0.1:8080/scitt/entries/1", Some("/entries/1")),
            ("https://log.example/entries/1?a=b", Some("/entries/1?a=b")),
            ("https://log.example:443/entries/1", Some("/entries/1")),
            ("/scitt/entries/1", Some("/entries/1")),
            ("entries/1", Some("/entries/1")),
            ("http://127.0.0.1:8080/other/entries/1", None),
            ("http://127.0.0.1:8080/scitty/entries/1", None),
            ("http://127.0.0.1/scitt/entries/1", None),
            ("http://log.example/entries/1", None),
            ("https://log.example.evil.example/entries/1", None),
            ("https://log.example@evil.example/entries/1", None),
            ("//evil.example/entries/1", None),
            ("/entries/1", None),
            ("", None),
        ] {
            assert_eq!(site.target_of(location).ok().as_deref(), target, "{location}");
        }
    }

    #[test]
    fn the_keys_are_at_the_root_and_the_query_is_added() {
        let site = site("http://127.0.0.1:8080/scitt/", None, Some("api-version=1"));
        let url = |target| site.url(target);
        assert_eq!(url(Target::Root("/x")), "http://127.0.0.1:8080/x?api-version=1");
        assert_eq!(url(Target::Service("/x?a")), "http://127.0.0.1:8080/scitt/x?a&api-version=1");
    }

    #[test]
    fn a_base_url_has_no_user_and_no_query() {
        for url in ["ftp://a.example", "a.example", "https://u@a.example", "https://a.example/?b"] {
            assert!(Base::read(url).is_err(), "{url}");
        }
        for (url, loopback) in [
            ("http://127.0.0.2", true),
            ("http://[::1]:1", true),
            ("http://localhost", true),
            ("http://192.0.2.1", false),
            ("http://127.0.0.1.example", false),
        ] {
            assert_eq!(Base::read(url).expect(url).is_loopback(), loopback, "{url}");
        }
    }
}
